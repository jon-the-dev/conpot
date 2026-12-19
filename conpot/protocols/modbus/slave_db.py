import codecs
import logging
import struct

from pymodbus.constants import ExcCodes

import conpot.core as conpot_core
from conpot.protocols.modbus.slave import (
    BUS_MESSAGES,
    EXCEPTIONS,
    FORCE_LISTEN_ONLY_REQUEST,
    NO_RESPONSES,
    RESTART_REQUESTS,
    SERVER_MESSAGES,
    MBSlave,
    ModbusInvalidRequestError,
    SharedCpuState,
    decode_for_log,
)

logger = logging.getLogger(__name__)


class SlaveBase(object):
    """Slave table. Unit ids 0..255 are allowed; pymodbus' own context stops at 247."""

    def __init__(self, template):
        self._slaves = {}
        self.template = template
        self._cpu_state = None
        cpu_state_key = template.get("umas_cpu_state_key")
        if cpu_state_key:
            self._cpu_state = SharedCpuState(conpot_core.get_databus(), cpu_state_key)

    def add_slave(self, slave_id, slave_config=None):
        if (slave_id < 0) or (slave_id > 255):
            raise ValueError("Invalid slave id %d" % slave_id)
        if slave_id in self._slaves:
            raise ValueError("Slave %d already exists" % slave_id)
        self._slaves[slave_id] = MBSlave(
            slave_id,
            self.template,
            cpu_state=self._cpu_state,
            slave_config=slave_config,
        )
        return self._slaves[slave_id]

    def get_slave(self, slave_id):
        try:
            return self._slaves[slave_id]
        except KeyError:
            raise KeyError("Slave %s does not exist" % slave_id)

    def handle_request(self, request, mode, listen_only=None):
        """
        Handle one MBAP request.

        Return value is ``(response, logdata)``. ``response`` is the bytes to
        send, or None when the peer should get nothing (empty PDU, broadcast,
        Listen Only Mode, or a framing error).

        ``listen_only`` is the caller's set of unit ids this connection has put
        in Listen Only Mode; it is updated in place.
        """
        if listen_only is None:
            listen_only = set()
        slave_id = None
        function_code = None
        protocol_id = None
        response_pdu = b""

        try:
            if len(request) < 7:
                raise ModbusInvalidRequestError(
                    "Request length is only %d bytes" % len(request)
                )
            _transaction, protocol_id, length, slave_id = struct.unpack(
                ">HHHB", request[:7]
            )
            if protocol_id != 0:
                raise ModbusInvalidRequestError(
                    "MBAP protocol identifier %s is not Modbus" % protocol_id
                )
            request_pdu = request[7:]
            if length != len(request_pdu) + 1:
                raise ModbusInvalidRequestError(
                    "MBAP length %s does not match PDU of %s bytes"
                    % (length, len(request_pdu))
                )

            if not request_pdu:
                logger.info(
                    "Discarding Modbus request with empty PDU (slave_id=%s)",
                    slave_id,
                )
                return (
                    None,
                    {
                        "request": codecs.encode(request, "hex"),
                        "protocol_id": protocol_id,
                        "slave_id": slave_id,
                        "function_code": None,
                        "response": b"",
                    },
                )

            function_code = request_pdu[0]
            logger.debug("Working mode: %s", mode)
            for slave in self._slaves.values():
                slave.count(BUS_MESSAGES)

            if mode == "tcp":
                # Serve any template-configured internal slave by unit id
                # (issue #353). UID 255 remains the conventional Modbus/TCP
                # "this device" address; other IDs map 1:1 to <slave id="...">.
                response_pdu = self._call_slave(slave_id, request_pdu, listen_only)
            elif mode == "serial":
                if slave_id == 0:
                    for key, slave in self._slaves.items():
                        slave.count(SERVER_MESSAGES, NO_RESPONSES)
                        if key not in listen_only:
                            slave.handle_request(request_pdu, broadcast=True)
                    return (
                        None,
                        {
                            "request": request_pdu.hex(),
                            "protocol_id": protocol_id,
                            "slave_id": slave_id,
                            "function_code": function_code,
                            "response": "",
                            **decode_for_log(request_pdu),
                        },
                    )
                elif 0 < slave_id <= 247:
                    response_pdu = self._call_slave(slave_id, request_pdu, listen_only)
                else:
                    # 248 to 255 are reserved on a serial line.
                    response_pdu = _target_failed_to_respond(function_code)
            else:
                response_pdu = _device_failure(function_code)

            if response_pdu is None:
                return (
                    None,
                    {
                        "request": codecs.encode(request, "hex"),
                        "protocol_id": protocol_id,
                        "slave_id": slave_id,
                        "function_code": function_code,
                        "response": b"",
                        "listen_only": True,
                        **decode_for_log(request_pdu),
                    },
                )
            response = _build_mbap(request, response_pdu)
        except (KeyError, OSError) as exc:
            logger.error(exc)
            response_pdu = _device_failure(function_code or 0)
            response = _build_mbap(request, response_pdu)
        except ModbusInvalidRequestError as exc:
            logger.error(exc)
            return (
                None,
                {
                    "request": codecs.encode(request, "hex"),
                    "protocol_id": protocol_id,
                    "slave_id": slave_id,
                    "function_code": function_code,
                    "response": b"",
                },
            )

        logged_function = function_code
        slave = self._slaves.get(slave_id)
        if slave is not None and slave.function_code is not None:
            logged_function = slave.function_code

        logdata = {
            "request": codecs.encode(request_pdu, "hex"),
            "protocol_id": protocol_id,
            "slave_id": slave_id,
            "function_code": logged_function,
            "response": codecs.encode(response_pdu, "hex"),
            **decode_for_log(request_pdu),
        }
        if slave is not None and slave.event_type:
            logdata["type"] = slave.event_type
        return response, logdata

    def _call_slave(self, slave_id, request_pdu, listen_only):
        """Return the unit's response PDU, or None in Listen Only Mode.

        A real device in Listen Only Mode is deaf to every master until it is
        restarted. Here the mode lasts for one connection, so that a visitor
        can't take the unit offline for everybody else.
        """
        slave = self._slaves.get(slave_id)
        if slave is None:
            return _target_failed_to_respond(request_pdu[0])
        slave.count(SERVER_MESSAGES)
        silent = slave_id in listen_only
        if silent and request_pdu not in RESTART_REQUESTS:
            slave.count(NO_RESPONSES)
            return None

        response_pdu = slave.handle_request(request_pdu)
        if silent:
            listen_only.discard(slave_id)
            return None
        if request_pdu == FORCE_LISTEN_ONLY_REQUEST:
            listen_only.add(slave_id)
            slave.count(NO_RESPONSES)
        elif response_pdu[0] & 0x80:
            slave.count(EXCEPTIONS)
        return response_pdu


def _device_failure(function_code):
    return _exception(function_code, ExcCodes.DEVICE_FAILURE)


def _target_failed_to_respond(function_code):
    """Exception a Modbus gateway sends when nothing has the requested unit id."""
    return _exception(function_code, ExcCodes.GATEWAY_NO_RESPONSE)


def _exception(function_code, code):
    return struct.pack(">BB", function_code | 0x80, int(code))


def _build_mbap(request, response_pdu):
    transaction_id, protocol_id, _length, unit_id = struct.unpack(">HHHB", request[:7])
    return (
        struct.pack(
            ">HHHB", transaction_id, protocol_id, len(response_pdu) + 1, unit_id
        )
        + response_pdu
    )
