import logging
import struct
import threading

from pymodbus.constants import ExcCodes
from pymodbus.pdu import DecodePDU, ExceptionResponse
from pymodbus.pdu.bit_message import (
    ReadCoilsRequest,
    ReadCoilsResponse,
    ReadDiscreteInputsRequest,
    ReadDiscreteInputsResponse,
    WriteMultipleCoilsRequest,
    WriteMultipleCoilsResponse,
    WriteSingleCoilRequest,
    WriteSingleCoilResponse,
)
from pymodbus.pdu.register_message import (
    MaskWriteRegisterRequest,
    ReadHoldingRegistersRequest,
    ReadHoldingRegistersResponse,
    ReadInputRegistersRequest,
    ReadInputRegistersResponse,
    ReadWriteMultipleRegistersRequest,
    ReadWriteMultipleRegistersResponse,
    WriteMultipleRegistersRequest,
    WriteMultipleRegistersResponse,
    WriteSingleRegisterRequest,
    WriteSingleRegisterResponse,
)
from pymodbus.pdu.other_message import ReportDeviceIdResponse

import conpot.core as conpot_core
from conpot.utils.networking import str_to_bytes

from .modbus_block_databus_mediator import DatabusBlock

logger = logging.getLogger(__name__)

# Template <type> names. Values are the Modbus function codes modbus_tk used
# as block-type keys, which is also how requests address these tables.
BLOCK_TYPES = {
    "COILS": ReadCoilsRequest.function_code,
    "DISCRETE_INPUTS": ReadDiscreteInputsRequest.function_code,
    "HOLDING_REGISTERS": ReadHoldingRegistersRequest.function_code,
    "ANALOG_INPUTS": ReadInputRegistersRequest.function_code,
}

_READ_BIT_LIMIT = 2000
_READ_REGISTER_LIMIT = 125
_WRITE_COIL_LIMIT = 1968
_WRITE_REGISTER_LIMIT = 123
_READ_WRITE_REGISTER_LIMIT = 121

_BROADCAST_FUNCTIONS = (
    WriteSingleCoilRequest.function_code,
    WriteSingleRegisterRequest.function_code,
    WriteMultipleCoilsRequest.function_code,
    WriteMultipleRegistersRequest.function_code,
)

# Diagnostics (function 8) sub-functions, Modbus Application Protocol V1.1b3
# section 6.8.1. Return Diagnostic Register (2) and Change ASCII Input Delimiter
# (3) are refused: the register's contents are device specific and Modbus/TCP
# has no ASCII framing.
_DIAGNOSTICS = 0x08
_DIAG_RETURN_QUERY_DATA = 0x00
_DIAG_RESTART = 0x01
_DIAG_FORCE_LISTEN_ONLY = 0x04
_DIAG_CLEAR_COUNTERS = 0x0A
_DIAG_CLEAR_OVERRUN = 0x14
# Counters, keyed by the sub-function that returns them. TCP has no CRC errors
# or character overruns, and Conpot never answers NAK or busy, so 0x0C, 0x10,
# 0x11 and 0x12 stay at zero.
BUS_MESSAGES = 0x0B
EXCEPTIONS = 0x0D
SERVER_MESSAGES = 0x0E
NO_RESPONSES = 0x0F
_DIAG_COUNTERS = tuple(range(0x0B, 0x13))

RESTART_REQUESTS = (b"\x08\x00\x01\x00\x00", b"\x08\x00\x01\xff\x00")
FORCE_LISTEN_ONLY_REQUEST = b"\x08\x00\x04\x00\x00"

# Importing the message modules registers their PDUs on DecodePDU.
_DECODER = DecodePDU(True)

# Schneider UMAS rides on Modbus function 90. Start/stop do not need a
# reservation when no application password is set; other UMAS codes are
# acknowledged and rejected so the unit still looks like it speaks UMAS.
_UMAS_FUNCTION = 0x5A
_UMAS_START = 0x40
_UMAS_STOP = 0x41
_UMAS_OK = 0xFE
_UMAS_ERROR = 0xFD


class ModbusInvalidRequestError(Exception):
    """A PDU that cannot be turned into an exception response."""


class SharedCpuState(object):
    """One mutable, synchronized PLC CPU state shared by all unit ids."""

    def __init__(self, databus, key):
        self._databus = databus
        self._key = key
        try:
            self._values = databus.get_stored_value(key)
        except AssertionError as exc:
            raise ValueError("UMAS CPU state %r does not exist" % key) from exc
        if not isinstance(self._values, list) or not self._values:
            raise ValueError(
                "UMAS CPU state %r must be backed by a non-empty databus list" % key
            )
        self._lock = threading.Lock()

    @property
    def running(self):
        with self._lock:
            return bool(self._values[0])

    def set_running(self, running):
        with self._lock:
            self._values[0] = 1 if running else 0
        self._databus.notify_observers(self._key)


class MBSlave(object):
    """One Modbus unit id: template blocks plus pymodbus encode/decode."""

    def __init__(self, slave_id, template, cpu_state=None, slave_config=None):
        self._id = slave_id
        self.template = template
        self.slave_config = slave_config or {}
        self.function_code = None
        self.event_type = None
        self._running = True
        self._lock = threading.Lock()
        self._counters = dict.fromkeys(_DIAG_COUNTERS, 0)
        self._umas_enabled = bool(template.get("umas_enabled", False))
        self._cpu_state_key = template.get("umas_cpu_state_key")
        self._cpu_state = cpu_state
        if self._cpu_state_key and self._cpu_state is None:
            self._cpu_state = SharedCpuState(
                conpot_core.get_databus(), self._cpu_state_key
            )
        self._report_slave_id_bytes = self._parse_report_slave_id(
            "ReportSlaveId", bytes((self._id,))
        )
        self._report_slave_id_additional_data = self._parse_report_slave_id(
            "ReportSlaveIdAdditionalData", b""
        )
        if (
            len(self._report_slave_id_bytes)
            + 1
            + len(self._report_slave_id_additional_data)
            > 251
        ):
            raise ValueError(
                "ReportSlaveId response data can contain at most 251 bytes"
            )
        self._blocks = {}
        self._memory = {block_type: [] for block_type in BLOCK_TYPES.values()}
        logger.debug("Modbus slave (ID: %d) created", self._id)

    @property
    def running(self):
        if self._cpu_state is not None:
            return self._cpu_state.running
        return self._running

    @running.setter
    def running(self, value):
        if self._cpu_state is not None:
            self._cpu_state.set_running(value)
        else:
            self._running = bool(value)

    def _parse_report_slave_id(self, key, default):
        configured = self.slave_config.get(key)
        if configured is None:
            configured = self.template.get("device_info", {}).get(key)
        if configured is None:
            return default
        try:
            identifier = bytes.fromhex(configured)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key} must contain hexadecimal bytes") from exc
        if not identifier:
            raise ValueError(f"{key} must contain at least one byte")
        if key == "ReportSlaveId" and len(identifier) != 1:
            raise ValueError("ReportSlaveId must contain exactly one byte")
        return identifier

    def count(self, *counters):
        """Increment diagnostics counters, which are 16 bits wide on the wire."""
        with self._lock:
            for counter in counters:
                self._counters[counter] = (self._counters[counter] + 1) & 0xFFFF

    def add_block(self, block_name, block_type, starting_address, size, content=None):
        """Add a block whose values live under databus key ``content``.

        ``content`` defaults to ``block_name`` (the historical behaviour).
        """
        if content is None:
            content = block_name
        if size <= 0:
            raise ValueError("size must be a positive number")
        if starting_address < 0:
            raise ValueError("starting address must be zero or positive number")
        if block_name in self._blocks:
            raise ValueError("Block %s already exists." % block_name)
        if block_type not in self._memory:
            raise ValueError("Invalid block type %s" % block_type)

        index = len(self._memory[block_type])
        for i, block in enumerate(self._memory[block_type]):
            if block.is_in(starting_address, size):
                raise ValueError(
                    "Overlap block at %d size %d" % (block.starting_address, block.size)
                )
            if block.starting_address > starting_address:
                index = i
                break

        # Build the block first: it validates size against the databus.
        block = DatabusBlock(content, starting_address, size)
        self._blocks[block_name] = (block_type, starting_address)
        self._memory[block_type].insert(index, block)

    def handle_request(self, request_pdu, broadcast=False):
        """Return a response PDU, or None when the request must stay unanswered.

        That is the case for broadcasts and for Force Listen Only Mode.
        """
        logger.debug("Slave (ID: %d) is handling request", self._id)
        if not request_pdu:
            raise ModbusInvalidRequestError("Request PDU is empty")

        self.function_code = request_pdu[0]
        self.event_type = None
        if broadcast and self.function_code not in _BROADCAST_FUNCTIONS:
            raise ModbusInvalidRequestError(
                "Function %d can not be broadcasted" % self.function_code
            )

        if self.function_code == _UMAS_FUNCTION and self._umas_enabled:
            response = self._umas(request_pdu)
        elif self.function_code == _DIAGNOSTICS:
            response = self._diagnostics(request_pdu)
        elif self.function_code == 0x11:
            response = self._report_slave_id()
        elif self.function_code == 0x2B:
            response = self._device_info(request_pdu)
        else:
            response = self._handle_standard(request_pdu)

        if broadcast:
            logger.info("Modbus broadcast on slave %s", self._id)
            return None
        return response

    def _handle_standard(self, request_pdu):
        try:
            pdu = _DECODER.decode(request_pdu)
        except struct.error:
            return _exception_pdu(self.function_code, ExcCodes.ILLEGAL_VALUE)
        if pdu is None:
            return _exception_pdu(self.function_code, ExcCodes.ILLEGAL_FUNCTION)

        if isinstance(pdu, (ReadCoilsRequest, ReadDiscreteInputsRequest)):
            return self._read_bits(pdu)
        if isinstance(pdu, (ReadHoldingRegistersRequest, ReadInputRegistersRequest)):
            return self._read_registers(pdu)
        if isinstance(pdu, WriteSingleCoilRequest):
            return self._write_single_coil(pdu, request_pdu)
        if isinstance(pdu, WriteSingleRegisterRequest):
            return self._write_single_register(pdu)
        if isinstance(pdu, WriteMultipleCoilsRequest):
            return self._write_multiple_coils(pdu, request_pdu)
        if isinstance(pdu, WriteMultipleRegistersRequest):
            return self._write_multiple_registers(pdu)
        if isinstance(pdu, MaskWriteRegisterRequest):
            return self._mask_write_register(pdu, request_pdu)
        if isinstance(pdu, ReadWriteMultipleRegistersRequest):
            return self._read_write_registers(pdu, request_pdu)
        return _exception_pdu(self.function_code, ExcCodes.ILLEGAL_FUNCTION)

    def _read_bits(self, pdu):
        if pdu.count <= 0 or pdu.count > _READ_BIT_LIMIT:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        found = self._block_and_offset(pdu.function_code, pdu.address, pdu.count)
        if found is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        block, offset = found
        values = block.get_values(offset, pdu.count)
        if pdu.function_code == ReadCoilsRequest.function_code:
            response = ReadCoilsResponse(bits=values)
        else:
            response = ReadDiscreteInputsResponse(bits=values)
        return _success_pdu(response)

    def _read_registers(self, pdu):
        if pdu.count <= 0 or pdu.count > _READ_REGISTER_LIMIT:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        found = self._block_and_offset(pdu.function_code, pdu.address, pdu.count)
        if found is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        block, offset = found
        values = [int(value) for value in block.get_values(offset, pdu.count)]
        if pdu.function_code == ReadHoldingRegistersRequest.function_code:
            response = ReadHoldingRegistersResponse(registers=values)
        else:
            response = ReadInputRegistersResponse(registers=values)
        return _success_pdu(response)

    def _write_single_coil(self, pdu, request_pdu):
        try:
            _address, raw_value = struct.unpack(">HH", request_pdu[1:5])
        except struct.error:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        if raw_value == 0:
            stored = 0
        elif raw_value == 0xFF00:
            stored = 1
        else:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        found = self._block_and_offset(BLOCK_TYPES["COILS"], pdu.address, 1)
        if found is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        block, offset = found
        block.set_values(offset, [stored])
        response = WriteSingleCoilResponse(address=pdu.address, bits=[bool(stored)])
        return _success_pdu(response)

    def _write_single_register(self, pdu):
        if not pdu.registers:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        found = self._block_and_offset(BLOCK_TYPES["HOLDING_REGISTERS"], pdu.address, 1)
        if found is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        block, offset = found
        block.set_values(offset, [int(pdu.registers[0])])
        response = WriteSingleRegisterResponse(
            address=pdu.address, registers=[int(pdu.registers[0])]
        )
        return _success_pdu(response)

    def _write_multiple_coils(self, pdu, request_pdu):
        try:
            _address, count, byte_count = struct.unpack(">HHB", request_pdu[1:6])
        except struct.error:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        expected = count // 8
        if count % 8:
            expected += 1
        if count <= 0 or count > _WRITE_COIL_LIMIT or byte_count != expected:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        found = self._block_and_offset(BLOCK_TYPES["COILS"], pdu.address, count)
        if found is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        block, offset = found
        block.set_values(offset, list(pdu.bits))
        response = WriteMultipleCoilsResponse(address=pdu.address, count=count)
        return _success_pdu(response)

    def _write_multiple_registers(self, pdu):
        if (
            pdu.count <= 0
            or pdu.count > _WRITE_REGISTER_LIMIT
            or len(pdu.registers) != pdu.count
        ):
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        found = self._block_and_offset(
            BLOCK_TYPES["HOLDING_REGISTERS"], pdu.address, pdu.count
        )
        if found is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        block, offset = found
        block.set_values(offset, [int(value) for value in pdu.registers])
        response = WriteMultipleRegistersResponse(address=pdu.address, count=pdu.count)
        return _success_pdu(response)

    def _mask_write_register(self, pdu, request_pdu):
        if len(request_pdu) != 7:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        found = self._block_and_offset(BLOCK_TYPES["HOLDING_REGISTERS"], pdu.address, 1)
        if found is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        block, offset = found
        with self._lock:
            current = int(block.get_values(offset, 1)[0])
            result = (current & pdu.and_mask) | (pdu.or_mask & ~pdu.and_mask)
            block.set_values(offset, [result])
        return request_pdu

    def _read_write_registers(self, pdu, request_pdu):
        if (
            not 1 <= pdu.read_count <= _READ_REGISTER_LIMIT
            or not 1 <= pdu.write_count <= _READ_WRITE_REGISTER_LIMIT
            or pdu.write_byte_count != pdu.write_count * 2
            or len(request_pdu) != 10 + pdu.write_byte_count
        ):
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_VALUE)
        holding = BLOCK_TYPES["HOLDING_REGISTERS"]
        source = self._block_and_offset(holding, pdu.read_address, pdu.read_count)
        target = self._block_and_offset(holding, pdu.write_address, pdu.write_count)
        if source is None or target is None:
            return _exception_pdu(pdu.function_code, ExcCodes.ILLEGAL_ADDRESS)
        # The specification performs the write before the read.
        with self._lock:
            target[0].set_values(target[1], pdu.write_registers)
            values = source[0].get_values(source[1], pdu.read_count)
        response = ReadWriteMultipleRegistersResponse(
            registers=[int(value) for value in values]
        )
        return _success_pdu(response)

    def _diagnostics(self, request_pdu):
        """Answer Diagnostics (function 8). Nothing here touches the server.

        SlaveBase keeps Listen Only Mode, because it is scoped to a connection.
        """
        if len(request_pdu) < 3:
            return _exception_pdu(_DIAGNOSTICS, ExcCodes.ILLEGAL_VALUE)
        sub_function = int.from_bytes(request_pdu[1:3], "big")
        data = request_pdu[3:]
        if sub_function == _DIAG_RETURN_QUERY_DATA:
            valid = len(data) > 0 and len(data) % 2 == 0
        elif sub_function == _DIAG_RESTART:
            valid = request_pdu in RESTART_REQUESTS
        elif sub_function in _DIAG_COUNTERS or sub_function in (
            _DIAG_FORCE_LISTEN_ONLY,
            _DIAG_CLEAR_COUNTERS,
            _DIAG_CLEAR_OVERRUN,
        ):
            valid = data == b"\x00\x00"
        else:
            return _exception_pdu(_DIAGNOSTICS, ExcCodes.ILLEGAL_FUNCTION)
        if not valid:
            return _exception_pdu(_DIAGNOSTICS, ExcCodes.ILLEGAL_VALUE)

        if sub_function == _DIAG_FORCE_LISTEN_ONLY:
            return None
        with self._lock:
            if sub_function in _DIAG_COUNTERS:
                return request_pdu[:3] + struct.pack(">H", self._counters[sub_function])
            if sub_function in (_DIAG_RESTART, _DIAG_CLEAR_COUNTERS):
                self._counters = dict.fromkeys(_DIAG_COUNTERS, 0)
        return request_pdu

    def _block_and_offset(self, block_type, address, length):
        for block in self._memory[block_type]:
            if address >= block.starting_address:
                offset = address - block.starting_address
                if block.size >= offset + length:
                    return block, offset
        return None

    def _umas(self, request_pdu):
        """Answer Schneider UMAS (function 90) start/stop. Do not stop the server."""
        if len(request_pdu) < 3:
            return _exception_pdu(self.function_code, ExcCodes.ILLEGAL_VALUE)
        session_key = request_pdu[1]
        umas_code = request_pdu[2]
        if umas_code == _UMAS_START:
            running = True
            self.event_type = "UMAS_START"
        elif umas_code == _UMAS_STOP:
            running = False
            self.event_type = "UMAS_STOP"
        else:
            return struct.pack(">BBB", _UMAS_FUNCTION, session_key, _UMAS_ERROR)

        self.running = running
        return struct.pack(">BBB", _UMAS_FUNCTION, session_key, _UMAS_OK)

    def _report_slave_id(self):
        logger.debug("Requested to report slave ID (0x11)")
        response = ReportDeviceIdResponse(
            identifier=self._report_slave_id_bytes, status=self.running
        )
        pdu = _success_pdu(response)
        if self._report_slave_id_additional_data:
            byte_count = pdu[1] + len(self._report_slave_id_additional_data)
            pdu = (
                pdu[:1]
                + bytes((byte_count,))
                + pdu[2:]
                + self._report_slave_id_additional_data
            )
        return pdu

    def _device_info(self, request_pdu):
        # Always return all three objects. The stock MEI handler would return
        # only the requested object id; the default template test asks for
        # object 2 and still expects VendorName and ProductCode in the body.
        try:
            info = self.template["device_info"]
            vendor_name = info["VendorName"]
            product_code = info["ProductCode"]
            major_minor_revision = info["MajorMinorRevision"]
            _req_device_id, _object_id = struct.unpack(">BB", request_pdu[2:4])
        except struct.error, IndexError, KeyError, TypeError:
            return _exception_pdu(0x2B, ExcCodes.ILLEGAL_VALUE)

        device_info = {0: vendor_name, 1: product_code, 2: major_minor_revision}
        response = struct.pack(">B", 0x2B)
        response += struct.pack(">B", 0x0E)
        response += struct.pack(">B", _req_device_id)
        response += struct.pack(">B", 0x01)
        response += struct.pack(">B", 0x00)
        response += struct.pack(">B", 0x00)
        response += struct.pack(">B", len(device_info))
        for object_id in range(len(device_info)):
            response += struct.pack(">B", object_id)
            response += struct.pack(">B", len(device_info[object_id]))
            response += str_to_bytes(device_info[object_id])
        return response


def decode_for_log(request_pdu):
    """Return the decoded fields of a function 8, 22 or 23 request."""
    function_code = request_pdu[0]
    if function_code == _DIAGNOSTICS and len(request_pdu) >= 3:
        return {"sub_function": int.from_bytes(request_pdu[1:3], "big")}
    if function_code == MaskWriteRegisterRequest.function_code:
        if len(request_pdu) == 7:
            fields = struct.unpack(">HHH", request_pdu[1:])
            return dict(zip(("address", "and_mask", "or_mask"), fields))
    if function_code == ReadWriteMultipleRegistersRequest.function_code:
        values = request_pdu[10:]
        if len(request_pdu) >= 10 and len(values) % 2 == 0:
            fields = struct.unpack(">HHHH", request_pdu[1:9])
            names = ("read_address", "read_count", "write_address", "write_count")
            decoded = dict(zip(names, fields))
            decoded["write_values"] = list(
                struct.unpack(">%dH" % (len(values) // 2), values)
            )
            return decoded
    return {}


def _exception_pdu(function_code, code):
    pdu = ExceptionResponse(function_code, int(code))
    return struct.pack(">B", pdu.function_code) + pdu.encode()


def _success_pdu(pdu):
    return struct.pack(">B", pdu.function_code) + pdu.encode()
