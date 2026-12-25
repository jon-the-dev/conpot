# Copyright (C) 2013  Johnny Vestergaard <jkv@unixcluster.dk>
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

import socket
import time
from struct import pack, unpack
from conpot.protocols.s7comm.tpkt import TPKT
from conpot.protocols.s7comm.cotp import COTP as COTP_BASE_packet
from conpot.protocols.s7comm.cotp import COTP_ConnectionRequest
from conpot.protocols.s7comm.cotp import COTP_ConnectionConfirm
from conpot.protocols.s7comm.cotp import confirmed_tpdu_size
from conpot.protocols.s7comm.exceptions import ParseException
from conpot.protocols.s7comm.s7 import S7
from conpot.protocols.s7comm.s7_blocks import S7BlockStore
from conpot.protocols.s7comm.s7_cpu import DEFAULT_PDU_SIZE, S7CPU, S7Connection
from conpot.protocols.s7comm.s7_memory_map import S7MemoryMap
import conpot.core as conpot_core
from conpot.core.protocol_wrapper import conpot_protocol
from conpot.utils.asyncio_serve import serve_tcp_sync_handler

import asyncio
import itertools
import logging

logger = logging.getLogger(__name__)

# Bytes of a request or response written to the session log.
MAX_LOGGED_BYTES = 1024
# Bytes of COTP user data collected from fragments into one S7 packet.
MAX_PACKET_BYTES = 8192
# ISO 8073 disconnect reason "address unknown". UNVERIFIED: how a real CPU
# refuses a TSAP (reason code, or no Disconnect Request at all).
_DR_ADDRESS_UNKNOWN = 3


def _logged_hex(frame):
    return frame[:MAX_LOGGED_BYTES].hex()


def _logged_tsap(tsap):
    return tsap.hex() if isinstance(tsap, bytes) else "{0:04x}".format(tsap)


@conpot_protocol
class S7Server(object):
    def __init__(self, template, template_directory, args):
        self.timeout = 5
        self.ssl_lists = {}
        self.ssl_versions = {}
        self.memory_map = S7MemoryMap()
        # Called TSAPs that answer; empty accepts every TSAP.
        self.tsaps = template.get("tsaps", [])
        protection = template.get("protection", {})
        data_fs = conpot_core.virtualFS.data_fs.makedir(
            template.get("data_fs_subdir", "s7comm"), recreate=True
        )
        self.cpu = S7CPU(
            protection.get("level", 1),
            protection.get("password", ""),
            S7BlockStore(template, data_fs),
        )
        self.cpu.max_pdu_size = template.get("max_pdu_size", DEFAULT_PDU_SIZE)
        self.server = None
        # Source references of the connections, shared by the worker threads
        self._references = itertools.count(1)
        S7.ssl_lists = self.ssl_lists
        S7.ssl_versions = self.ssl_versions
        S7.memory_map = self.memory_map

        for ssl in template.get("system_status_lists", []):
            ssl_id = ssl["id"]
            ssl_dict = {}
            version_dict = {}
            self.ssl_lists[ssl_id] = ssl_dict
            self.ssl_versions[ssl_id] = version_dict
            for item in ssl.get("items", []):
                ssl_dict[item["id"]] = item.get("value", "")
                if "version" in item:
                    version_dict[item["id"]] = item["version"]

        self.memory_map.load_config(template.get("memory_areas", []))

        logger.debug("Conpot debug info: S7 SSL/SZL: {0}".format(self.ssl_lists))
        logger.info("Conpot S7Comm initialized")

    @staticmethod
    def _recv_exact(sock, size, deadline):
        """Read ``size`` bytes, or None if the peer closes first."""
        data = b""
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("incomplete frame")
            sock.settimeout(remaining)
            chunk = sock.recv(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def _recv_frame(self, sock, session):
        """Read one TPKT frame, or None if the connection cannot continue.

        A client may idle for ``self.timeout`` seconds between frames, and has
        as long again to send a whole frame once it started one.
        """
        sock.settimeout(self.timeout)
        first = sock.recv(1)
        if not first:
            return None
        deadline = time.monotonic() + self.timeout
        rest = self._recv_exact(sock, 3, deadline)
        if rest is None:
            return None
        header = first + rest
        version, _, length = unpack("!BBH", header)
        if version != 3 or length <= 4:
            logger.info("S7 error: Invalid TPKT header. (%s)", session.id)
            session.log_event(
                error="S7 error: Invalid TPKT header", request=_logged_hex(header)
            )
            return None
        body = self._recv_exact(sock, length - 4, deadline)
        sock.settimeout(self.timeout)
        return None if body is None else header + body

    def _next_reference(self):
        """A COTP source reference from 1 to 0xFFFF; zero means "none"."""
        return (next(self._references) - 1) % 0xFFFF + 1

    def _handle_connection_request(self, sock, frame, cotp_packet, connection, session):
        """Answer a COTP connection request; False if its TSAP is refused."""
        request = COTP_ConnectionRequest().dissect(cotp_packet.payload)
        logger.info(
            "Received COTP Connection Request: dst-ref:%s src-ref:%s dst-tsap:%s "
            "src-tsap:%s tpdu-size:%s. (%s)",
            request.dst_ref,
            request.src_ref,
            request.dst_tsap,
            request.src_tsap,
            request.tpdu_size,
            session.id,
        )
        accepted = not self.tsaps or request.dst_tsap in self.tsaps
        if accepted:
            tpdu_size = confirmed_tpdu_size(request.tpdu_size)
            connection.limit_to_tpdu(tpdu_size)
            reply = self._connection_confirm(request, connection.reference, tpdu_size)
        else:
            # Disconnect Request: destination and source reference, reason
            reply = COTP_BASE_packet(
                0x80, 0, pack("!HHB", request.src_ref, 0, _DR_ADDRESS_UNKNOWN)
            )
        response = TPKT(3, reply.pack()).pack()
        sock.sendall(response)
        event = {"error": "S7 error: TSAP refused"} if not accepted else {}
        session.log_event(
            request=_logged_hex(frame),
            response=_logged_hex(response),
            src_tsap=_logged_tsap(request.src_tsap),
            dst_tsap=_logged_tsap(request.dst_tsap),
            **event,
        )
        return accepted

    @staticmethod
    def _connection_confirm(request, reference, tpdu_size):
        confirm = COTP_ConnectionConfirm(
            request.src_ref,
            reference,
            0,
            request.src_tsap,
            request.dst_tsap,
            tpdu_size,
        ).assemble()
        return COTP_BASE_packet(0xD0, 0, confirm)

    def _handle_s7(self, sock, frame, packet, connection, session):
        # raises ParseException without the S7 magic number (0x32)
        request = S7().parse(packet)
        logger.info(
            "Received S7 packet: magic:%s pdu_type:%s reserved:%s req_id:%s param_len:%s "
            "data_len:%s result_inf:%s session_id:%s",
            request.magic,
            request.pdu_type,
            request.reserved,
            request.request_id,
            request.param_length,
            request.data_length,
            request.result_info,
            session.id,
        )
        packets, refusal = request.respond(
            connection, session.source_ip, session=session
        )
        event = dict(request.decoded, request=_logged_hex(frame))
        if refusal is not None:
            logger.info("S7 request refused: %s. (%s)", refusal, session.id)
            event.update(error=str(refusal), error_code=refusal.error_code)
        response = b"".join(
            TPKT(3, COTP_BASE_packet(0xF0, 0x80, packet.pack()).pack()).pack()
            for packet in packets
        )
        if response:
            sock.sendall(response)
            event["response"] = _logged_hex(response)
        session.log_event(**event)

    def _serve(self, sock, session):
        connected = False
        connection = S7Connection(self.cpu, self._next_reference())
        # COTP fragments of the current S7 packet, and their raw frames
        packet, raw = b"", b""
        while True:
            frame = self._recv_frame(sock, session)
            if frame is None:
                return
            raw = (raw + frame)[:MAX_LOGGED_BYTES]
            try:
                cotp_packet = COTP_BASE_packet().parse(TPKT().parse(frame).payload)
                if cotp_packet.tpdu_type == 0xE0:
                    connected = self._handle_connection_request(
                        sock, frame, cotp_packet, connection, session
                    )
                    if not connected:
                        return
                elif cotp_packet.tpdu_type == 0xF0 and connected:
                    packet += cotp_packet.trailer
                    if len(packet) > MAX_PACKET_BYTES:
                        session.log_event(
                            error="S7 error: packet too long", request=_logged_hex(raw)
                        )
                        return
                    if not cotp_packet.opt_field & 0x80:
                        # More fragments follow
                        continue
                    self._handle_s7(sock, raw, packet, connection, session)
                else:
                    raise ParseException(
                        "s7comm",
                        "unexpected COTP TPDU: {0}".format(cotp_packet.tpdu_type),
                    )
            except ParseException as error:
                # The frame boundary is known, so the session can go on.
                logger.info("S7 error: %s. (%s)", error, session.id)
                session.log_event(error=str(error), request=_logged_hex(raw))
            packet, raw = b"", b""

    def handle(self, sock, address):
        session = conpot_core.get_session(
            "s7comm",
            address[0],
            address[1],
            sock.getsockname()[0],
            sock.getsockname()[1],
        )
        logger.info(
            "New S7 connection from {0}:{1}. ({2})".format(
                address[0], address[1], session.id
            )
        )
        session.log_event(event_type="NEW_CONNECTION")

        try:
            self._serve(sock, session)
        except socket.timeout:
            logger.debug(
                "Socket timeout, remote: {0}. ({1})".format(address[0], session.id)
            )
        except socket.error:
            logger.debug(
                "Connection reset by peer, remote: {0}. ({1})".format(
                    address[0], session.id
                )
            )
        except Exception as e:
            logger.exception(
                "Exception caught {0}, remote: {1}. ({2})".format(
                    e, address[0], session.id
                )
            )
        finally:
            session.log_event(event_type="CONNECTION_LOST")
            sock.close()

    async def start(self, host, port):
        self.host = host
        self.port = port
        self._stop = asyncio.Event()
        self._ready = asyncio.Event()
        logger.info("S7Comm server started on: {0}".format((host, port)))
        await serve_tcp_sync_handler(
            host,
            port,
            self,
            stop_event=self._stop,
            ready_event=self._ready,
            name="S7Server",
        )

    def stop(self):
        if hasattr(self, "_stop"):
            self._stop.set()
