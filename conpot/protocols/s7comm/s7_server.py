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

import codecs
import socket
from struct import unpack
from conpot.protocols.s7comm.tpkt import TPKT
from conpot.protocols.s7comm.cotp import COTP as COTP_BASE_packet
from conpot.protocols.s7comm.cotp import COTP_ConnectionRequest
from conpot.protocols.s7comm.cotp import COTP_ConnectionConfirm
from conpot.protocols.s7comm.s7 import S7
from conpot.protocols.s7comm.exceptions import AssembleException, ParseException
from conpot.protocols.s7comm.s7_memory_map import S7MemoryMap
import conpot.core as conpot_core
from conpot.core.protocol_wrapper import conpot_protocol
from conpot.utils.asyncio_serve import serve_tcp_sync_handler

import asyncio
import logging

logger = logging.getLogger(__name__)


@conpot_protocol
class S7Server(object):
    def __init__(self, template, template_directory, args):
        self.timeout = 5
        self.ssl_lists = {}
        self.memory_map = S7MemoryMap()
        self.server = None
        S7.ssl_lists = self.ssl_lists
        S7.memory_map = self.memory_map

        for ssl in template.get("system_status_lists", []):
            ssl_id = ssl["id"]
            ssl_dict = {}
            self.ssl_lists[ssl_id] = ssl_dict
            for item in ssl.get("items", []):
                ssl_dict[item["id"]] = item.get("value", "")

        self.memory_map.load_config(template.get("memory_areas", []))

        logger.debug("Conpot debug info: S7 SSL/SZL: {0}".format(self.ssl_lists))
        logger.info("Conpot S7Comm initialized")

    @staticmethod
    def _recv_exact(sock, size):
        """Read exactly `size` bytes; returns None if the peer closed early."""
        buf = b""
        while len(buf) < size:
            chunk = sock.recv(size - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    @staticmethod
    def _wrap_s7(s7_packet):
        cotp = COTP_BASE_packet(0xF0, 0x80, s7_packet.pack()).pack()
        return TPKT(3, cotp).pack()

    def _log_s7(self, s7_packet, session):
        logger.info(
            "Received S7 packet: magic:%s pdu_type:%s reserved:%s req_id:%s param_len:%s "
            "data_len:%s result_inf:%s session_id:%s",
            s7_packet.magic,
            s7_packet.pdu_type,
            s7_packet.reserved,
            s7_packet.request_id,
            s7_packet.param_length,
            s7_packet.data_length,
            s7_packet.result_info,
            session.id,
        )

    def _handle_cotp_cr(self, sock, data, cotp_base_packet, session):
        cr = COTP_ConnectionRequest().dissect(cotp_base_packet.payload)
        logger.info(
            "Received COTP Connection Request: dst-ref:{0} src-ref:{1} dst-tsap:{2} src-tsap:{3} "
            "tpdu-size:{4}. ({5})".format(
                cr.dst_ref,
                cr.src_ref,
                cr.dst_tsap,
                cr.src_tsap,
                cr.tpdu_size,
                session.id,
            )
        )
        cc = COTP_ConnectionConfirm(
            cr.src_ref, cr.dst_ref, 0, cr.src_tsap, cr.dst_tsap, 0x0A
        ).assemble()
        response = TPKT(3, COTP_BASE_packet(0xD0, 0, cc).pack()).pack()
        sock.sendall(response)
        session.log_event(
            request=codecs.encode(data, "hex"), response=codecs.encode(response, "hex")
        )

    def _handle_s7(self, sock, data, cotp_base_packet, address, session):
        s7_packet = S7().parse(cotp_base_packet.trailer)
        self._log_s7(s7_packet, session)

        if s7_packet.pdu_type == 1 and s7_packet.param == 0xF0:
            # setup communication / PDU negotiation
            response = self._wrap_s7(
                S7(3, 0, s7_packet.request_id, 0, s7_packet.parameters)
            )
        else:
            result = s7_packet.handle(address[0], session=session)
            if result is None:
                logger.info(
                    "Unsupported S7 function 0x%02x. (%s)", s7_packet.param, session.id
                )
                session.log_event(
                    error="Unsupported S7 function: {0}".format(s7_packet.param)
                )
                return
            response_param, response_data = result
            # Job read/write and CPU stop/start -> Ack-Data (0x03); SZL/userdata -> 0x07
            if s7_packet.param in (0x04, 0x05, 0x28, 0x29):
                resp_pdu_type = 3
            else:
                resp_pdu_type = 7
            response = self._wrap_s7(
                S7(
                    resp_pdu_type,
                    0,
                    s7_packet.request_id,
                    0,
                    response_param,
                    response_data,
                )
            )
        sock.sendall(response)
        session.log_event(
            request=codecs.encode(data, "hex"), response=codecs.encode(response, "hex")
        )

    def handle(self, sock, address):
        sock.settimeout(self.timeout)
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
            while True:
                header = self._recv_exact(sock, 4)
                if header is None:
                    break

                version, _, length = unpack("!BBH", header)
                if version != 3 or length <= 4:
                    logger.info("S7 error: Invalid TPKT header")
                    session.log_event(error="S7 error: Invalid TPKT header")
                    break
                body = self._recv_exact(sock, length - 4)
                if body is None:
                    break
                data = header + body

                try:
                    tpkt_packet = TPKT().parse(data)
                    cotp_base_packet = COTP_BASE_packet().parse(tpkt_packet.payload)
                    if cotp_base_packet.tpdu_type == 0xE0:
                        self._handle_cotp_cr(sock, data, cotp_base_packet, session)
                    elif cotp_base_packet.tpdu_type == 0xF0:
                        self._handle_s7(sock, data, cotp_base_packet, address, session)
                    else:
                        logger.info(
                            "Received unknown COTP TPDU: {0}".format(
                                cotp_base_packet.tpdu_type
                            )
                        )
                        session.log_event(
                            error="Received unknown COTP TPDU: {0}".format(
                                cotp_base_packet.tpdu_type
                            )
                        )
                except (ParseException, AssembleException) as e:
                    # malformed or unsupported request; keep the connection alive
                    logger.info("S7 parse error: %s. (%s)", e, session.id)
                    session.log_event(error="S7 parse error: {0}".format(e))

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
            try:
                sock.close()
            except OSError:
                pass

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
