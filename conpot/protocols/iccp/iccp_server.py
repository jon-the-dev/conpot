# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""ICCP / TASE.2 (IEC 60870-6) called-endpoint honeypot over ISO-on-TCP."""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from struct import unpack

import conpot.core as conpot_core
from conpot.core.protocol_wrapper import conpot_protocol
from conpot.protocols.iccp.cotp import (
    TPDU_CC,
    TPDU_CR,
    TPDU_DT,
    COTP,
    COTPConnection,
    COTPError,
    pack_dt_tpkt,
)
from conpot.protocols.iccp.iso_upper import (
    build_initiate_accept,
    extract_mms_pdu,
    is_session_connect,
    wrap_presentation_user,
    wrap_session_data,
)
from conpot.protocols.iccp.mms import (
    ACCESS_DENIED,
    CLASS_DOMAIN,
    CLASS_NAMED_VARIABLE,
    ERROR_OBJECT_NON_EXISTENT,
    OBJECT_NON_EXISTENT,
    REJECT_INVALID_PDU,
    REJECT_UNKNOWN_PDU_TYPE,
    REJECT_UNRECOGNIZED_SERVICE,
    SVC_GET_NAME_LIST,
    SVC_IDENTIFY,
    SVC_READ,
    SVC_WRITE,
    ConfirmedRequest,
    NameListRequest,
    PointValue,
    build_conclude_response,
    build_confirmed_error,
    build_get_name_list_response,
    build_identify_response,
    build_read_response,
    build_reject,
    build_write_response,
    parse_get_name_list,
    parse_mms_pdu,
    parse_read_variable_names,
    parse_write,
)
from conpot.protocols.iccp.tpkt import TPKT, TPKTError
from conpot.utils.asyncio_serve import serve_tcp_sync_handler

logger = logging.getLogger(__name__)

# Bytes of a request, and characters of a decoded field, kept in the session log
LOG_LIMIT = 2048
# User data per DT TPDU when the peer proposed no TPDU size
DEFAULT_TPDU_DATA = 1021


@conpot_protocol
class ICCPServer(object):
    def __init__(self, template, template_directory, args):
        self.template = template
        self.timeout = float(template.get("timeout", 5))
        self.vendor = str(template.get("vendor", "Conpot"))
        self.model = str(template.get("model", "ICCP-TASE2"))
        self.revision = str(template.get("revision", "1.0"))
        self.domain = str(template.get("domain", "VCC"))
        self.points: dict[str, PointValue] = {}
        for entry in template.get("points", []) or []:
            name = str(entry["name"])
            kind = str(entry.get("type", "integer"))
            if kind == "boolean":
                value = bool(entry.get("value", False))
            elif kind == "float":
                value = float(entry.get("value", 0.0))
            elif kind in ("string", "bitstring"):
                value = str(entry.get("value", ""))
                if kind == "bitstring" and (not value or value.strip("01")):
                    raise ValueError(f"bitstring {name} needs a value of 0s and 1s")
            elif kind == "timestamp":
                value = float(entry.get("value", time.time()))
            else:
                kind = "integer"
                value = int(entry.get("value", 0))
            self._add_point(PointValue(name=name, kind=kind, value=value))
        self.databus = conpot_core.get_databus()
        self.server = None
        logger.info("Conpot ICCP/TASE.2 initialized (domain=%s)", self.domain)

    def _add_point(self, point: PointValue) -> None:
        """Store a point and the structures its IEC 61850 name (LN$FC$DO$..) implies."""
        self.points[point.name] = point
        parent_name = point.name.rpartition("$")[0]
        if not parent_name:
            return
        parent = self.points.get(parent_name)
        if parent is None:
            parent = PointValue(name=parent_name, kind="structure", value=[])
            self._add_point(parent)
        elif parent.kind != "structure":
            raise ValueError(f"{parent_name} has a value and members")
        parent.value.append(point)

    def _recv_exact(self, sock: socket.socket, size: int) -> bytes:
        """Read ``size`` bytes, or fewer on EOF, within one timeout.

        MSG_WAITALL is not enough: a socket with a timeout is non-blocking, so on
        Linux it returns whatever has arrived.
        """
        deadline = time.monotonic() + self.timeout
        data = b""
        while len(data) < size:
            sock.settimeout(max(deadline - time.monotonic(), 0.001))
            chunk = sock.recv(size - len(data))
            if not chunk:
                break
            data += chunk
        sock.settimeout(self.timeout)
        return data

    def _recv_tpkt(self, sock: socket.socket) -> bytes | None:
        header = self._recv_exact(sock, 4)
        if not header:
            return None
        if len(header) < 4:
            raise TPKTError("short TPKT header")
        _, _, length = unpack("!BBH", header)
        if length < 4:
            raise TPKTError("invalid TPKT length")
        rest = self._recv_exact(sock, length - 4)
        if len(rest) < length - 4:
            raise TPKTError("short TPKT payload")
        return header + rest

    def _send_user_data(
        self, sock: socket.socket, user_data: bytes, tpdu_data: int
    ) -> bytes:
        """Send Session user data, split into DT TPDUs of the negotiated size."""
        chunks = [
            user_data[i : i + tpdu_data] for i in range(0, len(user_data), tpdu_data)
        ]
        packed = b"".join(
            pack_dt_tpkt(chunk, eot=number == len(chunks))
            for number, chunk in enumerate(chunks, 1)
        )
        sock.sendall(packed)
        return packed

    def _name_list_response(self, invoke_id: int, request: NameListRequest) -> bytes:
        if request.scope == "vmd":
            names = [self.domain] if request.object_class == CLASS_DOMAIN else []
        elif request.scope == "domain" and request.domain != self.domain:
            return build_confirmed_error(invoke_id, ERROR_OBJECT_NON_EXISTENT)
        elif request.object_class == CLASS_NAMED_VARIABLE:
            names = sorted(self.points.keys())
        else:
            names = []
        if request.continue_after:
            if request.continue_after not in names:
                return build_confirmed_error(invoke_id, ERROR_OBJECT_NON_EXISTENT)
            names = names[names.index(request.continue_after) + 1 :]
        return build_get_name_list_response(invoke_id, names)

    def _find_point(self, domain: str | None, item: str) -> PointValue | None:
        if domain and domain != self.domain:
            return None
        return self.points.get(item)

    def _confirmed_response(self, req: ConfirmedRequest) -> tuple[bytes, dict]:
        """Return the response to a confirmed request and its decoded fields to log."""

        def joined(refs):
            names = ", ".join(f"{domain or ''}/{item}" for domain, item in refs)
            return names[:LOG_LIMIT]

        if req.service == SVC_IDENTIFY:
            response = build_identify_response(
                req.invoke_id, self.vendor, self.model, self.revision
            )
            return response, {"service": "mms_identify"}
        if req.service == SVC_GET_NAME_LIST:
            request = parse_get_name_list(req.body)
            return self._name_list_response(req.invoke_id, request), {
                "service": "mms_get_name_list",
                "object_class": request.object_class,
                "domain": (request.domain or "")[:LOG_LIMIT],
            }
        if req.service == SVC_READ:
            refs = parse_read_variable_names(req.body)
            # No parseable names: answer with a single access error
            results = [self._find_point(*ref) for ref in refs] or [None]
            return build_read_response(req.invoke_id, results), {
                "service": "mms_read",
                "variables": joined(refs),
            }
        if req.service == SVC_WRITE:
            refs, data = parse_write(req.body)
            # Nothing is writable. Status-only controls have no CO branch, so an
            # operate request addresses an object that does not exist.
            errors = [
                OBJECT_NON_EXISTENT if self._find_point(*ref) is None else ACCESS_DENIED
                for ref in refs
            ]
            return build_write_response(req.invoke_id, errors), {
                "service": "mms_write",
                "variables": joined(refs),
                "values": data[:LOG_LIMIT].hex(),
            }
        return build_reject(REJECT_UNRECOGNIZED_SERVICE, req.invoke_id), {
            "service": f"mms_service_{req.service}"
        }

    def _handle_mms(
        self,
        sock: socket.socket,
        session,
        user: bytes,
        mms_pdu: bytes,
        raw: bytes,
        tpdu,
    ) -> None:
        request = raw[:LOG_LIMIT].hex()
        error = None
        try:
            kind, payload = parse_mms_pdu(mms_pdu)
            if kind == "initiate_request":
                packed = self._send_user_data(sock, build_initiate_accept(user), tpdu)
                session.log_event(
                    event_type="REQUEST",
                    request=request,
                    response=packed.hex(),
                    service="mms_initiate",
                )
                return
            if kind == "conclude_request":
                response, decoded = build_conclude_response(), {
                    "service": "mms_conclude"
                }
            elif kind == "confirmed_request":
                response, decoded = self._confirmed_response(payload)
            else:
                error = "unsupported_mms_pdu"
                response, decoded = build_reject(REJECT_UNKNOWN_PDU_TYPE), {}
        except ValueError as exc:
            error = f"invalid_mms_pdu: {exc}"
            response, decoded = build_reject(REJECT_INVALID_PDU), {}

        self._send_user_data(
            sock, wrap_session_data(wrap_presentation_user(response)), tpdu
        )
        session.log_event(
            event_type="REQUEST",
            request=request,
            response=response[:LOG_LIMIT].hex(),
            error=error,
            **decoded,
        )

    def handle(self, sock, addr):
        sock.settimeout(self.timeout)
        session = conpot_core.get_session(
            "iccp",
            addr[0],
            addr[1],
            sock.getsockname()[0],
            sock.getsockname()[1],
        )
        logger.info(
            "New ICCP connection from %s:%s. (%s)", addr[0], addr[1], session.id
        )
        session.log_event(event_type="NEW_CONNECTION")
        associated = False
        tpdu_data = DEFAULT_TPDU_DATA

        try:
            while True:
                try:
                    raw = self._recv_tpkt(sock)
                except TPKTError as exc:
                    logger.debug("ICCP framing error from %s: %s", addr, exc)
                    session.log_event(error=str(exc))
                    break
                if raw is None:
                    break
                try:
                    tpkt = TPKT().parse(raw)
                    cotp = COTP().parse(tpkt.payload)
                except (TPKTError, COTPError) as exc:
                    logger.debug("ICCP framing error from %s: %s", addr, exc)
                    session.log_event(error=str(exc))
                    break

                if cotp.tpdu_type == TPDU_CR:
                    try:
                        cr = COTPConnection(tpdu_size=0).dissect(cotp.payload)
                    except COTPError as exc:
                        logger.debug("ICCP framing error from %s: %s", addr, exc)
                        session.log_event(error=str(exc))
                        break
                    cc = COTPConnection(
                        dst_ref=cr.src_ref,
                        src_ref=0x0001,
                        opt_field=0,
                        src_tsap=cr.dst_tsap,
                        dst_tsap=cr.src_tsap,
                    )
                    cc_payload = cc.assemble_cc()
                    if 7 <= cr.tpdu_size <= 13:
                        # Accept the proposed size (2^n, with a 3-byte DT header)
                        cc_payload += bytes([0xC0, 1, cr.tpdu_size])
                        tpdu_data = 2**cr.tpdu_size - 3
                    cc_tpdu = COTP(tpdu_type=TPDU_CC, payload=cc_payload).pack()
                    sock.sendall(TPKT(payload=cc_tpdu).pack())
                    session.log_event(
                        event_type="REQUEST",
                        request=raw[:LOG_LIMIT].hex(),
                        response=TPKT(payload=cc_tpdu).pack().hex(),
                        service="cotp_cr",
                    )
                    continue

                if cotp.tpdu_type != TPDU_DT:
                    session.log_event(
                        event_type="REQUEST",
                        request=raw[:LOG_LIMIT].hex(),
                        error=f"unsupported_cotp_{cotp.tpdu_type:#x}",
                    )
                    break

                user = cotp.trailer if cotp.trailer else cotp.payload
                # DT user data sits after the 3-byte DT header; our parser puts
                # remaining bytes in trailer when length==2.
                if not user and cotp.payload:
                    user = cotp.payload

                if is_session_connect(user) or not associated:
                    mms = extract_mms_pdu(user)
                    if mms is not None:
                        self._handle_mms(sock, session, user, mms, raw, tpdu_data)
                        associated = True
                        continue
                    if is_session_connect(user):
                        # CONNECT without extractable MMS — still send accept.
                        accept = build_initiate_accept(user)
                        packed = self._send_user_data(sock, accept, tpdu_data)
                        associated = True
                        session.log_event(
                            event_type="REQUEST",
                            request=raw[:LOG_LIMIT].hex(),
                            response=packed.hex(),
                            service="mms_initiate",
                        )
                        continue

                mms = extract_mms_pdu(user)
                if mms is None:
                    session.log_event(
                        event_type="REQUEST",
                        request=raw[:LOG_LIMIT].hex(),
                        error="mms_pdu_not_found",
                    )
                    continue
                self._handle_mms(sock, session, user, mms, raw, tpdu_data)

        except socket.timeout:
            logger.debug("ICCP timeout from %s:%s (%s)", addr[0], addr[1], session.id)
        except socket.error as err:
            logger.debug(
                "ICCP socket error from %s:%s (%s): %s",
                addr[0],
                addr[1],
                session.id,
                err,
            )
        finally:
            session.log_event(event_type="CONNECTION_LOST")
            try:
                sock.close()
            except Exception:
                pass

    async def start(self, host, port):
        self._stop = asyncio.Event()
        self._ready = asyncio.Event()
        await serve_tcp_sync_handler(
            host,
            port,
            self,
            stop_event=self._stop,
            ready_event=self._ready,
            name="ICCPServer",
        )

    def stop(self):
        if hasattr(self, "_stop"):
            self._stop.set()
