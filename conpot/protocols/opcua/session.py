# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# OPC UA TCP framing + UaProcessor session loop. Framing follows asyncua 2.0.1
# OPCUAProtocol but keeps Conpot's multi-connection accept model and
# attack-session logging. Does not use BinaryServer.

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from asyncua import ua
from asyncua.common.connection import TransportLimits
from asyncua.common.utils import Buffer, NotEnoughData
from asyncua.server.internal_server import InternalServer
from asyncua.server.uaprocessor import UaProcessor
from asyncua.ua.ua_binary import (
    header_from_binary,
    nodeid_from_binary,
    struct_from_binary,
    uatcp_to_binary,
)

from conpot.protocols.opcua.internal_server import MAX_LOGGED_BYTES, printable
from conpot.protocols.opcua.limits import (
    LOGIN_TIMEOUT,
    MAX_PUBLISH_REQUESTS,
    MIN_SEND_BUFFER,
    BoundedBuffer,
    Connection,
)

logger = logging.getLogger(__name__)

_PEER_DISCONNECT = (
    ConnectionResetError,
    ConnectionAbortedError,
    BrokenPipeError,
    asyncio.IncompleteReadError,
)

# ObjectIds for DefaultBinary request encodings → short service names.
_SERVICE_NAMES = {
    ua.ObjectIds.FindServersRequest_Encoding_DefaultBinary: "FindServers",
    ua.ObjectIds.GetEndpointsRequest_Encoding_DefaultBinary: "GetEndpoints",
    ua.ObjectIds.CreateSessionRequest_Encoding_DefaultBinary: "CreateSession",
    ua.ObjectIds.ActivateSessionRequest_Encoding_DefaultBinary: "ActivateSession",
    ua.ObjectIds.CloseSessionRequest_Encoding_DefaultBinary: "CloseSession",
    ua.ObjectIds.BrowseRequest_Encoding_DefaultBinary: "Browse",
    ua.ObjectIds.BrowseNextRequest_Encoding_DefaultBinary: "BrowseNext",
    ua.ObjectIds.ReadRequest_Encoding_DefaultBinary: "Read",
    ua.ObjectIds.WriteRequest_Encoding_DefaultBinary: "Write",
    ua.ObjectIds.CreateSubscriptionRequest_Encoding_DefaultBinary: "CreateSubscription",
    ua.ObjectIds.DeleteSubscriptionsRequest_Encoding_DefaultBinary: "DeleteSubscriptions",
    ua.ObjectIds.PublishRequest_Encoding_DefaultBinary: "Publish",
    ua.ObjectIds.CreateMonitoredItemsRequest_Encoding_DefaultBinary: "CreateMonitoredItems",
    ua.ObjectIds.DeleteMonitoredItemsRequest_Encoding_DefaultBinary: "DeleteMonitoredItems",
    ua.ObjectIds.CallRequest_Encoding_DefaultBinary: "Call",
    ua.ObjectIds.RegisterNodesRequest_Encoding_DefaultBinary: "RegisterNodes",
    ua.ObjectIds.UnregisterNodesRequest_Encoding_DefaultBinary: "UnregisterNodes",
}


def _is_peer_disconnect(exc: BaseException) -> bool:
    if isinstance(exc, _PEER_DISCONNECT):
        return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (104, 32, 54):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return bool(exc.exceptions) and all(
            _is_peer_disconnect(inner) for inner in exc.exceptions
        )
    return False


class WriterTransport:
    """Duck-typed asyncio transport for UaProcessor over StreamWriter."""

    def __init__(self, writer: asyncio.StreamWriter):
        self._writer = writer

    def write(self, data: bytes) -> None:
        self._writer.write(data)

    def close(self) -> None:
        try:
            self._writer.close()
        except Exception:
            pass

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return self._writer.get_extra_info(name, default)

    def is_closing(self) -> bool:
        return self._writer.is_closing()


class LoggingUaProcessor(UaProcessor):
    """UaProcessor that records service names on the Conpot attack session."""

    def __init__(
        self,
        internal_server: InternalServer,
        transport,
        limits: TransportLimits,
        session,
    ):
        super().__init__(internal_server, transport, limits)
        self._conpot_session = session
        self._policies = []

    def set_policies(self, policies):
        self._policies = policies
        super().set_policies(policies)

    @property
    def max_recv_buffer(self) -> int:
        """Return asyncua's active per-chunk receive limit for this connection."""
        return self._limits.max_recv_buffer

    async def process(self, header, body):
        if header.MessageType == ua.MessageType.Hello:
            self._conpot_session.log_event(event_type="REQUEST", request="Hello")
            hello = struct_from_binary(ua.Hello, body.copy())
            if hello.ReceiveBufferSize < MIN_SEND_BUFFER:
                raise ua.uaerrors.BadTcpInternalError()
        elif header.MessageType == ua.MessageType.SecureOpen:
            self._open_request(body)
        elif header.MessageType == ua.MessageType.SecureClose:
            self._conpot_session.log_event(
                event_type="REQUEST", request="CloseSecureChannel"
            )
        return await super().process(header, body)

    def _open_request(self, body):
        """Log the security a client asks for and refuse a policy not offered."""
        algorithm = struct_from_binary(ua.AsymmetricAlgorithmHeader, body.copy())
        uri = algorithm.SecurityPolicyURI or ""
        event = {"security_policy": printable(uri)}
        if algorithm.SenderCertificate:
            event["client_certificate"] = algorithm.SenderCertificate[
                :MAX_LOGGED_BYTES
            ].hex()
        self._conpot_session.log_event(
            event_type="REQUEST", request="OpenSecureChannel", **event
        )
        if not any(policy.matches(uri) for policy in self._policies):
            raise ua.uaerrors.BadSecurityPolicyRejected()

    def open_secure_channel(self, algohdr, seqhdr, body):
        super().open_secure_channel(algohdr, seqhdr, BoundedBuffer(bytes(body)))

    def publish_request_limit(self, subscription_count):
        return MAX_PUBLISH_REQUESTS

    def idle_timeout(self, read_timeout):
        """Seconds without a request before the connection is dropped.

        A subscriber has nothing to say while its values don't change.
        """
        if self.session is not None and self.session.subscriptions():
            return max(read_timeout, self.session.session_timeout)
        return read_timeout

    async def _drop_session(self):
        """Close the session a second CreateSession would make unreachable."""
        if self.session is not None:
            if self._session_watchdog_task is not None:
                self._session_watchdog_task.cancel()
            await self.session.close_session()
            self.session = None

    async def process_message(self, seqhdr, body):
        service = None
        body = BoundedBuffer(bytes(body))
        raw = bytes(body)[:MAX_LOGGED_BYTES]
        peek = Buffer(bytes(body))
        try:
            typeid = nodeid_from_binary(peek)
            service = _SERVICE_NAMES.get(typeid.Identifier, f"Service:{typeid}")
            self._conpot_session.log_event(
                event_type="REQUEST", request=printable(service)
            )
        except Exception:
            logger.debug("Could not peek OPC UA service typeid", exc_info=True)
        if service == "CreateSession":
            await self._drop_session()
        try:
            return await super().process_message(seqhdr, body)
        except ua.UaError as exc:
            # asyncua answers these itself, except in the request header.
            code = getattr(exc, "code", ua.StatusCodes.BadDecodingError)
            fault = ua.ServiceFault()
            fault.ResponseHeader.ServiceResult = ua.StatusCode(code)
            self.send_response(0, seqhdr, fault)
            return True
        finally:
            self._log_login()
            if body.error is not None:
                self._conpot_session.log_event(
                    event_type="MALFORMED", request=raw.hex(), error=body.error
                )

    def _log_login(self):
        login = getattr(self.session, "login", None)
        if login is not None:
            self.session.login = None
            self._conpot_session.log_event(
                event_type="REQUEST", request="Login", **login
            )


def send_error(writer, code) -> ua.StatusCode:
    status = ua.StatusCode(code)
    error = ua.ErrorMessage(status, status.name)
    writer.write(uatcp_to_binary(ua.MessageType.Error, error))
    return status


def _refuse_message(writer, session, header, frame, exc) -> None:
    """Tell the client why its message ends the connection (OPC 10000-6, 7.1.5)."""
    if isinstance(exc, ua.UaStatusCodeError):
        code = exc.code
    elif header.MessageType in (ua.MessageType.Hello, ua.MessageType.Error):
        code = ua.StatusCodes.BadTcpInternalError
    else:
        # One answer for every other failure, so it does not help an oracle.
        code = ua.StatusCodes.BadSecurityChecksFailed
    status = send_error(writer, code)
    logger.warning("OPC UA message refused: %s, %r (%s)", status.name, exc, session.id)
    session.log_event(
        event_type="MALFORMED",
        request=frame[:MAX_LOGGED_BYTES].hex(),
        error=status.name,
    )


async def run_opcua_session(
    *,
    iserver: InternalServer,
    policies: list,
    limits: TransportLimits,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    session,
    read_timeout: float,
    stop_event: asyncio.Event | None = None,
    connection: Connection | None = None,
) -> None:
    """Read UA TCP frames and feed UaProcessor until disconnect or timeout."""
    transport = WriterTransport(writer)
    processor = LoggingUaProcessor(iserver, transport, limits, session)
    processor.set_policies(policies)
    buffer = bytearray()
    login_deadline = time.monotonic() + LOGIN_TIMEOUT

    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            logged_in = processor.session is not None and (
                processor.session.is_activated()
            )
            if connection is not None:
                connection.logged_in = logged_in
            if not logged_in and time.monotonic() > login_deadline:
                logger.info("OPC UA client never logged in. (%s)", session.id)
                break
            try:
                chunk = await asyncio.wait_for(
                    reader.read(65535), timeout=processor.idle_timeout(read_timeout)
                )
            except asyncio.TimeoutError:
                logger.info("OPC UA idle timeout. (%s)", session.id)
                break
            except Exception as exc:
                if _is_peer_disconnect(exc):
                    break
                raise
            if not chunk:
                break

            buffer.extend(chunk)
            while buffer:
                try:
                    view = Buffer(buffer)
                    header = header_from_binary(view)
                except NotEnoughData:
                    break
                if header.packet_size <= header.header_size:
                    logger.warning(
                        "Malformed OPC UA header from client (%s)", session.id
                    )
                    return
                needed = header.packet_size
                receive_limit = processor.max_recv_buffer
                if needed > receive_limit:
                    logger.warning(
                        "OPC UA frame exceeds receive buffer limit (%s > %s). (%s)",
                        needed,
                        receive_limit,
                        session.id,
                    )
                    session.log_event(
                        event_type="REQUEST",
                        request="OversizedFrame",
                        packet_size=needed,
                        receive_buffer_limit=receive_limit,
                    )
                    error = ua.ErrorMessage(
                        ua.StatusCode(ua.StatusCodes.BadTcpMessageTooLarge),
                        "Message size exceeds the negotiated receive buffer limit",
                    )
                    writer.write(uatcp_to_binary(ua.MessageType.Error, error))
                    await writer.drain()
                    return
                if len(buffer) < needed:
                    break
                frame = bytes(buffer[:needed])
                body = Buffer(frame, header.header_size, header.body_size)
                try:
                    keep_going = await processor.process(header, body)
                except Exception as exc:
                    if _is_peer_disconnect(exc):
                        return
                    _refuse_message(writer, session, header, buffer[:needed], exc)
                    return
                del buffer[:needed]
                if not keep_going:
                    return
                try:
                    await asyncio.wait_for(writer.drain(), timeout=read_timeout)
                except asyncio.TimeoutError:
                    logger.info("OPC UA client stopped reading. (%s)", session.id)
                    return
                except Exception as exc:
                    if _is_peer_disconnect(exc):
                        return
                    raise
                if (
                    header.MessageType == ua.MessageType.Hello
                    and processor.max_recv_buffer < header.header_size
                ):
                    logger.warning(
                        "OPC UA negotiated receive limit is unusable (%s). (%s)",
                        processor.max_recv_buffer,
                        session.id,
                    )
                    session.log_event(
                        event_type="REQUEST",
                        request="UnusableReceiveBuffer",
                        receive_buffer_limit=processor.max_recv_buffer,
                    )
                    error = ua.ErrorMessage(
                        ua.StatusCode(ua.StatusCodes.BadTcpMessageTooLarge),
                        "Negotiated receive buffer cannot hold a UA TCP header",
                    )
                    writer.write(uatcp_to_binary(ua.MessageType.Error, error))
                    await writer.drain()
                    return
    finally:
        try:
            await processor.close()
        except Exception:
            logger.debug("OPC UA processor close failed", exc_info=True)
