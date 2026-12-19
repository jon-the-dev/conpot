# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Logix tag services, CIP connections and Multiple Service Packet.

Wire formats follow the cm-ethernetip and pycomm3 libraries. The comments marked
UNVERIFIED are choices that have not been compared with a real controller.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass

from ethernetip.cip import standard_services as std
from ethernetip.cip.attribute import AttributeAccess, CipAttribute
from ethernetip.cip.cip_class import CipClass
from ethernetip.cip.data_types import CipDataType
from ethernetip.cip.dispatcher import CipDispatcher
from ethernetip.cip.path import CipPath
from ethernetip.cip.service import CipServiceDefinition, CipServiceResponse
from ethernetip.cip.status import (
    ATTRIBUTE_NOT_SUPPORTED,
    NOT_ENOUGH_DATA,
    PATH_DESTINATION_UNKNOWN,
    PATH_SEGMENT_ERROR,
    SERVICE_NOT_SUPPORTED,
    TOO_MUCH_DATA,
    CipStatus,
)
from ethernetip.connections.forward_open_request import ForwardOpenRequest

from conpot.protocols.enip.enip_decode import (
    CONNECTION_MANAGER,
    MESSAGE_ROUTER,
    MULTIPLE_SERVICE,
    UNCONNECTED_SEND,
    WRITE_TAG,
    WRITE_TAG_FRAGMENTED,
    split_request,
    split_services,
    unwrap_unconnected_send,
)

READ_TAG = 0x4C
READ_TAG_FRAGMENTED = 0x52
GET_INSTANCE_ATTRIBUTE_LIST = 0x55
FORWARD_OPEN = 0x54
LARGE_FORWARD_OPEN = 0x5B
FORWARD_CLOSE = 0x4E

SYMBOL_CLASS = 0x6B
PROGRAM_NAME_CLASS = 0x64

PARTIAL_TRANSFER = 0x06
REPLY_TOO_LARGE = 0x11
EMBEDDED_SERVICE_ERROR = 0x1E
CONNECTION_FAILURE = 0x01
GENERAL_ERROR = 0xFF
# Extended codes of CONNECTION_FAILURE
CONNECTION_IN_USE = 0x0100
TRANSPORT_NOT_SUPPORTED = 0x0103
CONNECTION_NOT_FOUND = 0x0107
OUT_OF_CONNECTIONS = 0x011A
# Extended codes of GENERAL_ERROR
BEYOND_END = 0x2105
WRONG_TAG_TYPE = 0x2107

# Open CIP connections per encapsulation session. One TCP client has one session.
MAX_CONNECTIONS = 16
# Services in one Multiple Service Packet, and the size of the combined reply.
MAX_SERVICES = 100
MAX_PACKET_REPLY = 4000
MAX_PATH_BYTES = 256
# Tag bytes or tag list bytes in one reply; the client asks again for the rest.
MAX_REPLY_DATA = 480
MAX_LIST_ATTRIBUTES = 16

# Symbol attribute 6 flag of a tag that is not an alias.
_BASE_TAG = 1 << 26
_STRING_PREFIX = {CipDataType.SHORT_STRING: 1, CipDataType.STRING: 2}


def _error(service: int, status: int, *extended: int) -> CipServiceResponse:
    return CipServiceResponse.error(service, CipStatus.error(status, *extended))


def _encode(response: CipServiceResponse) -> bytes:
    buf = bytearray(4 + 2 * len(response.status.additional_status))
    response.encode(buf)
    return bytes(buf)


def _store(attribute: CipAttribute, value: bytes) -> int:
    """Replace a tag value without ever changing its size. Returns a CIP status."""
    if len(value) > attribute.data_length:
        return TOO_MUCH_DATA
    prefix = _STRING_PREFIX.get(attribute.data_type)
    if prefix is not None:
        if len(value) < prefix + int.from_bytes(value[:prefix], "little"):
            return NOT_ENOUGH_DATA
        value = value.ljust(attribute.data_length, b"\0")
    elif len(value) < attribute.data_length:
        return NOT_ENOUGH_DATA
    attribute.set_data(value)
    return 0


def _set_attribute_single(instance, request) -> CipServiceResponse:
    attribute = instance.get_attribute(request.path.attribute_id)
    if attribute is None or AttributeAccess.SET_SINGLE not in attribute.access:
        return std.handle_set_attribute_single(instance, request)
    status = _store(attribute, request.data)
    if status:
        return _error(request.service_code, status)
    return CipServiceResponse.success(request.service_code)


def create_tag_class(class_id: int) -> CipClass:
    """CIP class for template tags, whose values keep the size set by the template."""
    cip_class = CipClass(class_id, "TagClass_%d" % class_id)
    cip_class.add_standard_instance_services()
    cip_class.add_instance_service(
        CipServiceDefinition(
            std.SET_ATTRIBUTE_SINGLE, "Set_Attribute_Single", _set_attribute_single
        )
    )
    return cip_class


@dataclass(frozen=True)
class LogixTag:
    """A tag name for the value held by a CIP attribute."""

    instance_id: int
    name: str
    attribute: CipAttribute
    element_size: int

    @property
    def elements(self) -> int:
        return self.attribute.data_length // self.element_size

    def list_field(self, attribute_id: int) -> bytes | None:
        """Encode one Symbol Object attribute for the tag list."""
        dimension = self.elements if self.elements > 1 else 0
        match attribute_id:
            case 1:
                name = self.name.encode("ascii", errors="replace")
                return struct.pack("<H", len(name)) + name
            case 2:
                is_array = 1 if dimension else 0
                return struct.pack("<H", int(self.attribute.data_type) | is_array << 13)
            case 3 | 5:
                # Memory addresses. UNVERIFIED: a controller reports real ones.
                return bytes(4)
            case 6:
                return struct.pack("<I", _BASE_TAG)
            case 7:
                return struct.pack("<H", self.element_size)
            case 8:
                return struct.pack("<III", dimension, 0, 0)
            case 10:
                return b"\x00"  # external access: read/write
        return None


class LogixDispatcher(CipDispatcher):
    """CIP dispatcher that also serves the template tags by name."""

    def __init__(self, program_name: str):
        super().__init__()
        self.tags: list[LogixTag] = []
        self._by_name: dict[str, LogixTag] = {}

        for class_id, name in (
            (MESSAGE_ROUTER, "Message Router"),
            (CONNECTION_MANAGER, "Connection Manager"),
        ):
            cip_class = CipClass(class_id, name)
            cip_class.create_instance(1)
            self.register_class(cip_class)

        # pycomm3 reads the controller name from here and gives up without it.
        program = CipClass(PROGRAM_NAME_CLASS, "Program Name")
        program.add_standard_instance_services()
        text = program_name.encode("ascii", errors="replace")
        program.create_instance(1).add_attribute(
            CipAttribute(
                1,
                CipDataType.STRING,
                AttributeAccess.GET_SINGLE | AttributeAccess.GET_ALL,
                struct.pack("<H", len(text)) + text,
            )
        )
        self.register_class(program)

    def add_tag(self, name: str, attribute: CipAttribute, element_size: int) -> None:
        tag = LogixTag(len(self.tags) + 1, name, attribute, element_size)
        self.tags.append(tag)
        self._by_name[name.lower()] = tag

    def on_unhandled(
        self,
        service_code: int,
        path: CipPath,
        data: bytes,
        default_status: int = PATH_DESTINATION_UNKNOWN,
    ) -> CipServiceResponse:
        if path.class_id == SYMBOL_CLASS and path.symbolic_name is None:
            instance = path.instance_id or 0
            if service_code == GET_INSTANCE_ATTRIBUTE_LIST:
                return self._list_tags(service_code, instance, data)
            tag = self.tags[instance - 1] if 0 < instance <= len(self.tags) else None
        elif path.class_id is None and path.symbolic_name is not None:
            tag = self._by_name.get(path.symbolic_name.lower())
        else:
            return super().on_unhandled(service_code, path, data, default_status)

        if tag is None:
            return _error(service_code, PATH_DESTINATION_UNKNOWN)
        if service_code in (READ_TAG, READ_TAG_FRAGMENTED):
            return _read_tag(tag, service_code, path.element_id or 0, data)
        if service_code in (WRITE_TAG, WRITE_TAG_FRAGMENTED):
            return _write_tag(tag, service_code, path.element_id or 0, data)
        return _error(service_code, SERVICE_NOT_SUPPORTED)

    def _list_tags(self, service: int, start: int, data: bytes) -> CipServiceResponse:
        if len(data) < 2:
            return _error(service, NOT_ENOUGH_DATA)
        (count,) = struct.unpack_from("<H", data)
        if len(data) < 2 + 2 * count:
            return _error(service, NOT_ENOUGH_DATA)
        if count > MAX_LIST_ATTRIBUTES:
            return _error(service, TOO_MUCH_DATA)
        attributes = struct.unpack_from("<%dH" % count, data, 2)

        records = b""
        for tag in self.tags[max(start - 1, 0) :]:
            fields = [tag.list_field(attribute) for attribute in attributes]
            if None in fields:
                # UNVERIFIED: status for a symbol attribute that is not supported.
                return _error(service, ATTRIBUTE_NOT_SUPPORTED)
            record = struct.pack("<I", tag.instance_id) + b"".join(fields)
            if records and len(records) + len(record) > MAX_REPLY_DATA:
                return CipServiceResponse(
                    service | 0x80, CipStatus.error(PARTIAL_TRANSFER), records
                )
            records += record
        return CipServiceResponse.success(service, records)


def _read_tag(
    tag: LogixTag, service: int, element: int, data: bytes
) -> CipServiceResponse:
    fragmented = service == READ_TAG_FRAGMENTED
    if len(data) < (6 if fragmented else 2):
        return _error(service, NOT_ENOUGH_DATA)
    (count,) = struct.unpack_from("<H", data)
    offset = struct.unpack_from("<I", data, 2)[0] if fragmented else 0
    if element + count > tag.elements or offset > count * tag.element_size:
        return _error(service, GENERAL_ERROR, BEYOND_END)

    start = element * tag.element_size
    value = bytes(tag.attribute.data[start : start + count * tag.element_size])
    chunk = value[offset : offset + MAX_REPLY_DATA]
    partial = offset + len(chunk) < len(value)
    return CipServiceResponse(
        service | 0x80,
        CipStatus.error(PARTIAL_TRANSFER if partial else 0),
        struct.pack("<H", tag.attribute.data_type) + chunk,
    )


def _write_tag(
    tag: LogixTag, service: int, element: int, data: bytes
) -> CipServiceResponse:
    fragmented = service == WRITE_TAG_FRAGMENTED
    header = 8 if fragmented else 4
    if len(data) < header:
        return _error(service, NOT_ENOUGH_DATA)
    data_type, count = struct.unpack_from("<HH", data)
    offset = struct.unpack_from("<I", data, 4)[0] if fragmented else 0
    payload = data[header:]
    if data_type != tag.attribute.data_type:
        return _error(service, GENERAL_ERROR, WRONG_TAG_TYPE)
    size = count * tag.element_size
    if element + count > tag.elements or (fragmented and offset + len(payload) > size):
        return _error(service, GENERAL_ERROR, BEYOND_END)

    if not fragmented:
        # Ignore bytes after the value: pycomm3 1.2.16 appends a copy of the request
        # to a single write, and relies on the controller not minding.
        prefix = _STRING_PREFIX.get(tag.attribute.data_type)
        if prefix is not None:
            size = prefix + int.from_bytes(payload[:prefix], "little")
        if len(payload) < size:
            return _error(service, NOT_ENOUGH_DATA)
        payload = payload[:size]
    value = payload
    if fragmented or tag.elements > 1:
        value = bytearray(tag.attribute.data)
        start = element * tag.element_size + offset
        value[start : start + len(payload)] = payload
    status = _store(tag.attribute, bytes(value))
    if status:
        return _error(service, status)
    return CipServiceResponse.success(service)


@dataclass(frozen=True)
class CipConnection:
    serial: tuple[int, int, int]
    to_connection_id: int


class MessageRouter:
    """Runs CIP requests, including those that carry or need other requests."""

    def __init__(self, dispatcher: CipDispatcher):
        self.dispatcher = dispatcher
        # session handle -> O->T connection id -> connection
        self.connections: dict[int, dict[int, CipConnection]] = {}

    def close_session(self, session_handle: int) -> None:
        self.connections.pop(session_handle, None)

    def find_connection(self, session_handle: int, connection_id: int):
        return self.connections.get(session_handle, {}).get(connection_id)

    def route(self, mr: bytes, session_handle: int) -> bytes | None:
        """Answer one CIP request. Returns None if it is too short to have a service."""
        response = self._route(mr, session_handle, send=True, multiple=True)
        return None if response is None else _encode(response)

    def _route(
        self, mr: bytes, session_handle: int, send: bool, multiple: bool
    ) -> CipServiceResponse | None:
        """``send`` and ``multiple`` tell which wrapper services are allowed here.

        An Unconnected Send may carry a Multiple Service Packet. Nothing else nests,
        so the depth is fixed whatever the client sends.
        """
        parts = split_request(mr)
        if parts is None:
            return None
        service, path, raw_path, data = parts
        if path is None or len(raw_path) > MAX_PATH_BYTES:
            return _error(service, PATH_SEGMENT_ERROR)

        target = (path.class_id, service)
        if target == (MESSAGE_ROUTER, MULTIPLE_SERVICE):
            if not multiple:
                return _error(service, SERVICE_NOT_SUPPORTED)
            return self._multiple_service(service, data, session_handle)
        if target == (CONNECTION_MANAGER, UNCONNECTED_SEND):
            if not send:
                return _error(service, SERVICE_NOT_SUPPORTED)
            embedded = unwrap_unconnected_send(data)
            if embedded is None:
                return _error(service, NOT_ENOUGH_DATA)
            response = self._route(embedded, session_handle, False, True)
            return response or _error(service, PATH_SEGMENT_ERROR)
        if path.class_id == CONNECTION_MANAGER:
            if service in (FORWARD_OPEN, LARGE_FORWARD_OPEN):
                return self._forward_open(service, data, session_handle)
            if service == FORWARD_CLOSE:
                return self._forward_close(service, data, session_handle)
        return self.dispatcher.dispatch(service, path, data)

    def _multiple_service(
        self, service: int, data: bytes, session_handle: int
    ) -> CipServiceResponse:
        requests = split_services(data)
        if requests is None or len(requests) > MAX_SERVICES:
            return _error(service, NOT_ENOUGH_DATA)
        replies = []
        failed = False
        for request in requests:
            response = self._route(request, session_handle, False, False)
            if response is None:
                response = _error(request[0], PATH_SEGMENT_ERROR)
            failed = failed or not response.status.is_success
            replies.append(_encode(response))

        table = struct.pack("<H", len(replies))
        offset = 2 + 2 * len(replies)
        if offset + sum(map(len, replies)) > MAX_PACKET_REPLY:
            return _error(service, REPLY_TOO_LARGE)
        for reply in replies:
            table += struct.pack("<H", offset)
            offset += len(reply)
        return CipServiceResponse(
            service | 0x80,
            CipStatus.error(EMBEDDED_SERVICE_ERROR if failed else 0),
            table + b"".join(replies),
        )

    def _forward_open(
        self, service: int, data: bytes, session_handle: int
    ) -> CipServiceResponse:
        try:
            request = ForwardOpenRequest.parse(data, service == LARGE_FORWARD_OPEN)
        except ValueError:
            return _error(service, NOT_ENOUGH_DATA)
        # Explicit messages use class 3. The other classes carry cyclic I/O.
        if request.transport_class_trigger & 0x0F != 3:
            return _error(service, CONNECTION_FAILURE, TRANSPORT_NOT_SUPPORTED)

        connections = self.connections.setdefault(session_handle, {})
        serial = (
            request.connection_serial_number,
            request.originator_vendor_id,
            request.originator_serial_number,
        )
        if any(c.serial == serial for c in connections.values()):
            return _error(service, CONNECTION_FAILURE, CONNECTION_IN_USE)
        if len(connections) >= MAX_CONNECTIONS:
            return _error(service, CONNECTION_FAILURE, OUT_OF_CONNECTIONS)
        connection_id = random.randint(1, 0xFFFFFFFF)
        while connection_id in connections:
            connection_id = random.randint(1, 0xFFFFFFFF)
        connections[connection_id] = CipConnection(serial, request.to_connection_id)

        reply = struct.pack(
            "<IIHHIIIBx",
            connection_id,
            request.to_connection_id,
            *serial,
            request.ot_rpi,
            request.to_rpi,
            0,  # no application reply data
        )
        return CipServiceResponse.success(service, reply)

    def _forward_close(
        self, service: int, data: bytes, session_handle: int
    ) -> CipServiceResponse:
        if len(data) < 10:
            return _error(service, NOT_ENOUGH_DATA)
        serial = struct.unpack_from("<HHI", data, 2)
        connections = self.connections.get(session_handle, {})
        for connection_id, connection in connections.items():
            if connection.serial == serial:
                del connections[connection_id]
                reply = struct.pack("<HHIBx", *serial, 0)
                return CipServiceResponse.success(service, reply)
        return _error(service, CONNECTION_FAILURE, CONNECTION_NOT_FOUND)
