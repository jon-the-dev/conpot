# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Decode EtherNet/IP messages into attack event fields.

Every input is attacker controlled: nothing here raises on malformed data, and
every byte string is capped before it is stored.
"""

from __future__ import annotations

import struct

from ethernetip.cip import mr_codec
from ethernetip.cip.data_types import CipDataType
from ethernetip.cip.encapsulation import SIZE as HEADER_SIZE
from ethernetip.cip.encapsulation import EncapsulationCommand
from ethernetip.cip.path import CipPath
from ethernetip.protocol.messages import SendUnitDataMessage

# Longest byte string written to one event field (twice as many hex digits).
MAX_LOGGED_BYTES = 1024

WRITE_TAG = 0x4D
WRITE_TAG_FRAGMENTED = 0x53
MULTIPLE_SERVICE = 0x0A
UNCONNECTED_SEND = 0x52

MESSAGE_ROUTER = 0x02
CONNECTION_MANAGER = 0x06


def capped_hex(data: bytes) -> str:
    return bytes(data[:MAX_LOGGED_BYTES]).hex()


def _enum_name(enum, value: int) -> str:
    try:
        return enum(value).name
    except ValueError:
        return "0x%04x" % value


def split_request(mr: bytes) -> tuple[int, CipPath | None, bytes, bytes] | None:
    """Split a CIP request into service, parsed path, raw path and data.

    Returns None if the request is shorter than its declared path. The parsed
    path is None if the path is malformed.
    """
    if len(mr) < 2 or len(mr) < 2 + mr[1] * 2:
        return None
    end = 2 + mr[1] * 2
    raw_path = bytes(mr[2:end])
    try:
        path, _ = CipPath.parse(raw_path)
    except IndexError, struct.error, UnicodeDecodeError:
        path = None
    return mr[0], path, raw_path, bytes(mr[end:])


def split_services(data: bytes) -> list[bytes] | None:
    """Split the body of a Multiple Service Packet request or reply.

    Returns None unless the offsets increase and stay inside the data, so that the
    parts never add up to more than the input.
    """
    if len(data) < 2:
        return None
    (count,) = struct.unpack_from("<H", data)
    table_end = 2 + 2 * count
    if count == 0 or len(data) < table_end:
        return None
    offsets = [*struct.unpack_from("<%dH" % count, data, 2), len(data)]
    if offsets[0] < table_end or any(a >= b for a, b in zip(offsets, offsets[1:])):
        return None
    return [data[a:b] for a, b in zip(offsets, offsets[1:])]


def unwrap_unconnected_send(data: bytes) -> bytes | None:
    """CIP request inside Unconnected Send data, or None if it is cut short."""
    if len(data) < 4:
        return None
    (length,) = struct.unpack_from("<H", data, 2)
    return data[4 : 4 + length] if len(data) >= 4 + length else None


def _describe_write(service: int, data: bytes) -> dict:
    header = 8 if service == WRITE_TAG_FRAGMENTED else 4
    if len(data) < header:
        return {}
    data_type, elements = struct.unpack_from("<HH", data)
    fields = {
        "data_type": _enum_name(CipDataType, data_type),
        "elements": elements,
        "value": capped_hex(data[header:]),
    }
    if service == WRITE_TAG_FRAGMENTED:
        fields["offset"] = struct.unpack_from("<I", data, 4)[0]
    return fields


def _describe_cip_request(mr: bytes, depth: int = 0) -> dict | None:
    parts = split_request(mr)
    if parts is None:
        return None
    service, path, raw_path, data = parts
    fields = {"service": service, "raw_path": raw_path.hex(), "data": capped_hex(data)}
    if path is not None:
        named = {
            "tag": path.symbolic_name,
            "class": path.class_id,
            "instance": path.instance_id,
            "attribute": path.attribute_id,
            "element": path.element_id,
        }
        fields.update({k: v for k, v in named.items() if v is not None})
    if service in (WRITE_TAG, WRITE_TAG_FRAGMENTED):
        fields.update(_describe_write(service, data))
    if path is not None and depth < 2:
        # Unconnected Send > Multiple Service Packet > service is the deepest
        # nesting that gets executed.
        if (path.class_id, service) == (CONNECTION_MANAGER, UNCONNECTED_SEND):
            embedded = unwrap_unconnected_send(data)
            if embedded is not None:
                fields["embedded"] = _describe_cip_request(embedded, depth + 1)
        elif (path.class_id, service) == (MESSAGE_ROUTER, MULTIPLE_SERVICE):
            parts = split_services(data) or []
            fields["services"] = [_describe_cip_request(p, depth + 1) for p in parts]
    return fields


def _describe_cip_reply(mr: bytes, embedded: bool = False) -> dict | None:
    parsed = mr_codec.try_parse_response(mr)
    if parsed is None:
        return None
    service, status, data = parsed
    fields = {
        "status": status.general_status,
        "extended_status": list(status.additional_status),
        "data": capped_hex(data),
    }
    if service == MULTIPLE_SERVICE | 0x80 and not embedded:
        parts = split_services(data) or []
        fields["services"] = [_describe_cip_reply(p, embedded=True) for p in parts]
    return fields


def _cip_data(msg) -> bytes | None:
    """CIP bytes of a SendRRData or SendUnitData message, without the sequence count."""
    cip_data = getattr(msg, "cip_data", None)
    if cip_data is not None and isinstance(msg, SendUnitDataMessage):
        return cip_data[2:]
    return cip_data


def describe_request(frame: bytes, msg) -> dict:
    """Event fields for one complete encapsulation frame and its parsed message."""
    command, _, session_handle = struct.unpack_from("<HHI", frame)
    fields = {
        "command": _enum_name(EncapsulationCommand, command),
        "session_handle": session_handle,
        "length": len(frame),
        "raw": capped_hex(frame),
    }
    if isinstance(msg, SendUnitDataMessage):
        fields["connection_id"] = msg.connection_id
    cip_data = _cip_data(msg)
    if cip_data is not None:
        fields["cip"] = _describe_cip_request(cip_data)
    return fields


def describe_reply(frame: bytes, msg) -> dict:
    """Event fields for our reply frame and its parsed message."""
    fields = {
        "encapsulation_status": struct.unpack_from("<I", frame, 8)[0],
        "raw": capped_hex(frame),
    }
    cip_data = _cip_data(msg)
    if cip_data is not None and len(frame) > HEADER_SIZE:
        fields["cip"] = _describe_cip_reply(cip_data)
    return fields
