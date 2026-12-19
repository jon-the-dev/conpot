# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Minimal MMS (ISO 9506) encode/decode for an ICCP/TASE.2 honeypot subset."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from conpot.protocols.iccp.ber import (
    decode_tlv,
    encode_bitstring,
    encode_boolean,
    encode_integer,
    encode_null,
    encode_sequence,
    encode_tag_length_value,
    encode_visible_string,
)

# MMSpdu CHOICE tags
TAG_CONFIRMED_REQUEST = 0xA0
TAG_CONFIRMED_RESPONSE = 0xA1
TAG_INITIATE_REQUEST = 0xA8
TAG_INITIATE_RESPONSE = 0xA9
TAG_CONCLUDE_REQUEST = 0x8B
TAG_CONCLUDE_RESPONSE = 0x8C
TAG_CONFIRMED_ERROR = 0xA2
TAG_REJECT = 0xA4

# ConfirmedServiceRequest / Response
SVC_GET_NAME_LIST = 1
SVC_IDENTIFY = 2
SVC_READ = 4
SVC_WRITE = 5

# BasicObjectClass
CLASS_NAMED_VARIABLE = 0
CLASS_DOMAIN = 9

# DataAccessError
ACCESS_DENIED = 3
OBJECT_NON_EXISTENT = 10

# ServiceError as (errorClass CHOICE tag, value)
ERROR_RESOURCE_OTHER = (3, 0)
ERROR_OBJECT_NON_EXISTENT = (7, 2)

# RejectPDU reason as (rejectReason CHOICE tag, value)
REJECT_UNRECOGNIZED_SERVICE = (1, 1)
REJECT_UNKNOWN_PDU_TYPE = (5, 0)
REJECT_INVALID_PDU = (5, 1)

# localDetailCalled of the Initiate-ResponsePDU: the largest MMS PDU we send.
MAX_PDU_SIZE = 32000
# Leaves room for the envelope around a list of identifiers.
MAX_NAME_LIST_SIZE = MAX_PDU_SIZE - 64


@dataclass
class ConfirmedRequest:
    invoke_id: int
    service: int
    body: bytes


@dataclass
class PointValue:
    name: str
    # "boolean" | "integer" | "float" | "string" | "bitstring" | "timestamp",
    # or "structure" with a list of PointValue members
    kind: str
    value: Any


def build_initiate_response() -> bytes:
    """MMS Initiate-ResponsePDU (context tag 9)."""
    detail = encode_sequence(
        0xA4,
        encode_integer(0x80, 1),
        encode_bitstring(0x81, 5, bytes.fromhex("fb00")),
        # 85 bits: getNameList, identify, read, write, conclude
        encode_bitstring(0x82, 3, bytes.fromhex("6c00000000000000000010")),
    )
    return encode_sequence(
        TAG_INITIATE_RESPONSE,
        encode_integer(0x80, MAX_PDU_SIZE),
        encode_integer(0x81, 10),
        encode_integer(0x82, 10),
        encode_integer(0x83, 5),
        detail,
    )


def build_identify_response(
    invoke_id: int, vendor: str, model: str, revision: str
) -> bytes:
    identify = encode_sequence(
        0xA2,
        encode_visible_string(0x80, vendor),
        encode_visible_string(0x81, model),
        encode_visible_string(0x82, revision),
    )
    return encode_sequence(
        TAG_CONFIRMED_RESPONSE,
        encode_integer(0x02, invoke_id),
        identify,
    )


def build_get_name_list_response(invoke_id: int, names: list[str]) -> bytes:
    identifiers = b""
    more_follows = False
    for name in names:
        identifier = encode_visible_string(0x1A, name)
        if len(identifiers) + len(identifier) > MAX_NAME_LIST_SIZE:
            more_follows = True
            break
        identifiers += identifier
    service = encode_sequence(
        0xA1,
        encode_tag_length_value(0xA0, identifiers),
        encode_boolean(0x81, more_follows),
    )
    return encode_sequence(
        TAG_CONFIRMED_RESPONSE,
        encode_integer(0x02, invoke_id),
        service,
    )


def _encode_data(point: PointValue) -> bytes:
    if point.kind == "boolean":
        return encode_boolean(0x83, bool(point.value))
    if point.kind == "integer":
        return encode_integer(0x85, int(point.value))
    if point.kind == "float":
        # MMS floating-point: exponent-width octet + IEEE float octets.
        return encode_tag_length_value(
            0x87, b"\x08" + struct.pack("!f", float(point.value))
        )
    if point.kind == "bitstring":
        bits = point.value
        unused = -len(bits) % 8
        octets = int(bits + "0" * unused, 2).to_bytes((len(bits) + unused) // 8, "big")
        return encode_bitstring(0x84, unused, octets)
    if point.kind == "timestamp":
        # UtcTime: seconds, 24-bit fraction, quality with 10 bits of accuracy
        seconds = int(point.value)
        fraction = int((point.value - seconds) * 2**24)
        return encode_tag_length_value(
            0x91, struct.pack("!II", seconds, fraction << 8 | 0x0A)
        )
    if point.kind == "structure":
        return encode_sequence(0xA2, *(_encode_data(member) for member in point.value))
    return encode_visible_string(0x8A, str(point.value))


def build_read_response(invoke_id: int, points: list[PointValue | None]) -> bytes:
    results = []
    size = 0
    for point in points:
        if point is None:
            results.append(encode_integer(0x80, OBJECT_NON_EXISTENT))
        else:
            # AccessResult success is the Data CHOICE itself (untagged in CHOICE).
            results.append(_encode_data(point))
        size += len(results[-1])
        if size > MAX_PDU_SIZE:
            return build_confirmed_error(invoke_id, ERROR_RESOURCE_OTHER)
    service = encode_sequence(
        0xA4,
        encode_tag_length_value(0xA1, b"".join(results)),
    )
    return encode_sequence(
        TAG_CONFIRMED_RESPONSE,
        encode_integer(0x02, invoke_id),
        service,
    )


def build_conclude_response() -> bytes:
    return encode_null(TAG_CONCLUDE_RESPONSE)


def build_write_response(invoke_id: int, errors: list[int]) -> bytes:
    """Write-Response with one DataAccessError per variable; no write succeeds."""
    results = [encode_integer(0x80, error) for error in errors]
    return encode_sequence(
        TAG_CONFIRMED_RESPONSE,
        encode_integer(0x02, invoke_id),
        encode_sequence(0xA5, *results),
    )


def build_confirmed_error(invoke_id: int, error: tuple[int, int]) -> bytes:
    """confirmed-ErrorPDU: invokeID [0], serviceError [2] { errorClass [0] }."""
    error_class, code = error
    return encode_sequence(
        TAG_CONFIRMED_ERROR,
        encode_integer(0x80, invoke_id),
        encode_sequence(
            0xA2, encode_sequence(0xA0, encode_integer(0x80 | error_class, code))
        ),
    )


def build_reject(reason: tuple[int, int], invoke_id: int | None = None) -> bytes:
    """RejectPDU: originalInvokeID [0] OPTIONAL, rejectReason CHOICE."""
    reason_type, code = reason
    original = b"" if invoke_id is None else encode_integer(0x80, invoke_id)
    return encode_sequence(
        TAG_REJECT, original, encode_integer(0x80 | reason_type, code)
    )


def parse_mms_pdu(data: bytes) -> tuple[str, Any]:
    """Classify an MMS PDU. Returns (kind, payload)."""
    if not data:
        raise ValueError("empty MMS PDU")
    tag = data[0]
    if tag == TAG_INITIATE_REQUEST:
        return "initiate_request", data
    if tag == TAG_CONCLUDE_REQUEST:
        return "conclude_request", data
    if tag == TAG_CONFIRMED_REQUEST:
        return "confirmed_request", parse_confirmed_request(data)
    return "unknown", data


def parse_confirmed_request(data: bytes) -> ConfirmedRequest:
    tag, body, _ = decode_tlv(data, 0)
    if tag != TAG_CONFIRMED_REQUEST:
        raise ValueError("not a confirmed-RequestPDU")
    offset = 0
    invoke_id = 1
    service = -1
    service_body = b""
    while offset < len(body):
        t, v, offset = decode_tlv(body, offset)
        if t == 0x02:
            if len(v) > 5:
                raise ValueError("invokeID is not an Unsigned32")
            invoke_id = int.from_bytes(v, "big") if v else 0
        elif (t & 0xE0) == 0x80 or (t & 0xE0) == 0xA0:
            # Context-specific service tag (primitive or constructed).
            service = t & 0x1F
            service_body = v
            break
    return ConfirmedRequest(invoke_id=invoke_id, service=service, body=service_body)


@dataclass
class NameListRequest:
    object_class: int = CLASS_NAMED_VARIABLE
    scope: str = "vmd"  # "vmd" | "domain" | "aa"
    domain: str | None = None
    continue_after: str | None = None


def parse_get_name_list(body: bytes) -> NameListRequest:
    request = NameListRequest()
    offset = 0
    while offset < len(body):
        tag, value, offset = decode_tlv(body, offset)
        number = tag & 0x1F
        if number == 0:
            _, object_class, _ = decode_tlv(value, 0)
            if len(object_class) > 4:
                raise ValueError("objectClass out of range")
            request.object_class = int.from_bytes(object_class, "big")
        elif number == 1:
            # objectScope CHOICE
            scope_tag, domain_bytes, _ = decode_tlv(value, 0)
            if (scope_tag & 0x1F) == 1:
                request.scope = "domain"
                request.domain = domain_bytes.decode("ascii", errors="replace")
            elif (scope_tag & 0x1F) == 2:
                request.scope = "aa"
        elif number == 2:
            request.continue_after = value.decode("ascii", errors="replace")
    return request


def parse_read_variable_names(body: bytes) -> list[tuple[str | None, str]]:
    """Extract (domain_or_None, item) pairs from a Read-Request body."""
    names: list[tuple[str | None, str]] = []
    offset = 0
    while offset < len(body):
        tag, value, offset = decode_tlv(body, offset)
        if (tag & 0x1F) == 1 and value:
            names.extend(_parse_variable_access(value))
    return names


def parse_write(body: bytes) -> tuple[list[tuple[str | None, str]], bytes]:
    """Return the (domain_or_None, item) pairs and the raw listOfData of a Write."""
    _, _, offset = decode_tlv(body, 0)
    _, data, _ = decode_tlv(body, offset)
    return _parse_variable_access(body[:offset]), data


def _parse_variable_access(data: bytes) -> list[tuple[str | None, str]]:
    """Parse a variableAccessSpecification CHOICE."""
    names: list[tuple[str | None, str]] = []
    vas_tag, vas_val, _ = decode_tlv(data, 0)
    if (vas_tag & 0x1F) == 0:
        # listOfVariable
        inner = 0
        while inner < len(vas_val):
            _, var_spec, inner = decode_tlv(vas_val, inner)
            # SEQUENCE { variableSpecification, alternateAccess OPTIONAL }
            if not var_spec:
                continue
            # Often: variableSpecification CHOICE name [0]
            t0 = var_spec[0]
            if (t0 & 0x1F) == 0 or t0 in (0xA0, 0x80):
                # name CHOICE
                _, name_body, _ = decode_tlv(var_spec, 0)
                names.append(_parse_object_name(name_body if name_body else var_spec))
            else:
                names.append(_parse_object_name(var_spec))
    elif (vas_tag & 0x1F) == 1:
        names.append(_parse_object_name(vas_val))
    return names


def _parse_object_name(data: bytes) -> tuple[str | None, str]:
    """Parse ObjectName CHOICE content (possibly including outer tag)."""
    if not data:
        return None, ""
    # If already a TLV for domain-specific / vmd-specific:
    tag = data[0]
    if (tag & 0xE0) in (0x80, 0xA0) or tag in (0x80, 0xA0, 0xA1, 0x81):
        t, value, _ = decode_tlv(data, 0)
        num = t & 0x1F
        if num == 0:
            return None, value.decode("ascii", errors="replace")
        if num == 1:
            # SEQUENCE { domainId, itemId }
            off = 0
            domain = ""
            item = ""
            while off < len(value):
                it, iv, off = decode_tlv(value, off)
                text = iv.decode("ascii", errors="replace")
                if not domain:
                    domain = text
                else:
                    item = text
            return domain or None, item
        if num == 2:
            return None, value.decode("ascii", errors="replace")
    # Bare VisibleString
    if tag == 0x1A:
        _, value, _ = decode_tlv(data, 0)
        return None, value.decode("ascii", errors="replace")
    return None, data.decode("ascii", errors="replace")


# Tags around the MMS PDU: fully-encoded-data of the data phase, and the same inside
# a CP-PPDU with an ACSE AARQ whose user information is the Initiate-RequestPDU.
DATA_PATH = (0x61, 0x30, 0xA0)
CONNECT_PATH = (0x31, 0xA2, 0x61, 0x30, 0xA0, 0x60, 0xBE, 0x28, 0xA0)


def _descend(data: bytes, path: tuple[int, ...]) -> bytes | None:
    """Follow a path of BER tags; None if it is not there."""
    for wanted in path:
        offset = 0
        tag = None
        while tag != wanted:
            try:
                tag, value, offset = decode_tlv(data, offset)
            except ValueError:
                return None
        data = value
    return data


def extract_mms_from_presentation(user_data: bytes) -> bytes | None:
    """Pull the MMS PDU out of Session/Presentation user data when possible."""
    # Length octets and variable data may look like the tags scanned for below.
    pdu = _descend(user_data, DATA_PATH) or _descend(user_data, CONNECT_PATH)
    if pdu:
        return pdu

    # Prefer initiate / conclude tags — they are unambiguous MMS CHOICE values.
    for wanted in (
        TAG_INITIATE_RESPONSE,
        TAG_INITIATE_REQUEST,
        TAG_CONCLUDE_REQUEST,
        TAG_CONCLUDE_RESPONSE,
    ):
        for i, byte in enumerate(user_data):
            if byte != wanted:
                continue
            try:
                _, _, end = decode_tlv(user_data, i)
                return user_data[i:end]
            except ValueError:
                continue

    # Confirmed request/response/error: body starts with invokeID INTEGER (0x02).
    for i, byte in enumerate(user_data):
        if byte not in (
            TAG_CONFIRMED_REQUEST,
            TAG_CONFIRMED_RESPONSE,
            0xA2,
        ):
            continue
        try:
            _, value, end = decode_tlv(user_data, i)
            if value and value[0] == 0x02:
                return user_data[i:end]
        except ValueError:
            continue
    return None
