# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""CIP connections, Logix tag services and Multiple Service Packet."""

import struct
import time

import pytest
from ethernetip.cip import mr_codec
from ethernetip.cip.cpf import CpfItemType, parse_cpf

from conpot.protocols.enip import logix
from conpot.protocols.enip.enip_server import EnipServer
from conpot.tests.helpers.enip_client import EnipClient
from conpot.utils.server_tasks import (
    drain_log_queue,
    spawn_test_server,
    teardown_test_server,
)

ROUTER_PATH = bytes.fromhex("20022401")
CM_PATH = bytes.fromhex("20062401")
SINT, DINT, REAL, SSTRING = 0xC2, 0xC4, 0xCA, 0xDA


class ArrayTagServer(EnipServer):
    """Adds an array, which the shipped templates don't have."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.config.dtags.append(self.config.Tag("ARRAY", "REAL", 4, "0.1", "22/1/9"))


@pytest.fixture
def server():
    server, handle = spawn_test_server(ArrayTagServer, "default", "enip")
    drain_log_queue(handle)
    yield server, handle
    teardown_test_server(server, handle)


@pytest.fixture
def client(server):
    with EnipClient("127.0.0.1", server[0].port) as client:
        client.register_session()
        yield client


def symbol(name, element=None):
    path = bytes([0x91, len(name)]) + name.encode() + b"\0" * (len(name) % 2)
    if element is not None:
        path += b"\x2a\0" + struct.pack("<I", element)
    return path


def unconnected(client, mr):
    """Send one CIP request in SendRRData; returns (service, status, ext, data)."""
    cpf = struct.pack("<IHHHHHH", 0, 5, 2, 0, 0, 0xB2, len(mr)) + mr
    reply = client._transact(encap(0x6F, client.session_handle, cpf))
    assert struct.unpack_from("<I", reply, 8)[0] == 0
    return parse_reply(parse_cpf(reply[30:])[1].data)


def connected(client, connection_id, mr, sequence=7):
    """Send one CIP request in SendUnitData; returns the raw reply frame."""
    data = struct.pack("<H", sequence) + mr
    cpf = struct.pack("<IHHHHIHH", 0, 0, 2, 0xA1, 4, connection_id, 0xB1, len(data))
    return client._transact(encap(0x70, client.session_handle, cpf + data))


def encap(command, session, payload):
    header = struct.pack("<HHII8sI", command, len(payload), session, 0, b"\0" * 8, 0)
    return header + payload


def parse_reply(mr):
    service, status, data = mr_codec.try_parse_response(mr)
    return service, status.general_status, status.additional_status, data


def forward_open(serial=1, large=False, transport=0xA3, originator_id=0x11223344):
    params = struct.pack("<I", 0x42000FA0) if large else struct.pack("<H", 0x43F4)
    data = struct.pack("<BBIIHHIB3x", 10, 5, 0, originator_id, serial, 0x1337, 99, 7)
    data += struct.pack("<I", 2000000) + params + struct.pack("<I", 2000000) + params
    data += bytes([transport, 2]) + ROUTER_PATH
    return mr_codec.encode_request(0x5B if large else 0x54, CM_PATH, data)


def forward_close(serial=1):
    data = struct.pack("<BBHHI", 10, 5, serial, 0x1337, 99) + b"\x02\x00" + ROUTER_PATH
    return mr_codec.encode_request(0x4E, CM_PATH, data)


def read_tag(path, count=1):
    return mr_codec.encode_request(0x4C, path, struct.pack("<H", count))


def write_tag(path, data_type, value, count=1):
    data = struct.pack("<HH", data_type, count) + value
    return mr_codec.encode_request(0x4D, path, data)


def multiple(requests):
    offset = 2 + 2 * len(requests)
    table = struct.pack("<H", len(requests))
    for request in requests:
        table += struct.pack("<H", offset)
        offset += len(request)
    return mr_codec.encode_request(0x0A, ROUTER_PATH, table + b"".join(requests))


def unconnected_send(mr):
    data = struct.pack("<BBH", 10, 5, len(mr)) + mr + b"\0" * (len(mr) % 2)
    return mr_codec.encode_request(0x52, CM_PATH, data + b"\x01\x00\x01\x00")


# --- connections ---


@pytest.mark.parametrize("large", [False, True])
def test_forward_open_message_and_close(client, large):
    _, status, _, data = unconnected(client, forward_open(large=large))
    assert status == 0
    ot_id, to_id, serial, vendor, originator = struct.unpack_from("<IIHHI", data)
    assert (to_id, serial, vendor, originator) == (0x11223344, 1, 0x1337, 99)
    assert len(data) == 26

    reply = connected(client, ot_id, read_tag(symbol("SCADA")), sequence=0x1234)
    address, item = parse_cpf(reply[30:])
    assert address.type_id == CpfItemType.CONNECTED_ADDRESS
    assert address.data == struct.pack("<I", to_id)
    assert item.data[:2] == b"\x34\x12"
    assert parse_reply(item.data[2:])[1:] == (0, (), b"\xc2\0\x64")

    assert unconnected(client, forward_close())[1] == 0
    reply = connected(client, ot_id, read_tag(symbol("SCADA")))
    assert struct.unpack_from("<I", reply, 8)[0] == 0x03
    assert unconnected(client, forward_close())[1:3] == (1, (0x0107,))


def test_duplicate_forward_open_is_refused(client):
    assert unconnected(client, forward_open())[1] == 0
    assert unconnected(client, forward_open())[1:3] == (1, (0x0100,))


def test_unsupported_transport_class_is_refused(client):
    assert unconnected(client, forward_open(transport=0x01))[1:3] == (1, (0x0103,))


def test_truncated_forward_open_and_close(client):
    for service in (0x54, 0x5B, 0x4E):
        mr = mr_codec.encode_request(service, CM_PATH, b"\x0a\x05")
        assert unconnected(client, mr)[1] == 0x13
    assert unconnected(client, forward_open()[:-2])[1] == 0x13


def test_open_connections_are_capped_per_session(client):
    for serial in range(logix.MAX_CONNECTIONS):
        assert unconnected(client, forward_open(serial))[1] == 0
    assert unconnected(client, forward_open(999))[1:3] == (1, (0x011A,))
    assert unconnected(client, forward_close(0))[1] == 0
    assert unconnected(client, forward_open(999))[1] == 0


def test_connection_belongs_to_its_session(server, client):
    _, _, _, data = unconnected(client, forward_open())
    (ot_id,) = struct.unpack_from("<I", data)
    with EnipClient("127.0.0.1", server[0].port) as other:
        other.register_session()
        reply = connected(other, ot_id, read_tag(symbol("SCADA")))
        assert struct.unpack_from("<I", reply, 8)[0] == 0x03


def test_state_is_released_when_the_client_leaves(server):
    protocol = server[0].protocol
    with EnipClient("127.0.0.1", server[0].port) as client:
        for _ in range(5):
            client.register_session()
        assert protocol.sessions.active_count == 1
        unconnected(client, forward_open())
        assert protocol.router.connections
    deadline = time.monotonic() + 5
    while protocol.sessions.active_count and time.monotonic() < deadline:
        time.sleep(0.02)
    assert protocol.sessions.active_count == 0
    assert not protocol.router.connections


# --- tags ---


def test_write_is_returned_by_the_next_read(client):
    path = symbol("SCADA")
    assert unconnected(client, write_tag(path, SINT, b"\x2a"))[:2] == (0xCD, 0)
    assert unconnected(client, read_tag(path)) == (0xCC, 0, (), b"\xc2\0\x2a")
    # tag and template address are the same storage
    assert client.get_attribute_single(22, 1, 1) == b"\x2a"


def test_tag_names_ignore_case_and_unknown_tags_fail(client):
    assert unconnected(client, read_tag(symbol("scada")))[1] == 0
    assert unconnected(client, read_tag(symbol("Tank")))[1] == 0x05
    assert unconnected(client, read_tag(symbol("Program:Main")))[1] == 0x05


def test_array_elements(client):
    value = struct.pack("<f", 2.5)
    assert unconnected(client, write_tag(symbol("ARRAY", 1), REAL, value))[1] == 0
    _, _, _, data = unconnected(client, read_tag(symbol("ARRAY"), 4))
    assert struct.unpack("<4f", data[2:]) == pytest.approx((0.1, 2.5, 0.1, 0.1))
    too_far = (0xFF, (0x2105,))
    assert unconnected(client, read_tag(symbol("ARRAY", 4)))[1:3] == too_far
    assert unconnected(client, read_tag(symbol("ARRAY", 0xFFFFFFFF)))[1:3] == too_far
    write = write_tag(symbol("ARRAY", 3), REAL, value * 2, 2)
    assert unconnected(client, write)[1:3] == too_far


def test_fragmented_read_and_write(client):
    path = symbol("ARRAY")
    data = struct.pack("<HHI", REAL, 4, 4) + struct.pack("<f", 9.0)
    assert unconnected(client, mr_codec.encode_request(0x53, path, data))[1] == 0
    read = mr_codec.encode_request(0x52, path, struct.pack("<HI", 4, 4))
    _, status, _, data = unconnected(client, read)
    assert status == 0
    assert struct.unpack("<3f", data[2:]) == pytest.approx((9.0, 0.1, 0.1))


def test_fragmented_write_cannot_grow_a_tag(server, client):
    for offset in (13, 16, 17, 0xFFFFFFFF):
        data = struct.pack("<HHI", REAL, 4, offset) + b"A" * 400
        mr = mr_codec.encode_request(0x53, symbol("ARRAY"), data)
        assert unconnected(client, mr)[1:3] == (0xFF, (0x2105,))
    assert len(client.get_attribute_single(22, 1, 9)) == 16


def test_long_read_is_split(server, client):
    dispatcher = server[0].protocol.router.dispatcher
    big = dispatcher.get_class(22).get_instance(1).get_attribute(9)
    big._data = bytearray(range(250)) * 4
    _, status, _, data = unconnected(client, read_tag(symbol("ARRAY"), 250))
    assert status == 0x06
    value = data[2:]
    while status == 0x06:
        request = struct.pack("<HI", 250, len(value))
        mr = mr_codec.encode_request(0x52, symbol("ARRAY"), request)
        _, status, _, data = unconnected(client, mr)
        value += data[2:]
    assert (status, value) == (0, bytes(range(250)) * 4)


@pytest.mark.parametrize(
    "data_type, value, expected",
    [
        (DINT, b"\0" * 4, (0xFF, (0x2107,))),
        (SINT, b"", (0x13, ())),
    ],
)
def test_bad_writes_are_refused(client, data_type, value, expected):
    write = write_tag(symbol("SCADA"), data_type, value)
    assert unconnected(client, write)[1:3] == expected
    assert client.get_attribute_single(22, 1, 1) == b"\x64"


def test_bytes_after_the_written_value_are_ignored(client):
    path = symbol("SCADA")
    assert unconnected(client, write_tag(path, SINT, b"\x07" + b"A" * 5000))[1] == 0
    assert client.get_attribute_single(22, 1, 1) == b"\x07"
    path = symbol("TEXT")
    assert unconnected(client, write_tag(path, SSTRING, b"\x02hiAAAA"))[1] == 0
    assert client.get_attribute_single(22, 1, 2) == b"\x02hi" + bytes(30)


def test_short_tag_requests(client):
    for service in (0x4C, 0x4D, 0x52, 0x53):
        mr = mr_codec.encode_request(service, symbol("SCADA"), b"\x01")
        assert unconnected(client, mr)[1] == 0x13
    mr = mr_codec.encode_request(0x7F, symbol("SCADA"), b"")
    assert unconnected(client, mr)[1] == 0x08


def test_string_tag(client):
    path = symbol("TEXT")
    assert unconnected(client, write_tag(path, SSTRING, b"\x05hello"))[1] == 0
    _, _, _, data = unconnected(client, read_tag(path))
    assert data[:8] == b"\xda\0\x05hello"
    for bad, status in ((b"\x20hello", 0x13), (b"\xff" + b"A" * 255, 0x15)):
        assert unconnected(client, write_tag(path, SSTRING, bad))[1] == status


def test_set_attribute_cannot_resize_a_tag(client):
    path = bytes.fromhex("201624013001")
    for value, status in ((b"A" * 60000, 0x15), (b"", 0x13)):
        mr = mr_codec.encode_request(0x10, path, value)
        assert unconnected(client, mr)[1] == status
    assert client.get_attribute_single(22, 1, 1) == b"\x64"


# --- tag list ---


def list_tags(client, start, attributes=(1, 2)):
    path = b"\x20\x6b\x25\0" + struct.pack("<H", start)
    data = struct.pack("<%dH" % (len(attributes) + 1), len(attributes), *attributes)
    return unconnected(client, mr_codec.encode_request(0x55, path, data))


def test_tag_list(client):
    _, status, _, data = list_tags(client, 0)
    assert status == 0
    names = []
    while data:
        instance, length = struct.unpack_from("<IH", data)
        name = data[6 : 6 + length].decode()
        (symbol_type,) = struct.unpack_from("<H", data, 6 + length)
        names.append((instance, name, symbol_type))
        data = data[8 + length :]
    assert [n[1] for n in names] == ["SCADA", "TEXT", "FLOAT", "ARRAY"]
    assert names[0][2] == SINT
    assert names[3][2] == REAL | 1 << 13

    path = b"\x20\x6b\x25\0" + struct.pack("<H", names[0][0])
    assert unconnected(client, read_tag(path))[3] == b"\xc2\0\x64"
    assert unconnected(client, read_tag(b"\x20\x6b\x24\xfe"))[1] == 0x05


@pytest.mark.parametrize(
    "template, name, data_type, value",
    [
        ("default", "FLOAT", REAL, struct.pack("<f", 0.1)),
        ("enip", "FLOAT", REAL, struct.pack("<f", 0.1)),
        ("enip", "RUN_HOURS", DINT, struct.pack("<i", 1248)),
    ],
)
def test_template_numbers_are_scalars(template, name, data_type, value):
    server, handle = spawn_test_server(EnipServer, template, "enip")
    try:
        with EnipClient("127.0.0.1", server.port) as client:
            client.register_session()
            listed = list_tags(client, 0, (1, 2, 8))[3]
            assert unconnected(client, read_tag(symbol(name)))[3][2:] == value
            assert unconnected(client, read_tag(symbol(name), 2))[1] == 0xFF
    finally:
        teardown_test_server(server, handle)
    # name, then the symbol type without array bits and three zero dimensions
    record = name.encode() + struct.pack("<HIII", data_type, 0, 0, 0)
    assert record in listed


def test_long_tag_list_is_split(server, client):
    dispatcher = server[0].protocol.router.dispatcher
    attribute = dispatcher.get_class(22).get_instance(1).get_attribute(1)
    for i in range(100):
        dispatcher.add_tag("EXTRA_%03d" % i, attribute, 1)
    start, total, replies, status = 0, 0, 0, 0x06
    while status == 0x06:
        _, status, _, data = list_tags(client, start, (2,))
        assert len(data) <= logix.MAX_REPLY_DATA
        records = [
            struct.unpack_from("<IH", data, i)[0] for i in range(0, len(data), 6)
        ]
        start, total, replies = records[-1] + 1, total + len(records), replies + 1
    assert total == len(dispatcher.tags)
    assert replies == 2


def test_bad_tag_list_requests(client):
    assert list_tags(client, 0, (1, 99))[1] == 0x14
    assert list_tags(client, 0, (1,) * 40)[1] == 0x15
    path = b"\x20\x6b\x24\0"
    for data in (b"", b"\x05\0\x01\0"):
        assert unconnected(client, mr_codec.encode_request(0x55, path, data))[1] == 0x13
    # no programs are defined, so a program scope does not exist
    mr = mr_codec.encode_request(0x55, symbol("Program:Main") + path, b"\x01\0\x01\0")
    assert unconnected(client, mr)[1] == 0x05


# --- Multiple Service Packet and Unconnected Send ---


def split_replies(data):
    (count,) = struct.unpack_from("<H", data)
    offsets = [*struct.unpack_from("<%dH" % count, data, 2), len(data)]
    return [parse_reply(data[a:b]) for a, b in zip(offsets, offsets[1:])]


def test_multiple_service_packet(client):
    path = symbol("SCADA")
    write = write_tag(path, SINT, b"\x05")
    _, status, _, data = unconnected(client, multiple([write, read_tag(path)]))
    assert status == 0
    assert split_replies(data) == [(0xCD, 0, (), b""), (0xCC, 0, (), b"\xc2\0\x05")]


def test_failed_embedded_service_is_reported(client):
    requests = [read_tag(symbol("Tank")), read_tag(symbol("SCADA"))]
    _, status, _, data = unconnected(client, multiple(requests))
    assert status == 0x1E
    assert [r[1] for r in split_replies(data)] == [0x05, 0]


def test_nesting_is_refused(client):
    inner = multiple([read_tag(symbol("SCADA"))])
    for request in (inner, unconnected_send(read_tag(symbol("SCADA")))):
        _, status, _, data = unconnected(client, multiple([request]))
        assert status == 0x1E
        assert split_replies(data)[0][1] == 0x08
    request = read_tag(symbol("SCADA"))
    for _ in range(2000):
        request = unconnected_send(request)
    assert unconnected(client, request)[1] == 0x08


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\0\0",
        b"\x02\0\x06\0",  # offset table cut short
        b"\x01\0\x00\0\x4c\0",  # offset into the table
        b"\x02\0\x06\0\x06\0\x4c\0\x4c\0",  # offsets do not increase
        b"\x01\0\xff\xff\x4c\0",  # offset past the end
        b"\xff\xff" + b"\0" * 200,
    ],
)
def test_bad_multiple_service_packets(client, data):
    mr = mr_codec.encode_request(0x0A, ROUTER_PATH, data)
    assert unconnected(client, mr)[1] == 0x13


def test_embedded_services_are_capped(client):
    requests = [read_tag(symbol("SCADA"))] * (logix.MAX_SERVICES + 1)
    assert unconnected(client, multiple(requests[1:]))[1] == 0
    assert unconnected(client, multiple(requests))[1] == 0x13


def test_oversized_multiple_service_reply(client):
    requests = [read_tag(symbol("TEXT"))] * logix.MAX_SERVICES
    assert unconnected(client, multiple(requests))[1] == 0x11


def test_unconnected_send(client):
    send = unconnected_send(read_tag(symbol("SCADA")))
    assert unconnected(client, send) == (0xCC, 0, (), b"\xc2\0\x64")
    for data, status in ((b"\x0a", 0x13), (b"\x0a\x05\xff\0\x4c", 0x13)):
        mr = mr_codec.encode_request(0x52, CM_PATH, data)
        assert unconnected(client, mr)[1] == status
    assert unconnected(client, unconnected_send(b"\x4c\x09"))[1] == 0x04


def test_long_path_is_refused(client):
    path = symbol("A" * 254) + symbol("B" * 20)
    assert unconnected(client, read_tag(path))[1] == 0x04


# --- logging ---


def test_embedded_writes_are_logged(server, client):
    write = write_tag(symbol("SCADA"), SINT, b"\x05")
    packet = multiple([read_tag(symbol("Tank")), write])
    unconnected(client, unconnected_send(packet))
    time.sleep(0.2)
    event = drain_log_queue(server[1])[-1]
    services = event["request"]["cip"]["embedded"]["services"]
    assert [s["tag"] for s in services] == ["Tank", "SCADA"]
    assert (services[1]["data_type"], services[1]["value"]) == ("SINT", "05")
    reply = event["response"]["cip"]
    assert reply["status"] == 0x1E
    assert [s["status"] for s in reply["services"]] == [0x05, 0]
