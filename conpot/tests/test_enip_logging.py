# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Attack events recorded for EtherNet/IP requests."""

import socket
import struct
import time

import pytest

from conpot.protocols.enip.enip_server import EnipServer
from conpot.tests.helpers.enip_client import EnipClient, _recv_frame
from conpot.utils.server_tasks import (
    drain_log_queue,
    spawn_test_server,
    teardown_test_server,
)

LIST_IDENTITY = struct.pack("<HHII8sI", 0x63, 0, 0, 0, b"\0" * 8, 0)
WRITE_TANK = bytes.fromhex("4d03910454616e6bc400010001000000")


class UdpEnipServer(EnipServer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.config.mode = "udp"


def _spawn(server_class):
    server, handle = spawn_test_server(server_class, "enip", "enip")
    drain_log_queue(handle)
    return server, handle


@pytest.fixture
def tcp_server():
    server, handle = _spawn(EnipServer)
    yield server, handle
    teardown_test_server(server, handle)


@pytest.fixture
def udp_server():
    server, handle = _spawn(UdpEnipServer)
    yield server, handle
    teardown_test_server(server, handle)


def _events(handle, until="CONNECTION_CLOSED"):
    """Collect events up to the given closing event, then anything that trails it."""
    events = []
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        events += drain_log_queue(handle)
        if any(e["event_type"] == until for e in events):
            time.sleep(0.2)
            return events + drain_log_queue(handle)
        time.sleep(0.02)
    raise AssertionError("no %s in %r" % (until, events))


def _requests(events):
    return [e for e in events if e["event_type"] == "REQUEST"]


def _send_rr(client, cip):
    cpf = struct.pack("<IHHHHHH", 0, 5, 2, 0, 0, 0xB2, len(cip)) + cip
    return client._transact(_frame(0x6F, client.session_handle, cpf))


def _frame(command, session, payload, status=0):
    header = struct.pack(
        "<HHII8sI", command, len(payload), session, status, b"\0" * 8, 0
    )
    return header + payload


def test_refused_tag_write_is_logged(tcp_server):
    server, handle = tcp_server
    with EnipClient("127.0.0.1", server.port) as client:
        client.register_session()
        _send_rr(client, WRITE_TANK)

    register, write = _requests(_events(handle))
    assert register["request"]["command"] == "REGISTER_SESSION"
    assert write["request"]["command"] == "SEND_RR_DATA"
    cip = write["request"]["cip"]
    assert cip["service"] == 0x4D
    assert cip["tag"] == "Tank"
    assert cip["data_type"] == "DINT"
    assert cip["elements"] == 1
    assert cip["value"] == "01000000"
    assert WRITE_TANK.hex() in write["request"]["raw"]
    assert write["response"]["encapsulation_status"] == 0
    assert write["response"]["cip"]["status"] == 0x05


def test_attribute_request_is_logged_with_class_path(tcp_server):
    server, handle = tcp_server
    with EnipClient("127.0.0.1", server.port) as client:
        client.set_attribute_single(22, 1, 1, b"\x07")

    request = _requests(_events(handle))[-1]
    cip = request["request"]["cip"]
    assert (cip["class"], cip["instance"], cip["attribute"]) == (22, 1, 1)
    assert cip["data"] == "07"
    assert request["response"]["cip"]["status"] == 0


def test_connection_is_closed_once(tcp_server):
    server, handle = tcp_server
    with EnipClient("127.0.0.1", server.port) as client:
        client.list_identity()
        client.list_services()
        time.sleep(0.1)
        types = [e["event_type"] for e in drain_log_queue(handle)]
        assert types == ["NEW_CONNECTION", "REQUEST", "REQUEST"]
    assert [e["event_type"] for e in _events(handle)] == ["CONNECTION_CLOSED"]


def test_raw_bytes_are_capped(tcp_server):
    server, handle = tcp_server
    with EnipClient("127.0.0.1", server.port) as client:
        client.register_session()
        _send_rr(client, WRITE_TANK + b"A" * 60000)

    request = _requests(_events(handle))[-1]["request"]
    assert request["length"] > 60000
    assert len(request["raw"]) <= 2048
    assert len(request["cip"]["data"]) <= 2048
    assert len(request["cip"]["value"]) <= 2048


@pytest.mark.parametrize(
    "command, payload, status",
    [
        (0x1234, b"", 0x01),  # unknown command
        (0x6F, b"\0" * 4, 0x03),  # truncated CPF
        (0x70, struct.pack("<IHHHHHH", 0, 0, 2, 0x7777, 0, 0xB1, 0), 0x03),
        (0x65, b"\x01", 0x03),
    ],
)
def test_malformed_frame_is_answered_and_logged(tcp_server, command, payload, status):
    server, handle = tcp_server
    with socket.create_connection(("127.0.0.1", server.port), timeout=4) as sock:
        sock.sendall(_frame(command, 0, payload))
        reply = _recv_frame(sock)
        assert struct.unpack_from("<H", reply)[0] == command
        assert struct.unpack_from("<I", reply, 8)[0] == status
        # the connection is still usable
        sock.sendall(LIST_IDENTITY)
        assert struct.unpack_from("<H", _recv_frame(sock))[0] == 0x63

    bad, identity = _requests(_events(handle))
    assert bad["response"]["encapsulation_status"] == status
    assert identity["request"]["command"] == "LIST_IDENTITY"


@pytest.mark.parametrize(
    "path",
    [
        b"\x91\xffAB",  # symbol longer than the path (odd tail)
        b"\x91\x02\xff\xfe",  # not ASCII
        b"\x22\x00",  # truncated 32 bit class
    ],
)
def test_bad_cip_path_gets_an_error_reply(tcp_server, path):
    server, handle = tcp_server
    with EnipClient("127.0.0.1", server.port) as client:
        client.register_session()
        reply = _send_rr(client, bytes([0x4D, len(path) // 2]) + path)
        assert reply[40] == 0xCD
        assert reply[42] in (0x04, 0x05)
        client.list_identity()

    cip = _requests(_events(handle))[1]["request"]["cip"]
    assert cip["service"] == 0x4D
    assert cip["raw_path"] == path.hex()


def test_unfinished_frame_is_logged(tcp_server):
    server, handle = tcp_server
    with socket.create_connection(("127.0.0.1", server.port), timeout=4) as sock:
        sock.sendall(b"GET / HTTP/1.0\r\n\r\n")

    errors = [e for e in _events(handle) if e.get("error")]
    assert len(errors) == 1
    assert errors[0]["request"]["raw"] == b"GET / HTTP/1.0\r\n\r\n".hex()


def test_udp_request_is_logged(udp_server):
    server, handle = udp_server
    with EnipClient("127.0.0.1", server.port, udp=True) as client:
        client.list_identity()

    events = _events(handle)
    assert [e["event_type"] for e in events] == [
        "NEW_CONNECTION",
        "REQUEST",
        "CONNECTION_CLOSED",
    ]
    assert events[1]["request"]["command"] == "LIST_IDENTITY"


def test_udp_datagram_with_two_messages_closes_once(udp_server):
    server, handle = udp_server
    with EnipClient("127.0.0.1", server.port, udp=True) as client:
        client._transact(LIST_IDENTITY + LIST_IDENTITY)

    events = _events(handle)
    assert len(_requests(events)) == 2
    assert [e["event_type"] for e in events].count("CONNECTION_CLOSED") == 1
