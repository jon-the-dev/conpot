# Copyright (C) 2026  MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Diagnostics (8), mask write (22), read/write multiple (23) and absent units."""

import random
import socket
import struct
import sys
import threading
import time

import pytest
from pymodbus.client import ModbusTcpClient

import conpot.core as conpot_core
from conpot.protocols.modbus import modbus_server
from conpot.utils.server_tasks import (
    drain_log_queue,
    spawn_test_server,
    teardown_test_server,
)

REGISTERS = "memoryModbusSlave2BlockD"
REGISTER_UNIT = 2
FIRST_REGISTER = 40001

FORCE_LISTEN_ONLY = b"\x08\x00\x04\x00\x00"
RESTART = b"\x08\x00\x01\x00\x00"
QUERY = b"\x08\x00\x00\xa5\x37"


@pytest.fixture(params=["serial", "tcp"])
def server(request):
    conpot_core.get_sessionManager().purge_sessions()
    modbus, handle = spawn_test_server(modbus_server.ModbusServer, "default", "modbus")
    modbus.wrapped.mode = request.param
    modbus.test_handle = handle
    yield modbus
    teardown_test_server(modbus, handle)


def connect(server):
    address = (server.server.server_host, server.server.server_port)
    return socket.create_connection(address, timeout=2.0)


def send(sock, pdu, unit=1):
    sock.sendall(struct.pack(">HHHB", 7, 0, len(pdu) + 1, unit) + pdu)


def receive(sock):
    header = sock.recv(7, socket.MSG_WAITALL)
    if not header:
        return b""
    return sock.recv(struct.unpack(">H", header[4:6])[0] - 1, socket.MSG_WAITALL)


def ask(server, pdu, unit=1):
    with connect(server) as sock:
        send(sock, pdu, unit)
        return receive(sock)


def counter(server, sub_function, unit=1):
    response = ask(server, struct.pack(">BHH", 8, sub_function, 0), unit)
    assert response[:3] == struct.pack(">BH", 8, sub_function)
    return struct.unpack(">H", response[3:])[0]


def logged_requests(server, count):
    """Wait until ``count`` request events are logged and return them."""
    events = []
    deadline = time.monotonic() + 2
    while len(events) < count and time.monotonic() < deadline:
        events += [
            {**event["data"], "request": event["request"]}
            for event in drain_log_queue(server.test_handle)
            if "function_code" in event.get("data", {})
        ]
        time.sleep(0.02)
    return events


# --- absent units -------------------------------------------------------------


def test_absent_unit_is_gateway_target_failure(server):
    assert ask(server, b"\x11", unit=9) == b"\x91\x0b"
    assert ask(server, b"\x03\x00\x00\x00\x01", unit=250) == b"\x83\x0b"


@pytest.mark.parametrize("function_code", [0x80, 0x91, 0xFF])
def test_absent_unit_answers_high_function_codes(server, function_code):
    assert ask(server, bytes((function_code,)), unit=9) == bytes((function_code, 0x0B))
    assert logged_requests(server, 1)[0]["function_code"] == function_code


def test_unit_0_is_broadcast_only_in_serial_mode(server):
    expected = QUERY if server.mode == "tcp" else b""
    assert ask(server, QUERY, unit=0) == expected


# --- diagnostics --------------------------------------------------------------


def test_diagnostics_echoes_query_data(server):
    assert ask(server, QUERY) == QUERY
    longest = b"\x08\x00\x00" + bytes(range(250))
    assert ask(server, longest) == longest


@pytest.mark.parametrize(
    "pdu, code",
    [
        (b"\x08", 3),
        (b"\x08\x00", 3),
        (b"\x08\x00\x00", 3),
        (b"\x08\x00\x00\x01", 3),
        (b"\x08\x00\x01\x12\x34", 3),
        (b"\x08\x00\x04\x00\x01", 3),
        (b"\x08\x00\x0b", 3),
        (b"\x08\x00\x0b\x00\x01", 3),
        (b"\x08\x00\x02\x00\x00", 1),
        (b"\x08\x00\x03\x0a\x00", 1),
        (b"\x08\x00\x05\x00\x00", 1),
        (b"\x08\x00\x13\x00\x00", 1),
        (b"\x08\xff\xff\x00\x00", 1),
    ],
)
def test_diagnostics_rejects_bad_requests(server, pdu, code):
    assert ask(server, pdu) == bytes((0x88, code))


def test_diagnostics_counters(server):
    clear = b"\x08\x00\x0a\x00\x00"
    assert ask(server, clear) == clear
    ask(server, QUERY)
    ask(server, b"\x63")  # illegal function: an exception from unit 1
    ask(server, QUERY, unit=2)

    assert counter(server, 0x0E) == 3  # unit 1: query, exception, this request
    assert counter(server, 0x0B) == 5  # everything on the bus, this one included
    assert counter(server, 0x0D) == 1
    for never_happens in (0x0C, 0x0F, 0x10, 0x11, 0x12):
        assert counter(server, never_happens) == 0

    assert ask(server, RESTART) == RESTART
    assert counter(server, 0x0D) == 0
    assert counter(server, 0x0B) == 2


def test_diagnostics_counter_wraps_at_16_bits(server):
    slave = server._databank.get_slave(1)
    for _ in range(0xFFFF):
        slave.count(0x0E)
    assert counter(server, 0x0E) == 0


def test_listen_only_silences_only_its_own_connection(server):
    with connect(server) as muted, connect(server) as other:
        send(muted, FORCE_LISTEN_ONLY)
        send(muted, QUERY)
        send(muted, b"\x11", unit=2)
        # Unit 1 stays silent, so the first reply is the one from unit 2.
        assert receive(muted) == b"\x11\x02\x02\xff"

        # Visitors on other connections notice nothing.
        send(other, QUERY)
        assert receive(other) == QUERY
        assert ask(server, QUERY) == QUERY
        assert counter(server, 0x0F) == 2

        # Restart is silent too, but ends the mode.
        send(muted, RESTART)
        send(muted, QUERY)
        assert receive(muted) == QUERY


def test_listen_only_ignores_writes_and_malformed_restart(server):
    write = struct.pack(">BHH", 6, FIRST_REGISTER, 77)
    conpot_core.get_databus().set_value(REGISTERS, [0] * 8)
    with connect(server) as sock:
        send(sock, FORCE_LISTEN_ONLY, REGISTER_UNIT)
        send(sock, write, REGISTER_UNIT)
        send(sock, b"\x08\x00\x01\x12\x34", REGISTER_UNIT)
        send(sock, QUERY, unit=1)
        assert receive(sock) == QUERY
        assert conpot_core.get_databus().get_value(REGISTERS) == [0] * 8


def test_listen_only_connection_still_times_out(server):
    server.wrapped.timeout = 0.3
    with connect(server) as sock:
        send(sock, FORCE_LISTEN_ONLY)
        assert receive(sock) == b""


def test_diagnostics_requests_are_logged(server):
    with connect(server) as sock:
        send(sock, FORCE_LISTEN_ONLY)
        send(sock, RESTART)
        events = logged_requests(server, 2)
    assert [event["sub_function"] for event in events] == [4, 1]
    assert [event["listen_only"] for event in events] == [True, True]
    assert events[0]["request"].endswith(b"010800040000")


def test_broadcast_skips_units_in_listen_only_mode(server):
    server.wrapped.mode = "serial"
    conpot_core.get_databus().set_value(REGISTERS, [0] * 8)
    write = struct.pack(">BHH", 6, FIRST_REGISTER, 77)
    with connect(server) as sock:
        send(sock, FORCE_LISTEN_ONLY, REGISTER_UNIT)
        send(sock, write, unit=0)
        assert receive(sock) == b""
    assert conpot_core.get_databus().get_value(REGISTERS) == [0] * 8
    assert ask(server, write, unit=0) == b""
    assert conpot_core.get_databus().get_value(REGISTERS)[0] == 77


# --- mask write register ------------------------------------------------------


def test_mask_write_register_spec_example(server):
    conpot_core.get_databus().set_value(REGISTERS, [0x12] + [0] * 7)
    request = struct.pack(">BHHH", 0x16, FIRST_REGISTER, 0xF2, 0x25)
    assert ask(server, request, REGISTER_UNIT) == request
    assert conpot_core.get_databus().get_value(REGISTERS) == [0x17] + [0] * 7
    event = logged_requests(server, 1)[0]
    assert (event["address"], event["and_mask"], event["or_mask"]) == (
        FIRST_REGISTER,
        0xF2,
        0x25,
    )


def test_mask_write_register_rejects_bad_requests(server):
    outside = struct.pack(">BHHH", 0x16, FIRST_REGISTER + 8, 0, 0)
    assert ask(server, outside, REGISTER_UNIT) == b"\x96\x02"
    assert ask(server, b"\x16\x9c", REGISTER_UNIT) == b"\x96\x03"
    assert ask(server, outside + b"\x00", REGISTER_UNIT) == b"\x96\x03"


def test_concurrent_mask_writes_do_not_lose_bits(server):
    slave = server._databank.get_slave(REGISTER_UNIT)
    conpot_core.get_databus().set_value(REGISTERS, [0] * 8)

    lost = []

    def toggle(bit):
        for turn in range(301):
            slave.handle_request(
                struct.pack(
                    ">BHHH",
                    0x16,
                    FIRST_REGISTER,
                    0xFFFF ^ (1 << bit),
                    0 if turn % 2 else 1 << bit,
                )
            )
            # Only this thread touches the bit, so nobody may have changed it.
            value = conpot_core.get_databus().get_value(REGISTERS)[0]
            lost.append((value >> bit) & 1 == turn % 2)

    threads = [threading.Thread(target=toggle, args=(bit,)) for bit in range(8)]
    # Switch threads as often as possible, or the race hardly ever shows up.
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        sys.setswitchinterval(interval)
    assert not any(lost)
    assert conpot_core.get_databus().get_value(REGISTERS)[0] == 0xFF


# --- read/write multiple registers --------------------------------------------


def read_write(read, read_count, write, values, write_count=None, byte_count=None):
    if write_count is None:
        write_count = len(values)
    if byte_count is None:
        byte_count = len(values) * 2
    return struct.pack(
        ">BHHHHB%dH" % len(values),
        0x17,
        read,
        read_count,
        write,
        write_count,
        byte_count,
        *values,
    )


def test_read_write_registers_writes_before_reading(server):
    conpot_core.get_databus().set_value(REGISTERS, [1, 2, 3, 4, 5, 6, 7, 8])
    request = read_write(FIRST_REGISTER, 4, FIRST_REGISTER + 2, [0xAAAA, 0xBBBB])
    assert ask(server, request, REGISTER_UNIT) == struct.pack(
        ">BB4H", 0x17, 8, 1, 2, 0xAAAA, 0xBBBB
    )
    event = logged_requests(server, 1)[0]
    assert event["read_address"] == FIRST_REGISTER
    assert event["read_count"] == 4
    assert event["write_address"] == FIRST_REGISTER + 2
    assert event["write_values"] == [0xAAAA, 0xBBBB]


@pytest.mark.parametrize(
    "request_pdu, code",
    [
        (read_write(FIRST_REGISTER, 0, FIRST_REGISTER, [9]), 3),
        (read_write(FIRST_REGISTER, 126, FIRST_REGISTER, [9]), 3),
        (read_write(FIRST_REGISTER, 1, FIRST_REGISTER, []), 3),
        (read_write(FIRST_REGISTER, 1, FIRST_REGISTER, [9] * 121, 122, 244), 3),
        (read_write(FIRST_REGISTER, 1, FIRST_REGISTER, [9], byte_count=4), 3),
        (read_write(FIRST_REGISTER, 1, FIRST_REGISTER, [9], write_count=2), 3),
        (read_write(FIRST_REGISTER, 1, FIRST_REGISTER, [9])[:-1], 3),
        (b"\x17", 3),
        (read_write(FIRST_REGISTER + 8, 1, FIRST_REGISTER, [9]), 2),
        (read_write(FIRST_REGISTER, 1, FIRST_REGISTER + 8, [9]), 2),
    ],
)
def test_read_write_registers_rejects_without_writing(server, request_pdu, code):
    conpot_core.get_databus().set_value(REGISTERS, [0] * 8)
    assert ask(server, request_pdu, REGISTER_UNIT) == bytes((0x97, code))
    assert conpot_core.get_databus().get_value(REGISTERS) == [0] * 8


# --- client library and hostile input -----------------------------------------


def test_pymodbus_client(server):
    conpot_core.get_databus().set_value(REGISTERS, [0x12] + [0] * 7)
    client = ModbusTcpClient(
        server.server.server_host, port=server.server.server_port, timeout=2
    )
    assert client.connect()
    try:
        identity = client.report_device_id(device_id=REGISTER_UNIT)
        assert (identity.identifier, identity.status) == (b"\x02\xff", True)
        assert client.diag_query_data(b"\xa5\x37").message == b"\xa5\x37"
        assert client.diag_read_device_message_count().message == 2
        masked = client.mask_write_register(
            address=FIRST_REGISTER, and_mask=0xF2, or_mask=0x25, device_id=2
        )
        assert not masked.isError()
        both = client.readwrite_registers(
            read_address=FIRST_REGISTER,
            read_count=2,
            write_address=FIRST_REGISTER + 1,
            values=[500],
            device_id=2,
        )
        assert both.registers == [0x17, 500]
        assert client.read_coils(1, device_id=9).exception_code == 0x0B
    finally:
        client.close()


def test_random_pdus_never_break_the_connection(server):
    rng = random.Random(8)
    with connect(server) as sock:
        for _ in range(600):
            function_code = rng.choice((8, 0x16, 0x17, rng.randrange(256)))
            pdu = bytes((function_code,)) + rng.randbytes(rng.randrange(0, 40))
            if pdu[:3] == FORCE_LISTEN_ONLY[:3]:
                continue
            send(sock, pdu, unit=rng.choice((1, 2, 9, 255)))
            assert receive(sock)[0] & 0x7F == function_code & 0x7F
