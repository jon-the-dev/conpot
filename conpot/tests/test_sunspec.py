# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""SunSpec register map, decoded by offsets from the published models.

https://github.com/sunspec/models json/model_1.json and json/model_103.json
"""

import socket
import struct
from datetime import datetime, timedelta

import pytest

from conpot.emulators.sunspec import ThreePhaseInverter
from conpot.protocols.modbus.modbus_server import ModbusServer
from conpot.utils.server_tasks import spawn_test_server, teardown_test_server

IDENTITY = ["Example Solar", "EX-10K", "1.0.0", "EXAMPLE-0001"]
NOON = datetime(2026, 6, 1, 12, 0)
MIDNIGHT = datetime(2026, 6, 1, 0, 0)
INVERTER = 70  # "SunS" (2) + common model (2 + 66)


@pytest.fixture
def inverter():
    return ThreePhaseInverter(IDENTITY, 10000, "2024-03-01")


def text(registers, offset, size):
    raw = struct.pack(">%dH" % size, *registers[offset : offset + size])
    return raw.rstrip(b"\0").decode("ascii")


def int16(value):
    return struct.unpack(">h", struct.pack(">H", value))[0]


def point(registers, offset, scale_offset, signed=False):
    raw = registers[INVERTER + offset]
    value = int16(raw) if signed else raw
    return value * 10.0 ** int16(registers[INVERTER + scale_offset])


def energy(registers):
    high, low = registers[INVERTER + 24 : INVERTER + 26]
    return (high << 16 | low) * 10 ** int16(registers[INVERTER + 26])


def test_model_chain(inverter):
    registers = inverter.registers_at(NOON)
    assert struct.pack(">2H", *registers[:2]) == b"SunS"
    assert registers[2:4] == [1, 66]
    assert registers[INVERTER : INVERTER + 2] == [103, 50]
    assert registers[INVERTER + 52 :] == [0xFFFF, 0]
    assert all(0 <= value <= 0xFFFF for value in registers)


def test_common_model_identity(inverter):
    registers = inverter.registers_at(NOON)
    assert text(registers, 4, 16) == "Example Solar"
    assert text(registers, 20, 16) == "EX-10K"
    assert text(registers, 44, 8) == "1.0.0"
    assert text(registers, 52, 16) == "EXAMPLE-0001"


def test_daytime_values_agree_with_each_other(inverter):
    registers = inverter.registers_at(NOON)
    watts = point(registers, 14, 15, signed=True)
    assert 7000 < watts < 10000
    phase_sum = sum(
        point(registers, 3 + n, 6) * point(registers, 10 + n, 13) for n in range(3)
    )
    apparent = point(registers, 18, 19, signed=True)
    assert phase_sum == pytest.approx(apparent, rel=0.01)
    power_factor = point(registers, 22, 23, signed=True) / 100
    assert watts == pytest.approx(apparent * power_factor, rel=0.01)
    dc_watts = point(registers, 31, 32, signed=True)
    dc_product = point(registers, 27, 28) * point(registers, 29, 30)
    assert dc_product == pytest.approx(dc_watts, rel=0.01)
    assert watts < dc_watts
    assert registers[INVERTER + 38] == 4  # MPPT


def test_night_is_asleep_without_power(inverter):
    registers = inverter.registers_at(MIDNIGHT)
    assert point(registers, 14, 15, signed=True) == 0
    assert point(registers, 2, 6) == 0
    assert registers[INVERTER + 38] == 2  # SLEEPING
    assert 220 < point(registers, 10, 13) < 240  # the grid is still there


def test_energy_never_falls_and_follows_power(inverter):
    start = datetime(2026, 5, 31, 20, 0)
    readings = [
        energy(inverter.registers_at(start + timedelta(minutes=10 * n)))
        for n in range(300)
    ]
    assert readings == sorted(readings)

    registers = inverter.registers_at(NOON)
    later = inverter.registers_at(NOON + timedelta(minutes=30))
    gained = energy(later) - energy(registers)
    assert gained == pytest.approx(point(registers, 14, 15, signed=True) / 2, rel=0.1)


def test_values_move(inverter):
    first = inverter.registers_at(NOON)
    second = inverter.registers_at(NOON + timedelta(seconds=30))
    assert first[INVERTER + 14] != second[INVERTER + 14]


@pytest.mark.parametrize(
    "identity, watts",
    [
        (["x" * 33, "m", "v", "s"], 10000),
        (["m", "m", "v" * 17, "s"], 10000),
        (IDENTITY, 0),
        (IDENTITY, 40000),
    ],
)
def test_values_that_do_not_fit_are_rejected(identity, watts):
    with pytest.raises(ValueError):
        ThreePhaseInverter(identity, watts, "2024-03-01")


def test_template_serves_the_map_over_modbus():
    server, handle = spawn_test_server(ModbusServer, "sunspec_inverter", "modbus")
    try:
        address = ("127.0.0.1", server.server.server_port)
        with socket.create_connection(address, timeout=5) as sock:
            # A write is echoed and changes nothing: these are measurements.
            write = struct.pack(">HHHBBHH", 1, 0, 6, 1, 6, 40000, 0)
            sock.sendall(write)
            assert sock.recv(512) == write
            # 124 registers from wire address 40000
            sock.sendall(struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 40000, 124))
            data = b""
            while len(data) < 9 + 248:
                chunk = sock.recv(512)
                assert chunk
                data += chunk
    finally:
        teardown_test_server(server, handle)
    registers = list(struct.unpack(">124H", data[9:]))
    assert struct.pack(">2H", *registers[:2]) == b"SunS"
    assert registers[INVERTER + 52 :] == [0xFFFF, 0]


def test_rejected_start_dates():
    with pytest.raises(ValueError):
        ThreePhaseInverter(IDENTITY, 10000, "yesterday")
