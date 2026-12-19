# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""DNP3 protocol server tests."""

from __future__ import annotations

import asyncio
import socket
import struct
import time
import unittest

import pytest
from dnp3.application.parser import parse_response
from dnp3.core.enums import CommandStatus, ControlCode, LinkFunctionCode
from dnp3.core.flags import IIN
from dnp3.datalink.builder import build_reset_link_state, build_unconfirmed_user_data
from dnp3.datalink.parser import FrameParser
from dnp3.master import Master
from dnp3.master.commands import CommandBuilder
from dnp3.master.handler import ResponseInfo, SOEHandler
from dnp3.transport.segment import TransportSegment

from conpot.protocols import schemas
from conpot.protocols.dnp3.dnp3_server import DNP3Server
from conpot.utils.server_tasks import (
    drain_log_queue,
    get_log_event,
    spawn_test_server,
    teardown_test_server,
)

MASTER_ADDR = 3
OUTSTATION_ADDR = 1
READ_TIMEOUT = 2.0


class RecordingHandler(SOEHandler):
    def __init__(self) -> None:
        self.binary_inputs: dict[int, bool] = {}
        self.analog_inputs: dict[int, float] = {}
        self.binary_outputs: dict[int, bool] = {}
        self.analog_outputs: dict[int, float] = {}

    def on_binary_input(self, values, info: ResponseInfo) -> None:
        self.binary_inputs.update({v.index: v.value for v in values})

    def on_analog_input(self, values, info: ResponseInfo) -> None:
        self.analog_inputs.update({v.index: v.value for v in values})

    def on_binary_output(self, values, info: ResponseInfo) -> None:
        self.binary_outputs.update({v.index: v.value for v in values})

    def on_analog_output(self, values, info: ResponseInfo) -> None:
        self.analog_outputs.update({v.index: v.value for v in values})


def _frame_request(request_bytes: bytes) -> bytes:
    segment = TransportSegment.build(fir=True, fin=True, seq=0, payload=request_bytes)
    frame = build_unconfirmed_user_data(
        destination=OUTSTATION_ADDR,
        source=MASTER_ADDR,
        dir_from_master=True,
        user_data=segment.to_bytes(),
    )
    return frame.to_bytes()


async def _integrity_poll(host: str, port: int) -> RecordingHandler:
    handler = RecordingHandler()
    master = Master(handler=handler)
    reader, writer = await asyncio.open_connection(host, port)
    parser = FrameParser()
    try:
        writer.write(
            build_reset_link_state(
                destination=OUTSTATION_ADDR,
                source=MASTER_ADDR,
                dir_from_master=True,
            ).to_bytes()
        )
        await writer.drain()
        ack_data = await asyncio.wait_for(reader.read(4096), timeout=READ_TIMEOUT)
        ack_frames = list(parser.feed(ack_data))
        assert ack_frames, "outstation sent no link ACK"
        assert ack_frames[0].header.control.function_code == LinkFunctionCode.SEC_ACK

        writer.write(_frame_request(master.build_integrity_poll().to_bytes()))
        await writer.drain()

        response_data = await asyncio.wait_for(reader.read(4096), timeout=READ_TIMEOUT)
        for frame in parser.feed(response_data):
            if not frame.user_data:
                continue
            segment = TransportSegment.from_bytes(frame.user_data)
            assert master.process_response(segment.payload) is not None
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=READ_TIMEOUT)
        except Exception:
            pass
    return handler


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture(scope="class")
def dnp3_server(request):
    server, handle = spawn_test_server(DNP3Server, "dnp3", "dnp3")
    request.cls.dnp3_server = server
    request.cls.server_handle = handle
    yield
    teardown_test_server(server, handle)


@pytest.mark.usefixtures("dnp3_server")
class TestDNP3Server(unittest.TestCase):
    def _port(self):
        return self.dnp3_server.server.server_port

    def test_new_connection_and_lost_events(self):
        drain_log_queue(self.server_handle)
        sock = socket.create_connection(("127.0.0.1", self._port()), timeout=2)
        sock.close()
        # Give the handler a moment to finish CONNECTION_LOST.
        time.sleep(0.2)
        new_event = get_log_event(self.server_handle, timeout=2)
        self.assertEqual("NEW_CONNECTION", new_event["event_type"])
        lost_event = get_log_event(self.server_handle, timeout=2)
        self.assertEqual("CONNECTION_LOST", lost_event["event_type"])

    def test_integrity_poll_returns_template_points(self):
        drain_log_queue(self.server_handle)
        handler = _run(_integrity_poll("127.0.0.1", self._port()))
        self.assertEqual(handler.binary_inputs, {0: False, 1: True})
        self.assertEqual(handler.analog_inputs, {0: 25.0, 1: 100.0})

        # Session should have logged connection + at least one request.
        events = []
        for _ in range(8):
            try:
                events.append(get_log_event(self.server_handle, timeout=1))
            except Exception:
                break
        types = [e["event_type"] for e in events]
        self.assertIn("NEW_CONNECTION", types)
        self.assertIn("REQUEST", types)

    def test_concurrent_connections_stay_alive(self):
        """Regression: Conpot must not drop the first client when a second connects."""
        drain_log_queue(self.server_handle)
        port = self._port()

        async def _hold_and_second():
            r1, w1 = await asyncio.open_connection("127.0.0.1", port)
            try:
                # First connection: reset link and keep socket open.
                w1.write(
                    build_reset_link_state(
                        destination=OUTSTATION_ADDR,
                        source=MASTER_ADDR,
                        dir_from_master=True,
                    ).to_bytes()
                )
                await w1.drain()
                ack1 = await asyncio.wait_for(r1.read(4096), timeout=READ_TIMEOUT)
                self.assertTrue(ack1)

                # Second connection while first is still open.
                r2, w2 = await asyncio.open_connection("127.0.0.1", port)
                try:
                    w2.write(
                        build_reset_link_state(
                            destination=OUTSTATION_ADDR,
                            source=MASTER_ADDR + 1,
                            dir_from_master=True,
                        ).to_bytes()
                    )
                    await w2.drain()
                    ack2 = await asyncio.wait_for(r2.read(4096), timeout=READ_TIMEOUT)
                    self.assertTrue(ack2)

                    # First socket must still accept traffic (not reset).
                    w1.write(
                        build_reset_link_state(
                            destination=OUTSTATION_ADDR,
                            source=MASTER_ADDR,
                            dir_from_master=True,
                        ).to_bytes()
                    )
                    await w1.drain()
                    ack1b = await asyncio.wait_for(r1.read(4096), timeout=READ_TIMEOUT)
                    self.assertTrue(ack1b)
                finally:
                    w2.close()
                    await w2.wait_closed()
            finally:
                w1.close()
                await w1.wait_closed()

        _run(_hold_and_second())

    def test_peer_rst_is_not_a_session_crash(self):
        """nmap -sV RSTs after a banner wait; that must not traceback."""
        drain_log_queue(self.server_handle)
        sock = socket.create_connection(("127.0.0.1", self._port()), timeout=2)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()
        time.sleep(0.3)
        new_event = get_log_event(self.server_handle, timeout=2)
        self.assertEqual("NEW_CONNECTION", new_event["event_type"])
        lost_event = get_log_event(self.server_handle, timeout=2)
        self.assertEqual("CONNECTION_LOST", lost_event["event_type"])


class ControlClient:
    """One TCP connection driven by dnp3py's Master."""

    def __init__(self, port):
        self.handler = RecordingHandler()
        self.master = Master(handler=self.handler)
        self.parser = FrameParser()
        self.sock = socket.create_connection(("127.0.0.1", port), READ_TIMEOUT)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()

    def raw(self, app):
        """Send one application fragment and return the response fragment bytes."""
        self.sock.sendall(_frame_request(app))
        while True:
            data = self.sock.recv(4096)
            assert data, "outstation closed the connection"
            for frame in self.parser.feed(data):
                if frame.user_data:
                    return TransportSegment.from_bytes(frame.user_data).payload

    def request(self, fragment):
        reply = self.raw(fragment.to_bytes())
        assert self.master.process_response(reply) is not None
        return reply

    def poll(self):
        self.handler.binary_outputs.clear()
        self.handler.analog_outputs.clear()
        self.request(self.master.build_integrity_poll())
        return self.handler

    def select(self, builder):
        return _status(self.request(self.master.build_select(builder.build_select())))

    def operate(self, builder):
        return _status(self.request(self.master.build_operate(builder.build_operate())))

    def direct(self, builder):
        task = builder.build_direct_operate()
        return _status(self.request(self.master.build_direct_operate(task)))


def _status(reply):
    """Status byte of the last control object, which ends the fragment."""
    return CommandStatus(reply[-1])


def _iin(reply):
    return IIN.from_bytes(reply[2:4])


def _crob(code, index=0, count=1, on=100, off=100):
    return (
        bytes([12, 1, 0x17, 1, index, code, count])
        + struct.pack("<II", on, off)
        + b"\0"
    )


@pytest.fixture
def control_server():
    server, handle = spawn_test_server(DNP3Server, "dnp3", "dnp3")
    server.server_handle = handle
    yield server
    teardown_test_server(server, handle)


@pytest.fixture
def client(control_server):
    with ControlClient(control_server.server.server_port) as conn:
        yield conn


def test_select_operate_changes_next_poll(client):
    assert client.poll().binary_outputs == {0: False, 1: True}
    command = CommandBuilder().latch_on(0)
    assert client.select(command) == CommandStatus.SUCCESS
    assert client.poll().binary_outputs[0] is False
    assert client.select(command) == CommandStatus.SUCCESS
    assert client.operate(command) == CommandStatus.SUCCESS
    assert client.poll().binary_outputs == {0: True, 1: True}


def test_analog_select_operate_changes_next_poll(client):
    assert client.poll().analog_outputs == {0: 50.0}
    command = CommandBuilder().add_analog(0, -1234)
    assert client.select(command) == CommandStatus.SUCCESS
    assert client.operate(command) == CommandStatus.SUCCESS
    assert client.poll().analog_outputs == {0: -1234.0}


def test_direct_operate_is_seen_by_other_clients(control_server, client):
    assert client.direct(CommandBuilder().latch_off(1)) == CommandStatus.SUCCESS
    with ControlClient(control_server.server.server_port) as other:
        assert other.poll().binary_outputs == {0: False, 1: False}


def test_command_is_written_to_databus(control_server, client):
    client.direct(CommandBuilder().latch_on(0).add_analog(0, 7))
    assert control_server.databus.get_value("dnp3_binary_output_0") is True
    assert control_server.databus.get_value("dnp3_analog_output_0") == 7.0


def test_trip_and_close(client):
    close = CommandBuilder().add_crob(0, ControlCode.CLOSE_PULSE_ON)
    trip = CommandBuilder().add_crob(0, ControlCode.TRIP_PULSE_ON)
    assert client.direct(close) == CommandStatus.SUCCESS
    assert client.poll().binary_outputs[0] is True
    assert client.direct(trip) == CommandStatus.SUCCESS
    assert client.poll().binary_outputs[0] is False


def test_operate_must_repeat_the_select_exactly(client):
    assert client.raw(b"\xc0\x03" + _crob(0x41))[-1] == CommandStatus.SUCCESS
    assert client.raw(b"\xc1\x04" + _crob(0x81))[-1] == CommandStatus.NO_SELECT
    # The sequence number must follow the select
    assert client.raw(b"\xc2\x03" + _crob(0x41))[-1] == CommandStatus.SUCCESS
    assert client.raw(b"\xc5\x04" + _crob(0x41))[-1] == CommandStatus.NO_SELECT
    # A selection is used once
    assert client.raw(b"\xc6\x03" + _crob(0x41))[-1] == CommandStatus.SUCCESS
    assert client.raw(b"\xc7\x04" + _crob(0x41))[-1] == CommandStatus.SUCCESS
    assert client.raw(b"\xc7\x04" + _crob(0x41))[-1] == CommandStatus.NO_SELECT


def test_operate_after_select_timeout(control_server, client, monkeypatch):
    assert client.raw(b"\xcf\x03" + _crob(3))[-1] == CommandStatus.SUCCESS
    now = time.monotonic()
    monkeypatch.setattr(
        "conpot.protocols.dnp3.outstation._now",
        lambda: now + control_server.outstation.config.select_timeout + 1,
    )
    assert client.raw(b"\xc0\x04" + _crob(3))[-1] == CommandStatus.TIMEOUT


def test_select_does_not_cross_connections(control_server, client):
    with ControlClient(control_server.server.server_port) as other:
        assert client.raw(b"\xc0\x03" + _crob(3))[-1] == CommandStatus.SUCCESS
        assert other.raw(b"\xc1\x04" + _crob(3))[-1] == CommandStatus.NO_SELECT
        assert other.poll().binary_outputs[0] is False
        # The other client did not disturb the selection
        assert client.raw(b"\xc1\x04" + _crob(3))[-1] == CommandStatus.SUCCESS


def test_unconfigured_points_are_refused(client):
    refused = CommandStatus.NOT_SUPPORTED
    assert client.select(CommandBuilder().latch_on(9)) == refused
    assert client.operate(CommandBuilder().latch_on(9)) == CommandStatus.NO_SELECT
    assert client.direct(CommandBuilder().latch_on(9)) == refused
    assert client.direct(CommandBuilder().add_analog(9, 1)) == refused
    assert client.poll().binary_outputs == {0: False, 1: True}


@pytest.mark.parametrize("code", [0x00, 0x05, 0x0F, 0xC3, 0xFF])
def test_unsupported_control_codes_are_refused(client, code):
    reply = client.raw(b"\xc0\x05" + _crob(code))
    assert reply[-1] == CommandStatus.NOT_SUPPORTED


def test_zero_count_does_not_operate(client):
    reply = client.raw(b"\xc0\x05" + _crob(3, count=0))
    assert reply[-1] == CommandStatus.SUCCESS
    assert client.poll().binary_outputs[0] is False


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 1e300])
def test_analog_value_out_of_range(client, value):
    request = b"\xc0\x05\x29\x04\x17\x01\x00" + struct.pack("<d", value) + b"\0"
    assert client.raw(request)[-1] == CommandStatus.OUT_OF_RANGE
    assert client.poll().analog_outputs == {0: 50.0}


def test_analog_status_variations(client):
    request = b"\xc0\x05\x29\x03\x17\x01\x00" + struct.pack("<f", 40000.5) + b"\0"
    assert client.raw(request)[-1] == CommandStatus.SUCCESS
    expected = {
        0: b"\x01\x00\x00\x01" + struct.pack("<i", 40000),
        1: b"\x01\x00\x00\x01" + struct.pack("<i", 40000),
        2: b"\x02\x00\x00\x21" + struct.pack("<h", 32767),  # OVER_RANGE
        3: b"\x03\x00\x00\x01" + struct.pack("<f", 40000.5),
        4: b"\x04\x00\x00\x01" + struct.pack("<d", 40000.5),
    }
    for variation, tail in expected.items():
        reply = client.raw(bytes([0xC1, 1, 40, variation, 6]))
        variation_byte, start_stop, flags_value = tail[:1], tail[1:3], tail[3:]
        assert reply[4:] == b"\x28" + variation_byte + b"\0" + start_stop + flags_value
    assert _iin(client.raw(b"\xc1\x01\x28\x09\x06")) & IIN.OBJECT_UNKNOWN


def test_mixed_blocks_and_too_many_controls(client):
    analog = b"\x29\x02\x28\x01\x00\x00\x00" + struct.pack("<h", 77) + b"\0"
    reply = client.raw(b"\xc0\x05" + _crob(3) + analog)
    assert reply[4:] == _crob(3) + analog
    assert client.poll().analog_outputs == {0: 77.0}

    one = bytes([0, 3, 1]) + struct.pack("<II", 0, 0) + b"\0"
    reply = client.raw(b"\xc0\x05\x0c\x01\x17\x11" + one * 17)
    statuses = [reply[8 + i * 12 + 11] for i in range(17)]
    assert statuses == [0] * 16 + [CommandStatus.TOO_MANY_OBJS]


@pytest.mark.parametrize(
    "objects, flag",
    [
        (b"\x0c\x01\x17\x05\x00\x03", IIN.PARAMETER_ERROR),  # truncated
        (b"\x0c\x01\x28\xff\xff", IIN.PARAMETER_ERROR),
        (b"\x0c\x01\x39\xff\xff\xff\xff", IIN.PARAMETER_ERROR),
        (b"\x0c\x01\x06", IIN.PARAMETER_ERROR),
        (b"\x0c\x01\x10\xff\x00", IIN.PARAMETER_ERROR),  # stop before start
        (b"\x0c\x01\x7f", IIN.PARAMETER_ERROR),
        (b"\x0c", IIN.PARAMETER_ERROR),
        (b"", IIN.PARAMETER_ERROR),
        (b"\x0c\x02\x17\x01\x00", IIN.OBJECT_UNKNOWN),
    ],
)
def test_malformed_controls(client, objects, flag):
    for function in (3, 4, 5):
        reply = client.raw(bytes([0xC7, function]) + objects)
        assert reply[0] & 0x0F == 7
        assert len(reply) == 4
        assert _iin(reply) & flag
    # No reply to DIRECT_OPERATE_NR, and the connection survives
    client.sock.sendall(_frame_request(b"\xc0\x06" + objects))
    assert client.poll().binary_outputs == {0: False, 1: True}


def test_direct_operate_no_ack(client):
    client.sock.sendall(_frame_request(b"\xc0\x06" + _crob(3)))
    assert client.poll().binary_outputs[0] is True


@pytest.mark.parametrize("function", [13, 14])
def test_restart(client, function):
    # Clear the restart flag first, as a master does after startup
    client.raw(b"\xc0\x02\x50\x01\x00\x07\x07\x00")
    assert not _iin(client.raw(b"\xc1\x01\x3c\x01\x06")) & IIN.DEVICE_RESTART
    reply = client.raw(bytes([0xC2, function]))
    assert not _iin(reply) & (IIN.NO_FUNC_CODE_SUPPORT | IIN.DEVICE_RESTART)
    assert reply[4:8] == b"\x34\x02\x07\x01"
    assert struct.unpack("<H", reply[8:])[0] > 0
    assert _iin(client.raw(b"\xc3\x01\x3c\x01\x06")) & IIN.DEVICE_RESTART


def _attribute(variation, value, data_type=1):
    return bytes([0, variation, 0, 0, 0, data_type, len(value)]) + value


def test_device_attributes(client):
    vendor, product = _attribute(252, b"Generic"), _attribute(250, b"DNP3 RTU")
    listing = _attribute(255, b"\xfa\x00\xfc\x00", data_type=254)
    assert client.raw(b"\xc0\x01\x00\xfc\x00\x00\x00")[4:] == vendor
    assert client.raw(b"\xc0\x01\x00\xfe\x06")[4:] == product + vendor
    assert client.raw(b"\xc0\x01\x00\xff\x00\x00\x00")[4:] == listing
    # Several ranged headers in one read
    both = b"\x00\xfc\x00\x00\x00" + b"\x00\xfa\x00\x00\x00"
    assert client.raw(b"\xc0\x01" + both)[4:] == vendor + product
    for unknown in (b"\x00\xf8\x00\x00\x00", b"\x00\xfc\x00\x01\x01"):
        reply = client.raw(b"\xc0\x01" + unknown)
        assert len(reply) == 4 and _iin(reply) & IIN.OBJECT_UNKNOWN


def test_commands_are_logged_decoded(control_server, client):
    drain_log_queue(control_server.server_handle)
    client.raw(b"\xc0\x03" + _crob(0x81, index=1, on=250, off=0))
    client.raw(
        b"\xc0\x05\x29\x03\x17\x01\x00" + struct.pack("<f", float("nan")) + b"\0"
    )
    client.raw(b"\xc0\x0d")
    events = drain_log_queue(control_server.server_handle)
    logged = [
        (e["request"], e["data"]["commands"])
        for e in events
        if e["event_type"] == "COMMAND"
    ]
    assert logged == [
        (
            "SELECT",
            [
                {
                    "point": "binary_output",
                    "index": 1,
                    "operation": "PULSE_ON",
                    "trip_close": "TRIP",
                    "code": 0x81,
                    "count": 1,
                    "on_time": 250,
                    "off_time": 0,
                    "status": "SUCCESS",
                }
            ],
        ),
        (
            "DIRECT_OPERATE",
            [
                {
                    "point": "analog_output",
                    "index": 0,
                    "value": "nan",
                    "status": "OUT_OF_RANGE",
                }
            ],
        ),
    ]
    requests = [e["request"] for e in events if e["event_type"] == "REQUEST"]
    assert requests == ["SELECT", "DIRECT_OPERATE", "COLD_RESTART"]


def test_outputs_are_optional_in_template():
    template = {"enabled": True, "host": "127.0.0.1", "port": 0}
    schemas.dnp3.validate({"dnp3": template})
    server = DNP3Server(template, None, None)
    reply = server.outstation.process_request(b"\xc0\x05" + _crob(3))[0].to_bytes()
    assert _status(reply) == CommandStatus.NOT_SUPPORTED
    assert parse_response(reply).header.control.seq == 0
