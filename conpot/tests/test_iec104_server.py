# Copyright (C) 2017  Patrick Reichenberger (University of Passau) <patrick.reichenberger@t-online.de>
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
import asyncio
import socket
import struct
import time
import unittest
from unittest.mock import patch
import conpot.core as conpot_core
from conpot.protocols.IEC104 import IEC104_server, frames
from conpot.utils.server_tasks import (
    get_log_event,
    spawn_test_server,
    teardown_test_server,
)


class TestIEC104Server(unittest.TestCase):
    def setUp(self):
        self.databus = conpot_core.get_databus()

        self.iec104_inst, self.handle = spawn_test_server(
            IEC104_server.IEC104Server, "IEC104", "IEC104", port=2404
        )

        self.coa = self.iec104_inst.device_data_controller.common_address

    def tearDown(self):
        teardown_test_server(self.iec104_inst, self.handle)

    def test_startdt(self):
        """
        Objective: Test if answered correctly to STARTDT act
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(("127.0.0.1", 2404))
        s.send(frames.STARTDT_act.build())
        data = s.recv(6)
        self.assertSequenceEqual(data, frames.STARTDT_con.build())

    def test_testfr(self):
        """
        Objective: Test if answered correctly to TESTFR act
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(("127.0.0.1", 2404))
        s.send(frames.TESTFR_act.build())
        data = s.recv(6)
        self.assertEqual(data, frames.TESTFR_con.build())

    def test_write_for_non_existing(self):
        """
        Objective: Test answer for a command to a device that doesn't exist
        (Correct behaviour of the IEC104 protocol is not known exactly. Other case is test for no answer)
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(("127.0.0.1", 2404))

        s.send(frames.STARTDT_act.build())
        s.recv(6)

        single_command = (
            frames.i_frame()
            / frames.asdu_head(COA=self.coa, COT=6)
            / frames.asdu_infobj_45(IOA=0xEEEEEE, SCS=1)
        )
        s.send(single_command.build())
        data = s.recv(16)

        bad_addr = (
            frames.i_frame(RecvSeq=0x0002)
            / frames.asdu_head(COA=self.coa, PN=1, COT=47)
            / frames.asdu_infobj_45(IOA=0xEEEEEE, SCS=1)
        )
        self.assertSequenceEqual(data, bad_addr.build())

    def test_write_relation_for_existing(self):
        """
        Objective: Test answer for a correct command to a device that does exist and has a related sensor
        (Actuator 22_20 (Type 45: Single Command) will be tested,
        the corresponding(!) sensor 13_20 (Type 1: Single Point Information) changes the value
        and the termination confirmation is returned)
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(("127.0.0.1", 2404))

        s.send(frames.STARTDT_act.build())
        s.recv(6)

        self.databus.set_value("22_20", 0)  # Must be in template and relation to 13_20
        self.databus.set_value("13_20", 0)  # Must be in template

        single_command = (
            frames.i_frame()
            / frames.asdu_head(COA=self.coa, COT=6)
            / frames.asdu_infobj_45(IOA=0x141600, SCS=1)
        )
        s.send(single_command.build())

        data = s.recv(16)
        act_conf = (
            frames.i_frame(RecvSeq=0x0002)
            / frames.asdu_head(COA=self.coa, COT=7)
            / frames.asdu_infobj_45(IOA=0x141600, SCS=1)
        )
        self.assertSequenceEqual(data, act_conf.build())

        data = s.recv(16)
        info = (
            frames.i_frame(SendSeq=0x0002, RecvSeq=0x0002)
            / frames.asdu_head(COA=self.coa, COT=11)
            / frames.asdu_infobj_1(IOA=0x140D00)
        )
        info.SIQ = frames.SIQ(SPI=1)
        self.assertSequenceEqual(data, info.build())

        data = s.recv(16)
        act_term = (
            frames.i_frame(SendSeq=0x0004, RecvSeq=0x0002)
            / frames.asdu_head(COA=self.coa, COT=10)
            / frames.asdu_infobj_45(IOA=0x141600, SCS=1)
        )
        self.assertSequenceEqual(data, act_term.build())

    def test_write_no_relation_for_existing(self):
        """
        Objective: Test answer for a correct command to a device that does exist and has no related sensor
        (Actuator 22_19 (Type 45: Single Command) will be tested, the corresponding(!) sensor is not existent)
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(("127.0.0.1", 2404))

        s.send(frames.STARTDT_act.build())
        s.recv(6)

        self.databus.set_value("22_19", 0)  # Must be in template and no relation

        single_command = (
            frames.i_frame()
            / frames.asdu_head(COA=self.coa, COT=6)
            / frames.asdu_infobj_45(IOA=0x131600, SCS=0)
        )
        s.send(single_command.build())

        data = s.recv(16)
        act_conf = (
            frames.i_frame(RecvSeq=0x0002)
            / frames.asdu_head(COA=self.coa, COT=7)
            / frames.asdu_infobj_45(IOA=0x131600, SCS=0)
        )
        self.assertSequenceEqual(data, act_conf.build())

        data = s.recv(16)
        act_term = (
            frames.i_frame(SendSeq=0x0002, RecvSeq=0x0002)
            / frames.asdu_head(COA=self.coa, COT=10)
            / frames.asdu_infobj_45(IOA=0x131600, SCS=0)
        )
        self.assertSequenceEqual(data, act_term.build())

    def test_write_wrong_type_for_existing(self):
        """
        Objective: Test answer for a command of wrong type to a device that does exist
        (Actuator 22_20 (Type 45: Single Command) will be tested,
        but a wrong command type (Double Commands instead of Single Command) is sent to device)
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(("127.0.0.1", 2404))

        s.send(frames.STARTDT_act.build())
        s.recv(6)

        self.databus.set_value("22_20", 0)  # Must be in template

        single_command = (
            frames.i_frame()
            / frames.asdu_head(COA=self.coa, COT=6)
            / frames.asdu_infobj_46(IOA=0x141600, DCS=1)
        )
        s.send(single_command.build())

        data = s.recv(16)
        act_conf = (
            frames.i_frame(RecvSeq=0x0002)
            / frames.asdu_head(COA=self.coa, PN=1, COT=7)
            / frames.asdu_infobj_46(IOA=0x141600, DCS=1)
        )
        self.assertSequenceEqual(data, act_conf.build())

    def _get_log_event(self, timeout=2.0):
        loop = self.handle._loop
        log_queue = conpot_core.get_sessionManager().log_queue

        async def _get():
            return await asyncio.wait_for(log_queue.get(), timeout=timeout)

        return asyncio.run_coroutine_threadsafe(_get(), loop).result(
            timeout=timeout + 1
        )

    @patch.object(socket.socket, "recv", side_effect=OSError(32, "Socket Error"))
    def test_failing_connection_connection_lost_event(self, mock_timeout):
        """
        Objective: Test if correct exception is executed when a socket.error
        with EPIPE occurs
        """
        conpot_core.get_sessionManager().purge_sessions()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", 2404))
        time.sleep(0.2)
        con_new_event = self._get_log_event()
        con_lost_event = self._get_log_event(timeout=1)

        self.assertEqual("NEW_CONNECTION", con_new_event["event_type"])
        self.assertEqual("CONNECTION_LOST", con_lost_event["event_type"])

        s.close()

    def test_single_byte_then_close_does_not_hang(self):
        """
        Regression test for issue #482.

        A client that sends one byte then half-closes used to busy-loop in
        the header gather while (CPU DoS). The handler must drop the
        connection promptly and still serve later clients.
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", 2404))
        s.sendall(b"\x68")
        s.shutdown(socket.SHUT_WR)

        s.settimeout(2.0)
        try:
            data = s.recv(1024)
        except socket.timeout:
            self.fail("server never closed the connection")
        s.close()
        self.assertEqual(data, b"")

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(("127.0.0.1", 2404))
        s.send(frames.STARTDT_act.build())
        data = s.recv(6)
        s.close()
        self.assertSequenceEqual(data, frames.STARTDT_con.build())

    def test_trailing_byte_then_close_does_not_hang(self):
        """
        Regression test for issue #482.

        A valid APDU plus one trailing byte left in the TCP buffer, followed
        by a half-close, must not busy-loop when the leftover byte is read as
        an incomplete next header.
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", 2404))
        # STARTDT act (6 bytes) + one stray byte
        s.sendall(frames.STARTDT_act.build() + b"\x00")
        s.settimeout(2.0)
        try:
            data = s.recv(6)
        except socket.timeout:
            self.fail("server did not answer STARTDT")
        self.assertSequenceEqual(data, frames.STARTDT_con.build())

        s.shutdown(socket.SHUT_WR)
        try:
            data = s.recv(1024)
        except socket.timeout:
            self.fail("server never closed the connection")
        s.close()
        self.assertEqual(data, b"")


STARTDT_ACT = bytes.fromhex("680407000000")
STARTDT_CON = bytes.fromhex("68040b000000")
TESTFR_ACT = bytes.fromhex("680443000000")
TESTFR_CON = bytes.fromhex("680483000000")

C_SC, C_DC, C_SE_NB, C_IC = 45, 46, 49, 100
SELECT = 0x80

# Template objects: 22_20 and 60_6 are commands feeding the points 13_20 and 33_6.
SINGLE_CMD, SINGLE_POINT = 0x141600, 0x140D00
DOUBLE_CMD, DOUBLE_POINT = 0x063C00, 0x062100


class TestIEC104ControlSequence(unittest.TestCase):
    """Interrogate-then-switch traffic, written as raw bytes rather than scapy frames."""

    def setUp(self):
        self.server, self.handle = spawn_test_server(
            IEC104_server.IEC104Server, "IEC104", "IEC104"
        )
        self.coa = self.server.device_data_controller.common_address
        conpot_core.get_sessionManager().purge_sessions()
        self.sock = self._connect()

    def tearDown(self):
        self.sock.close()
        teardown_test_server(self.server, self.handle)

    def _connect(self):
        self.tx = self.rx = 0
        return socket.create_connection(
            ("127.0.0.1", self.server.server.server_port), timeout=2
        )

    def _start(self):
        self.sock.sendall(STARTDT_ACT)
        self.assertEqual(STARTDT_CON, self._recv())

    def _recv(self):
        """Return one APDU, or b"" once the server has closed the connection."""
        head = self.sock.recv(2, socket.MSG_WAITALL)
        if len(head) < 2:
            return b""
        apdu = head + self.sock.recv(head[1], socket.MSG_WAITALL)
        if not apdu[2] & 1:
            self.rx += 1
        return apdu

    def _send(self, type_id, ioa, value, cot=6, coa=None):
        body = struct.pack("<BBBBH", type_id, 1, cot, 0, coa or self.coa)
        body += ioa.to_bytes(3, "little") + bytes([value])
        self._send_asdu(body)
        return body

    def _send_asdu(self, body):
        head = struct.pack("<BBHH", 0x68, len(body) + 4, self.tx << 1, self.rx << 1)
        self.tx += 1
        self.sock.sendall(head + body)

    def _asdu(self):
        """Return (type, cause with P/N bit, ioa, value byte) of the next I-frame."""
        apdu = self._recv()
        self.assertEqual(0, apdu[2] & 1, "not an I-frame: %s" % apdu.hex())
        return apdu[6], apdu[8], int.from_bytes(apdu[12:15], "little"), apdu[15]

    def _interrogate(self, coa=None):
        """Run a station interrogation, return {ioa: raw value byte} of the points."""
        self._send(C_IC, 0, 20, coa=coa)
        self.assertEqual((C_IC, 7, 0, 20), self._asdu())
        points = {}
        while True:
            apdu = self._recv()
            if apdu[6] == C_IC:
                self.assertEqual(10, apdu[8])
                return points
            self.assertEqual(20, apdu[8])
            size = (len(apdu) - 12) // (apdu[7] & 0x7F)
            for pos in range(12, len(apdu), size):
                ioa = int.from_bytes(apdu[pos : pos + 3], "little")
                points[ioa] = apdu[pos + 3]

    def _assert_idle(self):
        """The next thing on the wire is the answer to a test frame."""
        self.sock.sendall(TESTFR_ACT)
        self.assertEqual(TESTFR_CON, self._recv())

    def _events(self, until="CONNECTION_LOST"):
        events = []
        while not events or events[-1]["event_type"] != until:
            events.append(get_log_event(self.handle, timeout=2))
        return events

    def test_interrogate_then_select_and_execute(self):
        self._assert_idle()
        self._start()
        before = self._interrogate(coa=0xFFFF)
        self.assertEqual(1, before[SINGLE_POINT])
        self.assertEqual(2, before[DOUBLE_POINT])

        for type_id, command, point, value, info_type in (
            (C_SC, SINGLE_CMD, SINGLE_POINT, 0, 1),
            (C_DC, DOUBLE_CMD, DOUBLE_POINT, 1, 3),
        ):
            self._send(type_id, command, SELECT | value)
            self.assertEqual((type_id, 7, command, SELECT | value), self._asdu())
            self._assert_idle()
            self.assertEqual(before[point], self._interrogate()[point])

            self._send(type_id, command, value)
            self.assertEqual((type_id, 7, command, value), self._asdu())
            self.assertEqual((info_type, 11, point, value), self._asdu())
            self.assertEqual((type_id, 10, command, value), self._asdu())
            self.assertEqual(value, self._interrogate()[point])

    def test_execute_without_select(self):
        self._start()
        self._send(C_SC, SINGLE_CMD, 0)
        self.assertEqual((C_SC, 7, SINGLE_CMD, 0), self._asdu())
        self.assertEqual((1, 11, SINGLE_POINT, 0), self._asdu())
        self.assertEqual((C_SC, 10, SINGLE_CMD, 0), self._asdu())

    def test_command_qualifier_is_mirrored(self):
        self._start()
        short_pulse = 1 << 2
        self._send(C_DC, DOUBLE_CMD, short_pulse | 1)
        self.assertEqual((C_DC, 7, DOUBLE_CMD, short_pulse | 1), self._asdu())
        self.assertEqual((3, 11, DOUBLE_POINT, 1), self._asdu())
        self.assertEqual((C_DC, 10, DOUBLE_CMD, short_pulse | 1), self._asdu())

    def test_cancel_selection(self):
        self._start()
        self._send(C_SC, SINGLE_CMD, SELECT)
        self._asdu()
        self._send(C_SC, SINGLE_CMD, SELECT, cot=8)
        self.assertEqual((C_SC, 9, SINGLE_CMD, SELECT), self._asdu())
        self.assertEqual(1, self._interrogate()[SINGLE_POINT])

    def test_select_setpoint_does_not_operate(self):
        self._start()
        register = self.server.device_data_controller.registers["100_12"]
        head = struct.pack("<BBBBH", C_SE_NB, 1, 6, 0, self.coa)
        body = head + bytes.fromhex("00653f") + struct.pack("<h", 55)
        self._send_asdu(body + b"\x80")
        reply = self._recv()
        self.assertEqual(7, reply[8])
        self.assertEqual(body[6:] + b"\x80", reply[12:])
        self._assert_idle()
        self.assertEqual(103, register.val)

    def test_rejections_mirror_the_request(self):
        self._start()
        unknown = 0xEEEEEE
        for type_id, ioa, cot, coa, cause in (
            (103, 0, 6, self.coa, 44),
            (C_SC, SINGLE_CMD, 3, self.coa, 45),
            (C_IC, 0, 3, self.coa, 45),
            (C_DC, DOUBLE_CMD, 6, 1, 46),
            (C_SC, unknown, 6, self.coa, 47),
            (C_DC, unknown, 6, self.coa, 47),
        ):
            with self.subTest(type_id=type_id, cause=cause):
                sent = self._send(type_id, ioa, 1, cot=cot, coa=coa)
                reply = self._recv()[6:]
                self.assertEqual(0x40 | cause, reply[2])
                self.assertEqual(sent[:2] + sent[3:], reply[:2] + reply[3:])

    def test_truncated_command_is_ignored(self):
        self._start()
        head = struct.pack("<BBBBH", C_DC, 1, 6, 0, self.coa)
        for body in (head, head + b"\x3c\x00", head + b"\x00\x3c\x06"):
            self._send_asdu(body)
        self._send_asdu(head + b"\x00\x3c\x06\x01\x01")
        self._assert_idle()
        self.assertEqual(2, self._interrogate()[DOUBLE_POINT])

    def test_unreadable_apdu_closes_connection(self):
        for raw in (
            b"\x68\x00",
            b"\x68\x00" + STARTDT_ACT,
            b"\x68\x03\x07\x00\x00",
            b"\x68\x04\x00\x00\x00\x00",
            b"\x68\x05\x00\x00\x00\x00\x2d",
            b"\x00\x04\x00\x00\x00\x68",
        ):
            with self.subTest(raw=raw.hex()):
                self.sock.sendall(raw)
                try:
                    self.sock.shutdown(socket.SHUT_WR)
                    self.assertEqual(b"", self._recv())
                except OSError as err:
                    # reset: closed with part of the request still unread
                    self.assertNotIsInstance(err, TimeoutError)
                self.sock.close()
                events = self._events()
                self.sock = self._connect()
                self.assertEqual(1, sum("error" in e for e in events), events)

    def test_sequence_error_is_acknowledged_then_closed(self):
        self._start()
        self.tx = 5
        self._send(C_SC, SINGLE_CMD, 0)
        self.assertEqual(bytes.fromhex("680401000000"), self._recv())
        self.assertEqual(b"", self._recv())
        self._events()

    def test_commands_before_startdt_do_not_drop_connection(self):
        for _ in range(9):
            self._send(C_SC, SINGLE_CMD, SELECT)
        self.assertEqual(bytes.fromhex("680401001000"), self._recv())
        self._start()
        for _ in range(9):
            self.assertEqual((C_SC, 7, SINGLE_CMD, SELECT), self._asdu())
        # A second STARTDT must not replay what was already delivered.
        self._start()
        self._assert_idle()

    def test_unacknowledged_frames_time_out_on_busy_connection(self):
        self.sock.close()
        conpot_core.get_databus().set_value("T_1", 1)
        self.sock = self._connect()
        self._start()
        self._send(C_SC, SINGLE_CMD, SELECT)
        self._asdu()
        deadline = time.monotonic() + 5
        try:
            while time.monotonic() < deadline:
                self.sock.sendall(TESTFR_ACT)
                if not self._recv():
                    return
        except ConnectionError:
            return
        self.fail("T1 never closed the connection")

    def test_reset_logs_connection_lost(self):
        self._start()
        self.sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
        )
        self.sock.close()
        self._events()

    def test_commands_are_logged(self):
        self._start()
        self._send(C_DC, DOUBLE_CMD, SELECT | 1)
        self._asdu()
        self.sock.close()
        events = [e for e in self._events() if e["event_type"] == "REQUEST"]
        self.assertEqual("680e00000000", events[1]["request"][:12])
        self.assertEqual("680e00000200", events[1]["response"][:12])
        services = [e["data"]["service"] for e in events]
        self.assertEqual(["STARTDT_ACT", "C_DC_NA_1"], services)
        command = events[1]["data"]
        self.assertEqual(6, command["cause"])
        self.assertEqual(self.coa, command["common_address"])
        self.assertEqual(DOUBLE_CMD, command["object_address"])
        self.assertEqual("60_6", command["object_name"])
        self.assertEqual(1, command["value"])
        self.assertTrue(command["select"])

    def test_decoding_does_not_accumulate_bindings(self):
        frame = bytes.fromhex("680e0000000001010600281e000d1401")
        frames.i_frame(frame)
        before = len(frames.asdu_infobj_1.payload_guess)
        for _ in range(5):
            frames.i_frame(frame)
        self.assertEqual(before, len(frames.asdu_infobj_1.payload_guess))
