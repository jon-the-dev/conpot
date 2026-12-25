# Copyright (C) 2013 MushMush Foundation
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

import hashlib
import itertools
import socket
import time
import unittest
from struct import pack, unpack

from fs import open_fs

import conpot.core as conpot_core
from conpot.protocols.s7comm.s7 import S7
from conpot.protocols.s7comm.s7_blocks import MAX_DOWNLOADED_BLOCKS, S7BlockStore
from conpot.protocols.s7comm.s7_memory_map import S7MemoryMap
from conpot.protocols.s7comm.s7_server import S7Server
from conpot.tests.helpers import s7comm_client
from conpot.utils.server_tasks import (
    drain_log_queue,
    spawn_test_server,
    teardown_test_server,
)


class TestS7Server(unittest.TestCase):
    def setUp(self):
        self.s7_instance, self.handle = spawn_test_server(S7Server, "default", "s7comm")

        self.server_host = self.s7_instance.server.server_host
        self.server_port = self.s7_instance.server.server_port

    def tearDown(self):
        teardown_test_server(self.s7_instance, self.handle)

    def _connect(self, src_tsap=0x100, dst_tsap=0x102):
        con = s7comm_client.s7(self.server_host, self.server_port, src_tsap, dst_tsap)
        con.Connect()
        return con

    def test_s7(self):
        """
        Objective: Test if the S7 server returns the values expected.
        """
        src_tsaps = (0x100, 0x200)
        dst_tsaps = (0x102, 0x200, 0x201)
        s7_con = s7comm_client.s7(self.server_host, self.server_port)
        res = None
        for src_tsap in src_tsaps:
            for dst_tsap in dst_tsaps:
                try:
                    s7_con.src_tsap = src_tsap
                    s7_con.dst_tsap = dst_tsap
                    res = src_tsap, dst_tsap
                    break
                except s7comm_client.S7ProtocolError:
                    continue
            if res:
                break
        s7_con.src_ref = 10
        s7_con.s.settimeout(s7_con.timeout)
        s7_con.s.connect((s7_con.ip, s7_con.port))
        s7_con.Connect()
        identities = s7comm_client.GetIdentity(
            self.server_host, self.server_port, res[0], res[1]
        )
        s7_con.plc_stop_function()

        dic = {
            17: {
                1: "6ES7 151-8AB01-0AB0  v.0.3",
                6: "6ES7 151-8AB01-0AB0  v.0.3",
                7: "v.3.2.8",
                129: "Boot Loader           A",
            },
            28: {
                1: "Technodrome",
                2: "Siemens, SIMATIC, S7-200",
                3: "Mouser Factory",
                4: "Original Siemens Equipment",
                5: "88111222",
                7: "IM151-8 PN/DP CPU",
                10: "",
                11: "",
            },
        }

        for line in identities:
            sec, item, val = line.split(";")
            try:
                self.assertTrue(dic[int(sec)][int(item)] == val.strip())
            except AssertionError:
                print((sec, item, val))
                raise

    def test_unknown_szl_does_not_crash(self):
        """Unknown SZL IDs must not raise TypeError on len(int) (issue #507)."""
        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((self.server_host, self.server_port))
        # COTP CR + S7 negotiate + SZL read for unsupported ID 0x9999
        sock.sendall(bytes.fromhex("0300001611e00000000600c1020100c2020102c0010a"))
        self.assertTrue(sock.recv(1024))
        sock.sendall(
            bytes.fromhex("0300001902f08032010000ccc100080000f0000001000103c0")
        )
        self.assertTrue(sock.recv(1024))
        sock.sendall(
            bytes.fromhex(
                "0300002102f080320700001200000800080001120411440100ff09000499990000"
            )
        )
        reply = sock.recv(1024)
        sock.close()
        # Server must answer (previously crashed while packing int data).
        self.assertTrue(reply)

    def test_cotp_cr_long_tsap_accepted(self):
        """COTP CR with TSAP length > 2 must get a CC (issue #452)."""
        from conpot.protocols.s7comm.cotp import COTP_ConnectionRequest

        # Calling TSAP "SIMATIC-ROOT-ES" (15 bytes) as seen with S7-1200 tools.
        long_tsap = b"SIMATIC-ROOT-ES"
        payload = (
            bytes.fromhex("0000000600")
            + bytes([0xC1, len(long_tsap)])
            + long_tsap
            + bytes.fromhex("c2020102c0010a")
        )
        req = COTP_ConnectionRequest().dissect(payload)
        self.assertEqual(req.src_tsap, long_tsap)
        self.assertEqual(req.dst_tsap, 0x0102)
        self.assertEqual(req.tpdu_size, 0x0A)

        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((self.server_host, self.server_port))
        # TPKT + COTP CR (tpdu type 0xE0) with the long calling TSAP.
        cotp = bytes([len(payload) + 1, 0xE0]) + payload
        tpkt = pack("!BBH", 3, 0, 4 + len(cotp)) + cotp
        sock.sendall(tpkt)
        reply = sock.recv(1024)
        sock.close()
        self.assertGreaterEqual(len(reply), 6)
        # TPKT version 3, COTP CC TPDU type 0xD0
        self.assertEqual(reply[0], 3)
        self.assertEqual(reply[5], 0xD0)

    def test_cotp_cr_preserves_byte_0x62(self):
        """TPKT/COTP bytes must not strip 0x62 ('b') from the wire."""
        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((self.server_host, self.server_port))
        # Classic CR with src_tsap 0x0162 (contains byte 'b').
        sock.sendall(bytes.fromhex("0300001611e00000000600c1020162c2020102c0010a"))
        reply = sock.recv(1024)
        sock.close()
        self.assertGreaterEqual(len(reply), 6)
        self.assertEqual(reply[5], 0xD0)
        # CC should echo src_tsap 0x0162 (not 0x0100 after stripping 0x62).
        self.assertIn(bytes.fromhex("c1020162"), reply)

    def test_szl_module_identification_hardware_firmware(self):
        """SZL 0x0011 returns every identification record for any index."""
        con = self._connect()
        for index in (0, 1, 6, 7):
            data = con.Function(0x04, 0x04, 0x01, pack("!HH", 0x0011, index))
            szl_id, _, length, count = unpack("!HHHH", data[:8])
            self.assertEqual((szl_id, length, count), (0x0011, 28, 4))
            records = [data[8 + i * 28 : 8 + (i + 1) * 28] for i in range(4)]
            self.assertEqual(
                [r[:2] for r in records],
                [b"\x00\x01", b"\x00\x06", b"\x00\x07", b"\x00\x81"],
            )
            # Hardware version words, then binary 'V'/'A' + major.minor.patch
            self.assertEqual(records[0][22:28], b"\x00\xc0\x00\x03\x00\x01")
            self.assertEqual(records[2][24:28], b"V\x03\x02\x08")
            self.assertEqual(records[3][24:28], b"A\x20\x09\x09")
        con.s.close()

    def test_szl_0011_matches_real_cpu_315_2_pn_dp(self):
        """With a real CPU's values, SZL 0x0011 must match its reply byte for byte.

        Reference: Read SZL 0x0011 reply of a CPU 315-2 PN/DP
        (6ES7 315-2EH14-0AB0, firmware V3.2.7), github.com/gymgit/s7-pcaps,
        snap7_s300_everything.pcapng frame 4.
        """
        import conpot.core as conpot_core

        databus = conpot_core.get_databus()
        saved = {
            key: databus.get_value(key)
            for key in ("s7_order_number", "s7_firmware_version")
        }
        databus.set_value("s7_order_number", "6ES7 315-2EH14-0AB0")
        databus.set_value("s7_firmware_version", "V3.2.7")
        try:
            con = self._connect()
            params = pack("!LBBBB", 0x00011204, 0x11, 0x44, 0x01, 0x00)
            data = pack("!BBH", 0xFF, 0x09, 4) + pack("!HH", 0x0011, 0x0000)
            response = con.Request(0x07, params, data)
            con.s.close()
        finally:
            for key, value in saved.items():
                databus.set_value(key, value)
        real_cpu_data = bytes.fromhex(
            "ff09007800110000001c0004"
            "000136455337203331352d32454831342d304142302000c000030001"
            "000636455337203331352d32454831342d304142302000c000030001"
            "0007202020202020202020202020202020202020202000c056030207"
            "0081426f6f74204c6f61646572202020202020202020000041200909"
        )
        self.assertEqual(response.parameters[:7], bytes.fromhex("00011208128401"))
        self.assertEqual(response.parameters[8:], b"\x00\x00\x00\x00")
        self.assertEqual(response.data, real_cpu_data)

    def test_nmap_s7_info_probe(self):
        """Replay nmap's s7-info.nse request sequence and apply its parser offsets.

        s7-info waits for at least 125 bytes after the SZL 0x0011 read and
        180 bytes after the SZL 0x001C read, then reads fixed offsets.
        """
        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((self.server_host, self.server_port))

        def exchange(hex_request, minimum):
            sock.sendall(bytes.fromhex(hex_request))
            reply = b""
            while len(reply) < minimum:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                reply += chunk
            return reply

        def cstring(buf, offset):
            # Lua string.unpack("z", s, i) with 1-based i
            start = offset - 1
            end = buf.index(b"\x00", start) if b"\x00" in buf[start:] else len(buf)
            return buf[start:end]

        exchange("0300001611e00000001400c1020100c2020102c0010a", 6)
        setup = exchange("0300001902f08032010000000000080000f0000001000101e0", 8)
        self.assertEqual(setup[7], 0x32)
        szl_11 = "0300002102f080320700000000000800080001120411440100ff09000400110001"
        exchange(szl_11, 8)

        first = exchange(szl_11, 125)
        self.assertEqual(first[7], 0x32)
        self.assertGreaterEqual(len(first), 125)
        self.assertEqual(cstring(first, 44).strip(), b"6ES7 151-8AB01-0AB0")
        self.assertEqual(cstring(first, 72).strip(), b"6ES7 151-8AB01-0AB0")
        self.assertEqual(tuple(first[122:125]), (3, 2, 8))

        second = exchange(
            "0300002102f080320700000000000800080001120411440100ff090004001c0001",
            180,
        )
        sock.close()
        self.assertEqual(second[7], 0x32)
        self.assertGreaterEqual(len(second), 180)
        offset = 0 if second[30] == 0x1C else 4
        self.assertEqual(cstring(second, 40 + offset), b"Technodrome")
        self.assertEqual(cstring(second, 108 + offset), b"Mouser Factory")
        self.assertEqual(cstring(second, 176 + offset), b"88111222")

    def test_szl_userdata_params_match_declared_length(self):
        """Userdata response params declare 8 trailing bytes and must carry them."""
        con = self._connect()
        params = pack("!LBBBB", 0x00011204, 0x11, 0x44, 0x01, 0x00)
        data = pack("!BBH", 0xFF, 0x09, 4) + pack("!HH", 0x0011, 0x0001)
        response = con.Request(0x07, params, data)
        con.s.close()
        self.assertEqual(len(response.parameters), 12)
        self.assertEqual(response.parameters[3], 8)
        self.assertEqual(response.parameters[8:12], b"\x00\x00\x00\x00")

    def test_szl_0111_returns_single_record(self):
        """SZL 0x0111 returns only the record selected by the index."""
        con = self._connect()
        data = con.Function(0x04, 0x04, 0x01, pack("!HH", 0x0111, 0x0007))
        con.s.close()
        szl_id, index, length, count = unpack("!HHHH", data[:8])
        self.assertEqual((szl_id, index, length, count), (0x0111, 7, 28, 1))
        record = data[8:]
        self.assertEqual(len(record), 28)
        self.assertEqual(record[:2], b"\x00\x07")
        # Ausbg1 = 'V' + major, Ausbg2 = minor, patch (binary)
        self.assertEqual(record[24:28], b"V\x03\x02\x08")

    def _szl_request(self, data):
        """TPKT/COTP/S7 userdata Read SZL request with raw ``data``."""
        params = bytes.fromhex("0001120411440100")
        s7 = bytes.fromhex("32070000000000") + pack("!BH", 8, len(data))
        payload = bytes.fromhex("02f080") + s7 + params + data
        return pack("!BBH", 3, 0, 4 + len(payload)) + payload

    def _handshaked_socket(self):
        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((self.server_host, self.server_port))
        sock.sendall(bytes.fromhex("0300001611e00000001400c1020100c2020102c0010a"))
        sock.recv(1024)
        sock.sendall(
            bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0")
        )
        sock.recv(1024)
        return sock

    def test_short_szl_data_does_not_drop_connection(self):
        """SZL data lengths 0-3 (missing id or index) must not crash the
        handler; the connection stays usable for a valid request after."""
        cases = [
            bytes.fromhex("ff090000"),
            bytes.fromhex("ff09000101"),
            bytes.fromhex("ff0900020011"),
            bytes.fromhex("ff090003001100"),
            bytes.fromhex("ff090004"),  # declares 4 bytes, sends none
        ]
        for data in cases:
            with self.subTest(data=data.hex()):
                sock = self._handshaked_socket()
                sock.sendall(self._szl_request(data))
                self.assertTrue(sock.recv(1024))
                sock.sendall(self._szl_request(bytes.fromhex("ff09000400110001")))
                reply = sock.recv(1024)
                sock.close()
                self.assertGreater(len(reply), 100)

    def test_szl_0011_without_index_uses_index_0(self):
        """A 2-byte SZL item (id, no index) reads as index 0."""
        sock = self._handshaked_socket()
        sock.sendall(self._szl_request(bytes.fromhex("ff0900020011")))
        reply = sock.recv(1024)
        sock.close()
        data = reply[7 + 10 + 12 :]
        szl_id, index, _, count = unpack("!HHHH", data[4:12])
        self.assertEqual((szl_id, index, count), (0x0011, 0, 4))

    def test_szl_001c_non_ascii_value_does_not_drop_connection(self):
        """A non-ASCII databus value (e.g. a plant name with an umlaut) must
        not crash 0x001C; it is sent with the character replaced."""
        import conpot.core as conpot_core

        databus = conpot_core.get_databus()
        saved = databus.get_value("FacilityName")
        databus.set_value("FacilityName", "Wasserwerk M\u00fcller")
        try:
            sock = self._handshaked_socket()
            sock.sendall(self._szl_request(bytes.fromhex("ff090004001c0001")))
            reply = sock.recv(1024)
            sock.close()
        finally:
            databus.set_value("FacilityName", saved)
        self.assertIn(b"Wasserwerk M?ller", reply)

    def test_databus_text_handles_missing_key_without_assert(self):
        """Under python -O DataBus.get_value raises KeyError, not AssertionError."""
        s7 = S7()

        class Bus:
            def get_value(self, key):
                raise KeyError(key)

        s7.data_bus = Bus()
        self.assertEqual(s7._databus_text("no_such_key"), b"")

    def test_read_write_db_via_databus(self):
        """Read/Write VAR on DB1 must use the databus-backed bytearray (issue #524)."""
        import conpot.core as conpot_core

        db = conpot_core.get_databus().get_value("s7_db1")
        self.assertIsInstance(db, bytearray)
        self.assertEqual(len(db), 256)
        # Seed a known pattern without going through S7
        db[0:4] = b"\x10\x20\x30\x40"

        con = self._connect()
        # Area DB = 0x84
        data = con.ReadVar(0x84, 1, 0, 4)
        self.assertEqual(data, b"\x10\x20\x30\x40")

        con.WriteVar(0x84, 1, 2, b"\xaa\xbb")
        self.assertEqual(bytes(db[0:4]), b"\x10\x20\xaa\xbb")
        data = con.ReadVar(0x84, 1, 0, 4)
        self.assertEqual(data, b"\x10\x20\xaa\xbb")
        con.s.close()

    def test_read_db_out_of_range_keeps_connection(self):
        """Out-of-range Read VAR returns an item error without dropping the session."""
        con = self._connect()
        with self.assertRaises(s7comm_client.S7Error):
            # DB1 is 256 bytes; offset 250 + length 20 exceeds the block
            con.ReadVar(0x84, 1, 250, 20)
        # Connection must still accept another request
        data = con.ReadVar(0x84, 1, 0, 2)
        self.assertEqual(len(data), 2)
        con.s.close()

    def test_plc_stop_is_ack_data(self):
        self.s7_instance.cpu.start()
        con = self._connect()
        packet = con.plc_stop_function()
        self.assertIsNotNone(packet)
        self.assertEqual(packet.type, 3)
        self.assertEqual(packet.error, 0)
        self.assertEqual(packet.parameters, b"\x29")
        self.assertEqual(packet.data, b"")
        self.assertFalse(self.s7_instance.cpu.running)
        con.s.close()

    def test_plc_start_is_ack_data(self):
        self.s7_instance.cpu.stop()
        con = self._connect()
        packet = con.plc_start_function(b"COLD_START")
        self.assertIsNotNone(packet)
        self.assertEqual(packet.type, 3)
        self.assertEqual(packet.error, 0)
        self.assertEqual(packet.parameters, b"\x28")
        self.assertTrue(self.s7_instance.cpu.running)
        con.s.close()

    def _job(self, sock, params, data=b"", ref=0x0B00):
        """Send an S7 job and return (pdu_type, ref, error, params, data)."""
        return self._s7_exchange(sock, 1, params, data, ref)

    def _userdata(self, sock, params, data=b"\x0a\x00\x00\x00", ref=0x0B00):
        return self._s7_exchange(sock, 7, params, data, ref)

    @staticmethod
    def _frame(s7, eot=0x80):
        return pack("!BBHBBB", 3, 0, 7 + len(s7), 2, 0xF0, eot) + s7

    @staticmethod
    def _recv_exact(sock, size):
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise ConnectionError("server closed the connection")
            data += chunk
        return data

    def _recv_s7(self, sock):
        header = self._recv_exact(sock, 4)
        s7 = self._recv_exact(sock, unpack("!H", header[2:])[0] - 4)[3:]
        pdu_type, ref, param_len, data_len = unpack("!xBxxHHH", s7[:10])
        error, start = 0, 10
        if pdu_type in (2, 3):
            error, start = unpack("!H", s7[10:12])[0], 12
        params = s7[start : start + param_len]
        data = s7[start + param_len :]
        self.assertEqual(len(data), data_len)
        return pdu_type, ref, error, params, data

    def _s7_exchange(self, sock, pdu_type, params, data, ref):
        header = pack("!BBHHHH", 0x32, pdu_type, 0, ref, len(params), len(data))
        sock.sendall(self._frame(header + params + data))
        return self._recv_s7(sock)

    def _assert_db_read_works(self, sock):
        item = s7comm_client.s7._var_item(0x84, 1, 0, 2)
        reply = self._job(sock, b"\x04\x01" + item, ref=0x7777)
        self.assertEqual(reply[:4], (3, 0x7777, 0, b"\x04\x01"))
        self.assertEqual(reply[4][:4], b"\xff\x04\x00\x10")

    def test_unsupported_jobs_get_an_error_and_keep_the_session(self):
        """Refused jobs are answered with an Ack carrying an error code."""
        cases = {
            "unknown function": "aa",
            "CPU services as a job": "00",
            "unknown PI service": "28000000000000fd0000055f58595a5a",
            "malformed PI service": "28000000000000fd00ff",
            "truncated read": "0401",
            "read of an unknown item syntax": "040112021000",
            "no parameters": "",
        }
        for name, params in cases.items():
            with self.subTest(name):
                sock = self._handshaked_socket()
                pdu_type, ref, error, _, data = self._job(sock, bytes.fromhex(params))
                self.assertEqual((pdu_type, ref, data), (2, 0x0B00, b""))
                self.assertNotEqual(error, 0)
                self._assert_db_read_works(sock)
                sock.close()

    def test_unsupported_userdata_gets_an_error_and_keeps_the_session(self):
        """Refused userdata requests carry the error code in the parameters."""
        szl = bytes.fromhex
        cases = {
            # name: (group/subfunction, data, expected error)
            "unknown SZL id": ("4401", szl("ff09000499990000"), 0xD401),
            # A CPU 315-2 PN/DP answers this one with 0xD402.
            "unknown SZL index": ("4401", szl("ff09000401115050"), 0xD402),
            "unknown SZL subfunction": ("447f", szl("0a000000"), 0x8104),
            "unknown group": ("4f01", szl("0a000000"), 0x8104),
            "truncated data": ("4401", b"\xff", 0x8500),
        }
        for name, (function, data, expected) in cases.items():
            with self.subTest(name):
                sock = self._handshaked_socket()
                params = bytes.fromhex("0001120411" + function + "00")
                reply = self._userdata(sock, params, data)
                self.assertEqual(reply[:3], (7, 0x0B00, 0))
                group, subfunction = bytes.fromhex(function)
                self.assertEqual(
                    reply[3][:7],
                    bytes.fromhex("0001120812") + bytes([group + 0x40, subfunction]),
                )
                self.assertEqual(unpack("!H", reply[3][10:12])[0], expected)
                self.assertEqual(reply[4], b"\x0a\x00\x00\x00")
                self._assert_db_read_works(sock)
                sock.close()

    def test_malformed_frames_do_not_end_the_session(self):
        """Frames without a usable S7 header are logged and skipped."""
        sock = self._handshaked_socket()
        for s7 in (b"", b"\xff" * 6, b"\x72\x01\x00\x00", b"\x32\x01", b"\x32\x03" * 5):
            sock.sendall(self._frame(s7))
        self._assert_db_read_works(sock)
        # Lengths that point past the end of the frame
        sock.sendall(self._frame(bytes.fromhex("32010000000affffffff04")))
        self.assertEqual(self._recv_s7(sock)[:3], (2, 0x0A, 0x8500))
        self._assert_db_read_works(sock)
        sock.close()

    def test_refused_requests_are_logged_decoded(self):
        sock = self._handshaked_socket()
        drain_log_queue(self.handle)
        self._job(sock, b"\xaa\x01")
        self._userdata(
            sock,
            bytes.fromhex("0001120411440100"),
            bytes.fromhex("ff09000499990003"),
        )
        self._assert_db_read_works(sock)
        sock.close()
        events = [e for e in drain_log_queue(self.handle) if "error" in e]
        self.assertTrue(events[0]["request"].endswith("aa01"))
        refused = [e["data"] for e in events]
        self.assertEqual(refused[0]["function"], 0xAA)
        self.assertEqual(refused[0]["error_code"], 0x8104)
        self.assertEqual(refused[1]["group"], 4)
        self.assertEqual(refused[1]["subfunction"], 1)
        self.assertEqual(refused[1]["szl_id"], 0x9999)
        self.assertEqual(refused[1]["szl_index"], 3)

    # Captured requests of python-snap7, STEP 7 and TIA Portal
    # (github.com/gymgit/s7-pcaps).
    PLC_STOP = bytes.fromhex("29000000000009") + b"P_PROGRAM"
    PLC_HOT_START = bytes.fromhex("28000000000000fd000009") + b"P_PROGRAM"
    PLC_COLD_START = bytes.fromhex("28000000000000fd0002432009") + b"P_PROGRAM"

    def _read_szl(self, sock, szl_id, index=0):
        """Return the SZL data after the 8-byte header, checking the header."""
        params = bytes.fromhex("0001120411440100")
        item = pack("!BBHHH", 0xFF, 0x09, 4, szl_id, index)
        _, _, _, reply_params, data = self._userdata(sock, params, item)
        self.assertEqual(reply_params[10:12], b"\x00\x00")
        got_id, _, size, count = unpack("!HHHH", data[4:12])
        self.assertEqual(got_id, szl_id)
        self.assertEqual(len(data) - 12, size * count)
        return [data[12 + i * size : 12 + (i + 1) * size] for i in range(count)]

    def _leds(self, sock, szl_id):
        return {r[1]: r[2] for r in self._read_szl(sock, szl_id)}

    def test_cpu_stop_and_start_show_in_status_szls(self):
        sock = self._handshaked_socket()
        steps = (
            (None, 0x08, 1, 0, b"\x43\x02\xff\x68"),
            (self.PLC_STOP, 0x04, 0, 1, b"\x43\x04\xff\x84"),
            (self.PLC_HOT_START, 0x08, 1, 0, b"\x43\x02\xff\x68"),
            (self.PLC_STOP, 0x04, 0, 1, b"\x43\x04\xff\x84"),
            (self.PLC_COLD_START, 0x08, 1, 0, b"\x43\x02\xff\x68"),
        )
        for request, mode, run_led, stop_led, event in steps:
            if request:
                reply = self._job(sock, request)
                self.assertEqual(reply[0], 3)
                self.assertEqual(reply[2:], (0, request[:1], b""))
            (state,) = self._read_szl(sock, 0x0424)
            self.assertEqual((len(state), state[3]), (20, mode))
            for szl_id in (0x0019, 0x0074):
                leds = self._leds(sock, szl_id)
                self.assertEqual((leds[4], leds[5]), (run_led, stop_led))
            # Newest diagnostic buffer entry first
            self.assertEqual(self._read_szl(sock, 0x00A0)[0][:4], event)
        sock.close()

    def test_diagnostic_buffer_is_bounded(self):
        for _ in range(50):
            self.s7_instance.cpu.stop()
            self.s7_instance.cpu.start()
        sock = self._handshaked_socket()
        self.assertEqual(len(self._read_szl(sock, 0x00A0)), 10)
        sock.close()

    def test_cpu_state_is_per_server_instance(self):
        other = S7Server(template={}, template_directory="", args=None)
        self.s7_instance.cpu.stop()
        self.assertTrue(other.cpu.running)

    def test_pi_services(self):
        """Compress, copy RAM to ROM, insert and delete are acknowledged."""
        cases = {
            "_GARB": ("28000000000000fd0000055f47415242", b""),
            "_MODU": ("28000000000000fd00024550055f4d4f4455", b"EP"),
            "_INSE": (
                "28000000000000fd000a01003041303030303150055f494e5345",
                b"0A00001P",
            ),
            "_DELE": (
                "28000000000000fd000a01003041303030303141055f44454c45",
                b"0A00001A",
            ),
        }
        sock = self._handshaked_socket()
        drain_log_queue(self.handle)
        for name, (request, _) in cases.items():
            with self.subTest(name):
                reply = self._job(sock, bytes.fromhex(request))
                self.assertEqual((reply[0], reply[2], reply[3]), (3, 0, b"\x28"))
        self._assert_db_read_works(sock)
        sock.close()
        logged = {
            e["data"]["pi_service"]: e["data"]["pi_argument"]
            for e in drain_log_queue(self.handle)
            if "pi_service" in e["data"]
        }
        self.assertEqual(set(logged), set(cases))
        for name, (_, argument) in cases.items():
            self.assertTrue(logged[name].endswith(argument.decode()))

    def _cotp_connect(self, dst_tsap):
        """Send a COTP connection request; return (socket, reply TPDU)."""
        sock = socket.create_connection((self.server_host, self.server_port), 2)
        sock.sendall(
            bytes.fromhex("0300001611e00000001400c1020100c202")
            + pack("!H", dst_tsap)
            + bytes.fromhex("c0010a")
        )
        header = self._recv_exact(sock, 4)
        return sock, self._recv_exact(sock, unpack("!H", header[2:])[0] - 4)

    def test_rack_and_slot_sweep_finds_one_cpu(self):
        found = []
        for rack in range(8):
            for slot in range(32):
                sock, reply = self._cotp_connect(0x0100 | rack << 5 | slot)
                if reply[1] == 0xD0:
                    found.append((rack, slot))
                else:
                    # Disconnect Request: our reference, then the server hangs up
                    self.assertEqual(reply[:4], b"\x06\x80\x00\x14")
                    self.assertEqual(sock.recv(1), b"")
                sock.close()
        self.assertEqual(found, [(0, 2)])

    def test_tsaps_are_optional_in_the_template(self):
        self.s7_instance.wrapped.tsaps = []
        sock, reply = self._cotp_connect(0x0317)
        sock.close()
        self.assertEqual(reply[1], 0xD0)

    def test_split_and_coalesced_frames(self):
        sock = self._handshaked_socket()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        item = s7comm_client.s7._var_item(0x84, 1, 0, 2)
        header = pack("!BBHHHH", 0x32, 1, 0, 1, 14, 0)
        request = self._frame(header + b"\x04\x01" + item)
        for byte in request:
            sock.sendall(bytes([byte]))
            time.sleep(0.002)
        self.assertEqual(self._recv_s7(sock)[:3], (3, 1, 0))
        sock.sendall(request * 3)
        for _ in range(3):
            self.assertEqual(self._recv_s7(sock)[:3], (3, 1, 0))
        sock.close()

    def test_cotp_fragments_are_reassembled(self):
        sock = self._handshaked_socket()
        s7 = pack("!BBHHHH", 0x32, 1, 0, 9, 14, 0) + b"\x04\x01"
        s7 += s7comm_client.s7._var_item(0x84, 1, 0, 2)
        sock.sendall(self._frame(s7[:5], eot=0) + self._frame(b"", eot=0))
        sock.sendall(self._frame(s7[5:20], eot=0) + self._frame(s7[20:]))
        self.assertEqual(self._recv_s7(sock)[:4], (3, 9, 0, b"\x04\x01"))
        sock.close()

    def test_endless_cotp_fragments_end_the_session(self):
        sock = self._handshaked_socket()
        with self.assertRaises(OSError):
            for _ in range(100):
                sock.sendall(self._frame(b"\x32" * 1000, eot=0))
                time.sleep(0.001)
            self._recv_exact(sock, 1)
        sock.close()

    def test_slow_frame_is_dropped(self):
        """The time limit covers a whole frame, not each byte."""
        self.s7_instance.wrapped.timeout = 0.3
        sock = self._handshaked_socket()
        started = time.monotonic()
        with self.assertRaises(OSError):
            for byte in self._frame(b"\x32" * 100):
                sock.sendall(bytes([byte]))
                time.sleep(0.05)
        self.assertLess(time.monotonic() - started, 2)
        sock.close()

    def _read_item(self, sock, word_len, count, db, area, address):
        item = pack("!BBBBHHI", 0x12, 10, 0x10, word_len, count, db, area << 24)
        item = item[:-3] + address.to_bytes(3, "big")
        return self._job(sock, b"\x04\x01" + item)[4]

    def _write_item(self, sock, word_len, count, db, area, address, data):
        item = pack("!BBBBHHI", 0x12, 10, 0x10, word_len, count, db, area << 24)
        item = item[:-3] + address.to_bytes(3, "big")
        return self._job(sock, b"\x05\x01" + item, data)[4]

    def test_read_transport_sizes(self):
        """Transport size and length unit depend on the requested type."""
        db = conpot_core.get_databus().get_value("s7_db1")
        db[0:8] = b"\x04\x02\x03\x04\x05\x06\x07\x08"
        cases = (
            # word length, count, bit address, reply; * = captured on a real CPU
            ("BIT *", 0x01, 1, 2, "ff03000101"),
            ("BIT", 0x01, 1, 3, "ff03000100"),
            ("BYTE *", 0x02, 2, 8, "ff0400100203"),
            ("WORD", 0x04, 1, 0, "ff0400100402"),
            ("INT", 0x05, 1, 0, "ff0500100402"),
            ("DWORD *", 0x06, 1, 0, "ff04002004020304"),
            ("REAL *", 0x08, 1, 0, "ff07000404020304"),
        )
        sock = self._handshaked_socket()
        for name, word_len, count, address, expected in cases:
            with self.subTest(name):
                data = self._read_item(sock, word_len, count, 1, 0x84, address)
                self.assertEqual(data.hex(), expected)
        sock.close()

    def test_item_errors(self):
        sock = self._handshaked_socket()
        cases = (
            # A CPU 315-2 PN/DP answers a missing DB with 0a000000.
            ("missing DB", (0x02, 64, 99, 0x84, 0), "0a000000"),
            ("out of range", (0x02, 8, 1, 0x84, 255 * 8), "05000000"),
            ("unknown type", (0x77, 1, 1, 0x84, 0), "06000000"),
            ("several bits", (0x01, 2, 1, 0x84, 0), "06000000"),
            ("unknown area", (0x02, 1, 0, 0x99, 0), "0a000000"),
        )
        for name, item, expected in cases:
            with self.subTest(name):
                self.assertEqual(self._read_item(sock, *item).hex(), expected)
        # More data than any PDU can carry
        item = s7comm_client.s7._var_item(0x84, 1, 0, 250)
        reply = self._job(sock, b"\x04\xff" + item * 255)
        self.assertEqual(reply[:3], (2, 0x0B00, 0x8500))
        self._assert_db_read_works(sock)
        sock.close()

    def test_write_bit_and_real(self):
        db = conpot_core.get_databus().get_value("s7_db1")
        db[0:8] = bytes(8)
        sock = self._handshaked_socket()
        data = bytes.fromhex("0003000101")
        self.assertEqual(self._write_item(sock, 1, 1, 1, 0x84, 5, data), b"\xff")
        self.assertEqual(db[0], 0x20)
        # Written to a CPU 315-2 PN/DP by python-snap7: REAL length is in bytes
        data = bytes.fromhex("0007000479e9f642")
        self.assertEqual(self._write_item(sock, 8, 1, 1, 0x84, 32, data), b"\xff")
        self.assertEqual(bytes(db[4:8]), b"\x79\xe9\xf6\x42")
        # Less data than the item announces
        data = bytes.fromhex("0004000879")
        self.assertEqual(self._write_item(sock, 4, 1, 1, 0x84, 0, data), b"\x07")
        self.assertEqual(db[0], 0x20)
        sock.close()

    def test_timers_counters_and_peripherals(self):
        bus = conpot_core.get_databus()
        bus.get_value("s7_timers")[6:8] = b"\x01\x23"
        bus.get_value("s7_counters")[6:8] = b"\x04\x56"
        bus.get_value("s7_peripherals")[3] = 0x78
        sock = self._handshaked_socket()
        # Timers and counters are addressed by number; length is in bytes.
        self.assertEqual(
            self._read_item(sock, 0x1D, 2, 0, 0x1D, 3).hex(), "ff09000401230000"
        )
        self.assertEqual(
            self._read_item(sock, 0x1C, 1, 0, 0x1C, 3).hex(), "ff0900020456"
        )
        self.assertEqual(
            self._read_item(sock, 0x02, 1, 0, 0x80, 24).hex(), "ff04000878"
        )
        # A CPU 315-2 PN/DP refused both writes with item code 0x03.
        data = bytes.fromhex("000900020123")
        for area in (0x1C, 0x1D):
            self.assertEqual(self._write_item(sock, area, 1, 0, area, 0, data), b"\x03")
        sock.close()

    def test_memory_map_area_types(self):
        """Every S7 area can be declared; instance DBs are the same blocks."""
        memory_map = S7MemoryMap()
        for area in ("P", "L", "V", "T", "C"):
            memory_map.register(area, 0, "s7_merkers")
        for code in (0x80, 0x86, 0x87, 0x1C, 0x1D):
            self.assertEqual(len(memory_map.read(code, 0, 0, 2)), 2)
        memory_map.register("DB", 5, "s7_merkers")
        self.assertEqual(len(memory_map.read(0x85, 5, 0, 2)), 2)

    # STEP 7 legitimizing at a CPU with protection level 3, password "toor"
    # (github.com/gymgit/s7-pcaps, step7_s300_AuthPassword.pcapng frame 3)
    SET_PASSWORD = bytes.fromhex("0001120411450100")
    CLEAR_PASSWORD = bytes.fromhex("0001120411450200")
    PASSWORD_TOOR = bytes.fromhex("ff090008213a1b1d6e681b1d")
    PASSWORD_ROOT = bytes.fromhex("ff090008273a1d1b686e1d1b")

    def _protect(self, level, password="toor"):
        self.s7_instance.cpu.protection_level = level
        self.s7_instance.cpu.password = password

    def _read_db(self, sock):
        item = s7comm_client.s7._var_item(0x84, 1, 0, 2)
        return self._job(sock, b"\x04\x01" + item)[2]

    def _write_db(self, sock):
        item = s7comm_client.s7._var_item(0x84, 1, 0, 1)
        return self._job(sock, b"\x05\x01" + item, b"\x00\x04\x00\x08\x01")[2]

    def test_protection_level_is_reported(self):
        sock = self._handshaked_socket()
        for level, expected in ((1, (4, 1, 0, 1, 2)), (3, (4, 1, 3, 3, 2))):
            self._protect(level)
            for szl_id in (0x0132, 0x0232):
                (record,) = self._read_szl(sock, szl_id, 4)
                self.assertEqual(len(record), 40)
                self.assertEqual(unpack("!5H", record[:10]), expected)
        sock.close()

    def test_protection_level_limits_access(self):
        for level, read, write in ((1, 0, 0), (2, 0, 0xD241), (3, 0xD241, 0xD241)):
            with self.subTest(level=level):
                self._protect(level)
                self.s7_instance.cpu.start()
                sock = self._handshaked_socket()
                self.assertEqual(self._read_db(sock), read)
                self.assertEqual(self._write_db(sock), write)
                self.assertEqual(self._job(sock, self.PLC_STOP)[2], write)
                self.assertEqual(self.s7_instance.cpu.running, write != 0)
                # Identification stays readable
                self._read_szl(sock, 0x0011)
                sock.close()

    def _set_password(self, sock, data):
        reply = self._userdata(sock, self.SET_PASSWORD, data)
        self.assertEqual(reply[4], b"\x0a\x00\x00\x00")
        return unpack("!H", reply[3][10:12])[0]

    def test_password_unlocks_only_its_connection(self):
        self._protect(3)
        sock, other = self._handshaked_socket(), self._handshaked_socket()
        drain_log_queue(self.handle)
        self.assertEqual(self._set_password(sock, self.PASSWORD_ROOT), 0xD602)
        self.assertEqual(self._read_db(sock), 0xD241)
        self.assertEqual(self._set_password(sock, self.PASSWORD_TOOR), 0)
        self.assertEqual((self._read_db(sock), self._write_db(sock)), (0, 0))
        self.assertEqual(self._read_db(other), 0xD241)
        reply = self._userdata(sock, self.CLEAR_PASSWORD)
        self.assertEqual(reply[3][10:12], b"\x00\x00")
        self.assertEqual(self._read_db(sock), 0xD241)
        sock.close()
        other.close()
        attempts = [
            (e["data"]["password"], e["data"]["success"])
            for e in drain_log_queue(self.handle)
            if e["event_type"] == "S7_PASSWORD"
        ]
        self.assertEqual(attempts, [("root", False), ("toor", True)])

    def test_password_edge_cases(self):
        sock = self._handshaked_socket()
        # No password configured, and passwords of the wrong length
        self.assertEqual(self._set_password(sock, self.PASSWORD_TOOR), 0xD605)
        for data in ("ff090000", "ff09000421222324", "ff090008213a", "ff"):
            self.assertEqual(self._set_password(sock, bytes.fromhex(data)), 0xD601)
        self._assert_db_read_works(sock)
        sock.close()

    def test_protection_comes_from_the_template(self):
        server = S7Server(
            template={"protection": {"level": 2, "password": "toor"}},
            template_directory="",
            args=None,
        )
        self.assertEqual(
            (server.cpu.protection_level, server.cpu.password), (2, "toor")
        )

    LIST_ALL = bytes.fromhex("0001120411430100")
    LIST_TYPE = bytes.fromhex("0001120411430200")
    BLOCK_INFO = bytes.fromhex("0001120411430300")

    def _block_store(self, **config):
        """Give the server a block store that writes to memory."""
        config.setdefault(
            "blocks", [{"type": "OB", "number": 1, "data": "6500", "name": "MAIN"}]
        )
        store = S7BlockStore(config, open_fs("mem://"))
        # The interface registry keeps the server alive until the process exits.
        self.addCleanup(setattr, self.s7_instance.cpu, "blocks", None)
        self.s7_instance.cpu.blocks = store
        return store

    def _upload(self, sock, name):
        """Upload a block; return its bytes or the error code."""
        params = bytes.fromhex("1d0000000000000009") + name
        pdu_type, _, error, params, _ = self._job(sock, params)
        if error:
            return error
        self.assertEqual((pdu_type, params[:4], params[8]), (3, b"\x1d\x00\x01\x00", 7))
        upload_id, length = params[4:8], int(params[9:])
        block, more = b"", 1
        while more:
            _, _, error, params, data = self._job(sock, b"\x1e\x00\x00\x00" + upload_id)
            self.assertEqual((error, params[0]), (0, 0x1E))
            self.assertEqual(unpack("!HH", data[:4]), (len(data) - 4, 0x00FB))
            block, more = block + data[4:], params[1]
        reply = self._job(sock, b"\x1f\x00\x00\x00" + upload_id)
        self.assertEqual(reply[2:], (0, b"\x1f", b""))
        self.assertEqual(len(block), length)
        return block

    def _request_download(self, sock, name, size):
        params = bytes.fromhex("1a0001000000000009") + name
        params += "\r1{0:06d}{1:06d}".format(size, 0).encode()
        return self._job(sock, params)[2]

    def _download(self, sock, name, block, size=None):
        """Download a block the way STEP 7 does; return the error code."""
        error = self._request_download(sock, name, size or len(block))
        if error:
            return error
        while True:
            pdu_type, ref, _, params, _ = self._recv_s7(sock)
            self.assertEqual((pdu_type, params[8:]), (1, b"\x09" + name))
            if params[0] == 0x1C:
                self._send_ack_data(sock, ref, b"\x1c")
                return 0
            self.assertEqual(params[:8], b"\x1b" + bytes(7))
            chunk, block = block[:200], block[200:]
            data = pack("!HH", len(chunk), 0x00FB) + chunk
            self._send_ack_data(sock, ref, b"\x1b" + bytes([bool(block)]), data)

    def _send_ack_data(self, sock, ref, params, data=b"", error=0):
        header = pack("!BBHHHHH", 0x32, 3, 0, ref, len(params), len(data), error)
        sock.sendall(self._frame(header + params + data))

    def test_block_lists_and_info(self):
        self._block_store(
            blocks=[
                {"type": "OB", "number": 1, "data": "6500", "name": "MAIN"},
                {"type": "DB", "number": 1, "size": 16},
                {"type": "DB", "number": 300, "size": 2},
            ]
        )
        sock = self._handshaked_socket()
        reply = self._userdata(sock, self.LIST_ALL)
        self.assertEqual(reply[3].hex(), "000112081283010100000000")
        # Type order of a CPU 315-2 PN/DP
        self.assertEqual(
            reply[4].hex(),
            "ff09001c30380001304500003043000030410002304200003044000030460000",
        )
        data = b"\xff\x09\x00\x02\x30\x41"
        reply = self._userdata(sock, self.LIST_TYPE, data)
        self.assertEqual(reply[4].hex(), "ff09000800012205012c2205")
        reply = self._userdata(sock, self.BLOCK_INFO, b"\xff\x09\x00\x080800001A")
        info = reply[4]
        self.assertEqual(len(info), 82)
        self.assertEqual(info[:12].hex(), "ff09004e0100004a22007070")
        self.assertEqual(info[15:18], b"\x08\x00\x01")  # OB 1
        self.assertEqual(info[62:70], b"MAIN\x00\x00\x00\x00")
        # Refused with the code captured for a missing DB, and for an empty type
        for params, data, expected in (
            (self.BLOCK_INFO, b"\xff\x09\x00\x080A00009A", 0xD209),
            (self.BLOCK_INFO, b"\xff\x09\x00\x080Axxxx9A", 0xD201),
            (self.LIST_TYPE, b"\xff\x09\x00\x0200", 0xD201),
            (self.LIST_TYPE, b"\xff\x09\x00\x020C", 0xD20E),
            (self.LIST_TYPE, b"\xff", 0xD201),
        ):
            reply = self._userdata(sock, params, data)
            self.assertEqual(unpack("!H", reply[3][10:])[0], expected)
        self._assert_db_read_works(sock)
        sock.close()

    def test_block_upload(self):
        self._block_store(blocks=[{"type": "DB", "number": 1, "size": 1000}])
        sock = self._handshaked_socket()
        block = self._upload(sock, b"_0A00001A")
        self.assertEqual(len(block), 36 + 1000 + 36)
        self.assertEqual(block[:8], b"\x70\x70\x01\x01\x05\x0a\x00\x01")
        self.assertEqual(unpack("!I", block[8:12])[0], len(block))
        self.assertEqual(self._upload(sock, b"_0A00002A"), 0xD209)
        # Captured from a CPU 315-2 PN/DP for a missing OB
        self.assertEqual(self._upload(sock, b"_0800000A"), 0xD20C)
        self.assertEqual(self._upload(sock, b"../../etc"), 0xD201)
        # Upload without a start
        self.assertEqual(self._job(sock, bytes.fromhex("1e00000000000007"))[2], 0x8401)
        self._assert_db_read_works(sock)
        sock.close()

    def test_block_download_is_captured(self):
        store = self._block_store()
        sock = self._handshaked_socket()
        drain_log_queue(self.handle)
        block = bytes(range(256)) * 3
        self.assertEqual(self._download(sock, b"_0800001P", block), 0)
        self.assertEqual(self._upload(sock, b"_0800001A"), block)
        digest = hashlib.sha256(block).hexdigest()
        self.assertEqual(store.data_fs.listdir("/"), [digest])
        self.assertEqual(store.data_fs.readbytes(digest), block)
        (event,) = [
            e["data"]
            for e in drain_log_queue(self.handle)
            if e["event_type"] == "S7_BLOCK_DOWNLOAD"
        ]
        self.assertEqual(
            (event["block"], event["size"], event["sha256"], event["stored"]),
            ("OB1", len(block), digest, True),
        )
        # The same content again takes no further space
        self.assertEqual(self._download(sock, b"_0A00007P", block), 0)
        self.assertEqual(store.data_fs.listdir("/"), [digest])
        self.assertEqual(store.quota.total_upload_files, 1)
        # Delete
        request = bytes.fromhex("28000000000000fd000a0100") + b"0A00007A\x05_DELE"
        self.assertEqual(self._job(sock, request)[2], 0)
        self.assertEqual(self._job(sock, request)[2], 0xD209)
        self.assertEqual(self._upload(sock, b"_0A00007A"), 0xD209)
        sock.close()

    def test_block_download_limits(self):
        store = self._block_store(
            max_upload_size=1000,
            max_total_upload_size=2500,
            max_source_upload_size=1500,
        )
        sock = self._handshaked_socket()
        name = b"_0A00001P"
        self.assertEqual(self._request_download(sock, name, 1001), 0xD20F)
        self.assertEqual(self._request_download(sock, name, 0), 0xD219)
        self.assertEqual(self._request_download(sock, b"_0Z00001P", 10), 0xD201)
        self.assertEqual(self._request_download(sock, b"_0A65536P", 10), 0xD201)
        self.assertEqual(self._download(sock, name, b"a" * 1000), 0)
        # Per source, then in total
        self.assertEqual(self._request_download(sock, name, 501), 0x8301)
        self.assertEqual(store.capture("192.0.2.1", b"b" * 1000)[1], True)
        self.assertEqual(store.capture("192.0.2.2", b"c" * 501)[1], False)
        self.assertEqual(len(store.data_fs.listdir("/")), 2)
        self._assert_db_read_works(sock)
        sock.close()

    def test_misbehaving_downloads_are_dropped(self):
        """Sending more than announced, nothing at all, garbage or an error."""
        store = self._block_store()
        too_long = pack("!HH", 200, 0x00FB) + b"x" * 200
        for params, data, error in (
            (b"\x1b\x01", too_long, 0),
            (b"\x1b\x00", too_long, 0),
            (b"\x1b\x01", b"\x00\x00\x00\xfb", 0),
            (b"\x1b\x01", b"\x00\x09\x00\xfbx", 0),
            (b"\x1b", b"", 0),
            (b"", b"", 0x8500),
        ):
            with self.subTest(params=params, data=data[:8], error=error):
                sock = self._handshaked_socket()
                self.assertEqual(self._request_download(sock, b"_0A00009P", 100), 0)
                ref = self._recv_s7(sock)[1]
                self._send_ack_data(sock, ref, params, data, error)
                self._assert_db_read_works(sock)
                sock.close()
        self.assertEqual(store.data_fs.listdir("/"), [])
        self.assertIsNone(store.get("A", 9))

    def test_block_store_is_bounded(self):
        store = self._block_store()
        for number in range(1000):
            store.put("A", number, b"x")
        self.assertEqual(len(store.numbers("A")), MAX_DOWNLOADED_BLOCKS)
        # Template blocks are not pushed out
        self.assertEqual(len(store.numbers("8")), 1)

    def _setup(self, sock, calling, called, pdu_size):
        params = pack("!BBHHH", 0xF0, 0, calling, called, pdu_size)
        reply = self._job(sock, params)
        self.assertEqual((reply[0], reply[2]), (3, 0))
        return unpack("!xxHHH", reply[3])

    def test_pdu_size_is_capped(self):
        """S7-300 CPUs answer 240, whatever larger size is requested."""
        sock = self._handshaked_socket()
        # The first three are captured (github.com/gymgit/s7-pcaps)
        for request, expected in (
            ((1, 1, 480), (1, 1, 240)),
            ((1, 1, 1920), (1, 1, 240)),
            ((1, 3, 240), (1, 2, 240)),
            ((1, 1, 0xFFFF), (1, 1, 240)),
            ((1, 1, 0), (1, 1, 240)),
        ):
            with self.subTest(request):
                self.assertEqual(self._setup(sock, *request), expected)
        # 14 bytes of header and parameters, 4 of item header
        for size, error in ((222, 0), (223, 0x8500)):
            item = s7comm_client.s7._var_item(0x84, 1, 0, size)
            self.assertEqual(self._job(sock, b"\x04\x01" + item)[2], error)
        sock.close()

    def test_pdu_size_from_the_template(self):
        self.s7_instance.cpu.max_pdu_size = 480
        sock = self._handshaked_socket()
        self.assertEqual(self._setup(sock, 1, 1, 960)[2], 480)
        self.assertEqual(self._setup(sock, 1, 1, 400)[2], 400)
        sock.close()

    def test_long_szl_is_fragmented(self):
        """Replay how Snap7 read SZL 0x001C from a CPU 315-2 PN/DP."""
        sock = self._handshaked_socket()
        request = bytes.fromhex("0001120411440100")
        item = bytes.fromhex("ff090004001c0000")
        follow_up = bytes.fromhex("000112081244010000000000")
        first = self._userdata(sock, request, item)
        self.assertEqual(first[3][:7], bytes.fromhex("00011208128401"))
        unit_reference, more = first[3][8], first[3][9]
        self.assertNotEqual(unit_reference, 0)
        self.assertEqual((more, len(first[4]) - 4), (1, 214))
        # Another request in between does not disturb the rest
        self._assert_db_read_works(sock)
        second = self._userdata(sock, follow_up)
        self.assertEqual(second[3][8:], bytes([unit_reference, 0, 0, 0]))
        body = first[4][4:] + second[4][4:]
        size, count = unpack("!HH", body[4:8])
        self.assertEqual(len(body), 8 + size * count)
        # Nothing left to ask for
        reply = self._userdata(sock, follow_up)
        self.assertEqual(unpack("!H", reply[3][10:])[0], 0x8401)
        sock.close()

    def _confirm(self, sock, tpdu_param="c0010a", client_ref=0x000C):
        """Send a COTP connection request and return the whole confirm frame.

        ``tpdu_param`` is the hex of the TPDU size parameter, or empty.
        """
        cotp = (
            bytes.fromhex("e00000")
            + pack("!H", client_ref)
            + bytes.fromhex("00c1020100c2020102" + tpdu_param)
        )
        sock.sendall(pack("!BBHB", 3, 0, 5 + len(cotp), len(cotp)) + cotp)
        header = self._recv_exact(sock, 4)
        return header + self._recv_exact(sock, unpack("!H", header[2:])[0] - 4)

    def _open(self):
        sock = socket.create_connection((self.server_host, self.server_port), 2)
        self.addCleanup(sock.close)
        return sock

    def test_cotp_confirm_bytes(self):
        """The confirm has the layout CPUs send: TPDU size, then both TSAPs.

        Layout captured from S7-300 and S7-1500 CPUs, which confirm the offered
        size 0x09 or 0x0A and name a source reference of their own
        (github.com/automayt/ICS-pcap, S7 directory).
        """
        for code in ("09", "0a"):
            with self.subTest(code):
                reply = self._confirm(self._open(), "c001" + code)
                source_ref = reply[8:10]
                self.assertNotEqual(source_ref, b"\x00\x00")
                self.assertEqual(
                    reply.hex(),
                    "0300001611d0000c"
                    + source_ref.hex()
                    + "00c001"
                    + code
                    + "c1020100c2020102",
                )

    def test_cotp_source_reference_per_connection(self):
        first, second = self._open(), self._open()
        first_ref = self._confirm(first)[8:10]
        second_ref = self._confirm(second)[8:10]
        self.assertNotIn(b"\x00\x00", (first_ref, second_ref))
        self.assertNotEqual(first_ref, second_ref)
        # Kept for as long as the connection lasts
        self.assertEqual(self._confirm(first)[8:10], first_ref)

    def test_cotp_source_reference_wraps_past_zero(self):
        self.s7_instance.wrapped._references = itertools.count(0xFFFF)
        refs = [self._confirm(self._open())[8:10] for _ in range(3)]
        self.assertEqual(refs, [b"\xff\xff", b"\x00\x01", b"\x00\x02"])

    def test_cotp_tpdu_size_offers(self):
        """A size is never confirmed above the offer or what the server takes."""
        cases = {
            "c00107": "c00107",
            "c00108": "c00108",
            # More than the server takes
            "c0010b": "c0010a",
            "c001ff": "c0010a",
            # Not a TPDU size, or no one-byte value: confirmed without one
            "c00106": "",
            "c00100": "",
            "c002000a": "",
            "": "",
        }
        for offered, confirmed in cases.items():
            with self.subTest(offered=offered):
                reply = self._confirm(self._open(), offered)
                self.assertEqual(reply[11:-8].hex(), confirmed)
                self.assertEqual(reply[-8:].hex(), "c1020100c2020102")
                self.assertEqual((reply[3], reply[4]), (len(reply), len(reply) - 5))

    def test_tpdu_size_bounds_the_pdu_size(self):
        """A PDU and its 3 byte DT header fit in the confirmed TPDU."""
        self.s7_instance.cpu.max_pdu_size = 960
        for offered, expected in (
            ("c00107", 125),
            ("c00108", 253),
            ("c00109", 509),
            ("c0010a", 960),
            ("", 960),
        ):
            with self.subTest(offered=offered):
                sock = self._open()
                self._confirm(sock, offered)
                self.assertEqual(self._setup(sock, 1, 1, 960)[2], expected)

    def test_tpdu_size_bounds_replies_without_setup(self):
        sock = self._open()
        self._confirm(sock, "c00107")
        # 14 bytes of header and parameters, 4 of item header
        for size, error in ((107, 0), (108, 0x8500)):
            item = s7comm_client.s7._var_item(0x84, 1, 0, size)
            self.assertEqual(self._job(sock, b"\x04\x01" + item)[2], error)
