# Copyright (C) 2018  Abhinav Saxena <xandfury@gmail.com>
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

import re
import time
import unittest
import socket

import pytest

import conpot.core as conpot_core
from conpot.protocols import schemas
from conpot.protocols.guardian_ast.guardian_ast_server import GuardianASTServer
from conpot.utils.server_tasks import (
    drain_log_queue,
    get_log_event,
    spawn_test_server,
    teardown_test_server,
)

DATA = {
    "I20100": b"\nI20100\n05/30/2018 19:15\n\nSTATOIL STATION\n\n\n\nIN-TANK INVENTORY\n\nTANK PRODUCT             VOLUME TC VOLUME   ULLAGE   HEIGHT    WATER     TEMP\n  1  SUPER                 2428      2540     4465    39.88     6.62    53.74\n  2  UNLEAD                7457      7543     7874    65.59     8.10    58.17\n  3  DIESEL                6532      6664     4597    33.06     5.91    57.91\n  4  PREMIUM               2839      2867     4597    66.57     4.49    57.88\n",
    "I20200": b"\nI20200\n05/30/2018 19:17\n\nSTATOIL STATION\n\n\n\nDELIVERY REPORT\n\nT 1:SUPER                 \nINCREASE   DATE / TIME             GALLONS TC GALLONS WATER  TEMP DEG F  HEIGHT\n\n      END: 05/30/2018 14:14         1947       2064   5.32      56.55    65.48\n    START: 05/30/2018 14:04         1347       1464   5.32      56.55    42.480000000000004\n   AMOUNT:                          1647       1764\n\n",
    "I20300": b"\nI20300\n05/30/2018 19:18\n\nSTATOIL STATION\n\n\nTANK 1    SUPER                 \n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\nTANK 2    UNLEAD                \n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\nTANK 3    DIESEL                \n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\nTANK 4    PREMIUM               \n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\n",
    "I20400": b"\nI20400\n05/30/2018 19:18\n\nSTATOIL STATION\n\n\n\nSHIFT REPORT\n\nSHIFT 1 TIME: 12:00 AM\n\nTANK PRODUCT\n\n  1  SUPER                  VOLUME TC VOLUME  ULLAGE  HEIGHT  WATER   TEMP\nSHIFT  1 STARTING VALUES      7950     8130    9372   31.03   1.25    52.60\n         ENDING VALUES        8890     9016    9717   84.03  1.25    52.60\n         DELIVERY VALUE          0\n         TOTALS                940\n\n",
    "I20500": b"\nI20500\n05/30/2018 19:18\n\n\nSTATOIL STATION\n\n\nTANK   PRODUCT                 STATUS\n\n  1    SUPER                   NORMAL\n\n  2    UNLEAD                  HIGH WATER ALARM\n                               HIGH WATER WARNING\n\n  3    DIESEL                  NORMAL\n\n  4    PREMIUM                 NORMAL\n\n",
}


@pytest.fixture(scope="class")
def guardian_ast_server(request):
    """One GuardianAST server for the whole test class (avoids per-test spawn cost)."""
    server, handle = spawn_test_server(
        GuardianASTServer, "guardian_ast", "guardian_ast"
    )
    request.cls.guardian_ast_server = server
    request.cls.server_handle = handle
    yield
    teardown_test_server(server, handle)


@pytest.mark.usefixtures("guardian_ast_server")
class TestGuardianAST(unittest.TestCase):

    def setUp(self):
        # Renames are shared by all clients and outlive the connection
        for number, name in enumerate(("SUPER", "UNLEAD", "DIESEL", "PREMIUM"), 1):
            self.guardian_ast_server.databus.set_value(f"product{number}", name)

    def test_I20100(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(b"\x01I20100\r\n")
        data = s.recv(1024)
        s.close()
        # FIXME: Omitting the time etc from data - mechanism to check them needed as well?
        self.assertEqual(
            data[:8] + data[24:156], DATA["I20100"][:8] + DATA["I20100"][24:156]
        )

    def test_I20100_literal_caret_A(self):
        # telnet/ncat users often type the two characters "^A" instead of SOH
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(b"^AI20100\r\n")
        data = s.recv(1024)
        s.close()
        self.assertEqual(
            data[:8] + data[24:156], DATA["I20100"][:8] + DATA["I20100"][24:156]
        )

    def test_I20200(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(b"\x01I20200\r\n")
        data = s.recv(1024)
        s.close()
        self.assertEqual(
            data[:8] + data[24:181], DATA["I20200"][:8] + DATA["I20200"][24:181]
        )

    def test_I20300(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(b"\x01I20300\r\n")
        data = s.recv(1024)
        s.close()
        self.assertEqual(data[:8] + data[24:], DATA["I20300"][:8] + DATA["I20300"][24:])

    def test_I20400(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(b"\x01I20400\r\n")
        data = s.recv(1024)
        s.close()
        self.assertEqual(
            data[:8] + data[24:202], DATA["I20400"][:8] + DATA["I20400"][24:202]
        )

    def test_I20500(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(b"\x01I20500\r\n")
        data = s.recv(1024)
        s.close()
        self.assertEqual(data[:8] + data[24:], DATA["I20500"][:8] + DATA["I20500"][24:])

    def test_ast_error(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(b"\x01S6020\r\n")
        data = s.recv(1024)
        s.close()
        self.assertEqual(data, b"9999FF1B\n")

    def _inventory_after_rename(self, rename_cmd):
        """S602 has no reply; yield so the server applies the rename before I20100."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", self.guardian_ast_server.server.server_port))
        s.send(rename_cmd)
        time.sleep(0.01)
        s.send(b"\x01I20100\r\n")
        data = s.recv(1024)
        s.close()
        return data

    def test_S60201(self):
        data = self._inventory_after_rename(b"\x01S60201NONSUPER\r\n")
        self.assertIn(b"NONSUPER", data)

    def test_S60202(self):
        data = self._inventory_after_rename(b"\x01S60202TESTLEAD\r\n")
        self.assertIn(b"TESTLEAD", data)

    def test_S60203(self):
        data = self._inventory_after_rename(b"\x01S60203TESTDIESEL\r\n")
        self.assertIn(b"TESTDIESEL", data)

    def test_S60204(self):
        data = self._inventory_after_rename(b"\x01S60204TESTPREMIUM\r\n")
        self.assertIn(b"TESTPREMIUM", data)

    def test_S60200(self):
        data = self._inventory_after_rename(b"\x01S60200ULTIMATETEST\r\n")
        count = len(re.findall("(?=ULTIMATETEST)", data.decode()))
        self.assertEqual(count, 4)

    def _send(self, *commands):
        """Send each command on its own connection, return the last reply."""
        port = self.guardian_ast_server.server.server_port
        for command in commands:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(command)
                s.shutdown(socket.SHUT_WR)
                data = b""
                while chunk := s.recv(4096):
                    data += chunk
        return data

    def test_rename_is_seen_by_the_next_client(self):
        self.assertEqual(self._send(b"\x01S60203HACKED\r\n"), b"")
        for report in (b"I20100", b"I20300", b"I20500"):
            data = self._send(b"\x01" + report + b"\n")
            self.assertIn(b"HACKED".ljust(22), data)
            self.assertIn(b"UNLEAD".ljust(22), data)
            self.assertNotIn(b"DIESEL", data)

    def test_rename_all_with_literal_caret_A(self):
        self._send(b"^AS60200ALL TANKS\r\n")
        self.assertEqual(self._send(b"\x01I20100\n").count(b"ALL TANKS".ljust(22)), 4)

    def test_label_is_bounded_and_printable(self):
        normal = self._send(b"\x01I20100\n")
        for sent, shown in (
            (b"A" * 60000, b"A" * 20),
            (b"\x1b[2J\x00\xff\xfeB\tC\x7f", b"[2JBC"),
            (b"ONE\r\nTWO", b"ONE"),
            (b"", b""),
        ):
            self.assertEqual(self._send(b"\x01S60201" + sent + b"\r\n"), b"")
            data = self._send(b"\x01I20100\n")
            self.assertIn(b"\n  1  " + shown.ljust(22), data)
            self.assertEqual(len(data), len(normal))

    def test_rename_of_unknown_tank(self):
        self.assertEqual(self._send(b"\x01S60205NAME\n"), b"9999FF1B\n")

    def test_rename_is_logged_decoded(self):
        drain_log_queue(self.server_handle)
        self._send(b"\x01S60202\x1bNAME\r\n")
        events = drain_log_queue(self.server_handle)
        renames = [e for e in events if e["event_type"] == "AST S60202"]
        self.assertEqual([e["data"]["label"] for e in renames], ["NAME"])
        self.assertEqual(renames[0]["request"], b"\x01S60202\x1bNAME\r\n")

    def _connection_lost(self, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                event = get_log_event(self.server_handle, timeout=0.5)
            except TimeoutError:
                continue
            if event.get("event_type") == "CONNECTION_LOST":
                return True
        return False

    def test_close_before_terminator(self):
        # recv() returns b"" after the close, the read loop must stop
        conpot_core.get_sessionManager().purge_sessions()
        s = socket.create_connection(
            ("127.0.0.1", self.guardian_ast_server.server.server_port)
        )
        s.send(b"\x01I201")
        s.close()
        self.assertTrue(self._connection_lost())

    def test_unterminated_flood(self):
        conpot_core.get_sessionManager().purge_sessions()
        s = socket.create_connection(
            ("127.0.0.1", self.guardian_ast_server.server.server_port)
        )
        try:
            s.sendall(b"A" * 70000)
        except OSError:
            pass
        try:
            self.assertTrue(self._connection_lost())
        finally:
            s.close()


@pytest.mark.parametrize(
    "station, time_format, banner",
    [
        ("STATION A", None, rb"\d\d/\d\d/\d{4} \d\d:\d\d\n+STATION A\n"),
        (
            "DEPOT 7",
            "%b %d, %Y %H:%M",
            rb"[A-Z][a-z]{2} \d\d, \d{4} [\d:]{5}\n+DEPOT 7\n",
        ),
    ],
)
def test_banner_comes_from_the_template(station, time_format, banner):
    template = {"enabled": True, "host": "127.0.0.1", "port": 0}
    if time_format:
        template["time_format"] = time_format
    schemas.guardian_ast.validate({"guardian_ast": template})

    server, handle = spawn_test_server(
        lambda **kwargs: GuardianASTServer(**{**kwargs, "template": template}),
        "guardian_ast",
        "guardian_ast",
    )
    try:
        server.databus.set_value("station_name", station)
        for report in (b"I20100", b"I20200", b"I20300", b"I20400", b"I20500"):
            address = ("127.0.0.1", server.server.server_port)
            with socket.create_connection(address, timeout=2) as s:
                s.sendall(b"\x01" + report + b"\n")
                assert re.match(rb"\n" + report + rb"\n" + banner, s.recv(4096))
    finally:
        teardown_test_server(server, handle)
