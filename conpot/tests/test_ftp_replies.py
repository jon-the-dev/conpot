"""Reply codes and reply counts of the FTP server, checked on the wire."""

import socket
import unittest
from unittest import mock

import conpot.core as conpot_core
from conpot.core.filesystem import FSOperationNotPermitted
from conpot.protocols.ftp.ftp_handler import FTPCommandChannel
from conpot.protocols.ftp.ftp_server import FTPServer, parse_device_address
from conpot.protocols.ftp.ftp_utils import FTPException, passive_address
from conpot.utils.server_tasks import spawn_test_server, teardown_test_server

MOTD = "230-Technodrome - Mouser Factory. Authorized personnel only"


class TestFTPReplies(unittest.TestCase):
    def setUp(self):
        conpot_core.initialize_vfs()
        self.ftp_server, self.handle = spawn_test_server(FTPServer, "default", "ftp")
        self.config = self.ftp_server.handler.config
        self.address = (
            self.ftp_server.server.server_host,
            self.ftp_server.server.server_port,
        )
        self.control = socket.create_connection(self.address, timeout=5)
        self.addCleanup(self.control.close)
        self.assertEqual(self._replies(), ["220 FTP server ready."])

    def tearDown(self):
        teardown_test_server(self.ftp_server, self.handle)

    def _replies(self, quiet=0.4, first=8):
        """Every reply line that arrives until the server has been quiet."""
        data = b""
        self.control.settimeout(first)
        try:
            while True:
                chunk = self.control.recv(4096)
                if not chunk:
                    break
                data += chunk
                self.control.settimeout(quiet)
        except socket.timeout:
            pass
        return data.decode().splitlines()

    def _send(self, line, **kwargs):
        self.control.sendall(line.encode() + b"\r\n")
        return self._replies(**kwargs)

    def _codes(self, line, **kwargs):
        return [reply[:4] for reply in self._send(line, **kwargs)]

    def _login(self):
        self._send("USER nobody")
        self.assertEqual(self._codes("PASS nobody"), ["230-", "230 "])

    def _passive(self):
        """Enter passive mode and return the connected data socket."""
        self.control.sendall(b"PASV\r\n")
        reply = self.control.recv(4096).decode()
        self.assertTrue(reply.startswith("227 "), reply)
        numbers = reply[reply.index("(") + 1 : reply.index(")")].split(",")
        data = socket.create_connection(
            (self.address[0], int(numbers[4]) * 256 + int(numbers[5])), timeout=5
        )
        self.addCleanup(data.close)
        return data

    def test_login_replies_with_one_230(self):
        self._send("USER anonymous")
        self.assertEqual(
            self._send("PASS guest@example.com"), [MOTD, "230 Login successful."]
        )

    def test_login_without_and_with_multiline_motd(self):
        for motd, expected in (
            (None, ["230 Login successful."]),
            ("one\ntwo", ["230-one", "230-two", "230 Login successful."]),
        ):
            with self.subTest(motd=motd):
                self.config.motd = motd
                self._send("USER nobody")
                self.assertEqual(self._send("PASS nobody"), expected)
                self.assertEqual(self._codes("REIN"), ["220 "])

    def test_refused_login_and_out_of_sequence_pass(self):
        self.assertEqual(self._send("PASS x"), ["503 Login with USER first."])
        self._send("USER nobody")
        self.assertEqual(self._send("PASS wrong"), ["530 Login incorrect."])
        self._send("PASS nobody")
        self.assertEqual(self._codes("PASS nobody"), ["503 "])

    def test_one_500_for_an_unknown_command(self):
        # A blank line, as after an HTTP request line, is not a command
        self.assertEqual(
            self._send("GET / HTTP/1.0\r\n"), ["500 Command 'GET' not understood"]
        )
        self.control.sendall(b"\r\n\r\nNOOP\r\n")
        self.assertEqual([r[:4] for r in self._replies()], ["200 "])

    def test_stat_names_the_peer_and_the_server_port(self):
        self._login()
        port = self.address[1]
        self.assertIn(f" Connected to: 127.0.0.1:{port}", self._send("STAT"))
        self.config.public_port = 21
        self.assertIn(" Connected to: 127.0.0.1:21", self._send("STAT"))

    def test_passive_address_override_is_advertised(self):
        self._login()
        self.config.passive_address = "203.0.113.4"
        reply = self._send("PASV", quiet=0.2)[0]
        self.assertIn("(203,0,113,4,", reply)

    def test_listing_and_retrieval_end_with_one_226(self):
        self._login()
        for command in ("LIST", "NLST", "RETR ftp_data.txt"):
            with self.subTest(command=command):
                data = self._passive()
                self.assertEqual(self._codes(command), ["150 ", "226 "])
                self.assertTrue(data.recv(4096))

    def test_transfers_without_a_data_connection_get_one_425(self):
        self._login()
        commands = ("LIST", "NLST", "RETR ftp_data.txt", "STOR a", "STOU")
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(self._codes(command), ["425 "])
        # A data connection serves one transfer
        self._passive()
        self.assertEqual(self._codes("LIST"), ["150 ", "226 "])
        self.assertEqual(self._codes("LIST"), ["425 "])

    def test_store_unique_has_one_preliminary_reply(self):
        self._login()
        data = self._passive()
        self.control.sendall(b"STOU\r\n")
        data.sendall(b"payload")
        data.close()
        self.assertEqual([r[:4] for r in self._replies()], ["150 ", "226 "])

    def test_unused_passive_mode_sends_nothing_after_227(self):
        self._login()
        self.assertEqual(self._codes("PASV", quiet=6), ["227 "])
        self.assertEqual(self._codes("LIST"), ["425 "])

    def test_unreachable_port_fails_at_the_transfer(self):
        self._login()
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]
            argument = f"127,0,0,1,{port >> 8},{port & 0xFF}"
            self.assertEqual(self._codes(f"PORT {argument}"), ["200 "])
        self.assertEqual(self._codes("LIST"), ["425 "])

    def test_failure_codes_follow_the_command(self):
        self._login()
        self.assertEqual(self._codes("LIST missing"), ["450 "])
        self.assertEqual(self._codes("NLST missing"), ["450 "])
        self.assertEqual(self._codes("STAT missing"), ["450 "])
        self.assertEqual(self._codes("LIST *"), ["450 "])
        refused = mock.patch.object(
            self.config.vfs, "check_access", side_effect=FSOperationNotPermitted
        )
        with refused:
            for command, code in (
                ("LIST", "450 "),
                ("RETR ftp_data.txt", "550 "),
                ("DELE ftp_data.txt", "550 "),
                ("STOR new.txt", "553 "),
                ("STOU", "553 "),
                ("RNFR ftp_data.txt", "550 "),
                ("SITE CHMOD 644 ftp_data.txt", "550 "),
            ):
                with self.subTest(command=command):
                    self.assertEqual(self._codes(command), [code])


class TestPassiveAddress(unittest.TestCase):
    def test_address_the_client_reached(self):
        self.assertEqual(passive_address("10.0.0.5", "10.0.0.9", None), "10.0.0.5")

    def test_override(self):
        self.assertEqual(
            passive_address("10.0.0.5", "198.51.100.7", "203.0.113.4"), "203.0.113.4"
        )

    def test_loopback_is_only_advertised_to_loopback(self):
        self.assertEqual(
            passive_address("10.0.0.5", "198.51.100.7", "127.0.0.1"), "10.0.0.5"
        )
        self.assertEqual(
            passive_address("127.0.0.1", "127.0.0.1", "127.0.0.2"), "127.0.0.2"
        )

    def test_template_value(self):
        self.assertIsNone(parse_device_address(None))
        self.assertIsNone(parse_device_address(""))
        self.assertEqual(parse_device_address("203.0.113.4"), "203.0.113.4")
        for value in ("nat.example.org", "0.0.0.0", "224.0.0.1", "::1", 5):
            with self.subTest(value=value):
                self.assertRaises(FTPException, parse_device_address, value)


class TestPassiveDataPeer(unittest.TestCase):
    def test_data_connection_from_another_address_is_dropped(self):
        handler = object.__new__(FTPCommandChannel)
        handler.disconnect_client = True
        handler.client_address = ("198.51.100.7", 40000)
        handler._data_sock_timeout = 5
        stranger, client = mock.Mock(), mock.Mock()
        listener = mock.Mock()
        listener.accept.side_effect = [
            (stranger, ("192.0.2.66", 1111)),
            (client, ("198.51.100.7", 40001)),
        ]
        self.assertEqual(
            handler._accept_from_client(listener),
            (client, ("198.51.100.7", 40001)),
        )
        stranger.close.assert_called_once_with()
        client.close.assert_not_called()
