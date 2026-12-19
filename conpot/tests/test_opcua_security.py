# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""OPC UA security policy, login and resource limit tests."""

import asyncio
import os
import socket
import stat
import struct
from contextlib import contextmanager
from unittest import mock

import pytest
from asyncua import Client, ua
from asyncua.crypto import uacrypto
from asyncua.crypto.security_policies import SecurityPolicyBasic256Sha256
from asyncua.ua.ua_binary import struct_to_binary, uatcp_to_binary
from schema import SchemaError

from conpot.protocols import schemas
from conpot.protocols.opcua.opcua_server import OPCUAServer
from conpot.protocols.opcua.security import load_or_create_identity
from conpot.templates.parse import parse_toml_config
from conpot.utils.server_tasks import (
    drain_log_queue,
    spawn_test_server,
    teardown_test_server,
)

POLICIES = ["Basic256Sha256_Sign", "Basic256Sha256_SignAndEncrypt"]
NONE_URI = "http://opcfoundation.org/UA/SecurityPolicy#None"
BASIC256SHA256_URI = SecurityPolicyBasic256Sha256.URI


@contextmanager
def running_server(**options):
    """Start the shipped template with extra [opcua] options."""

    def parse(path):
        config = parse_toml_config(path)
        if "opcua" in config:
            config["opcua"].update(options)
            schemas.opcua.validate(config)
        return config

    with mock.patch("conpot.templates.parse.parse_toml_config", parse):
        server, handle = spawn_test_server(OPCUAServer, "opcua", "opcua")
    drain_log_queue(handle)
    try:
        yield server, handle
    finally:
        teardown_test_server(server, handle)


@pytest.fixture(scope="module")
def secure_server(tmp_path_factory):
    directory = str(tmp_path_factory.mktemp("server") / "identity")
    with running_server(
        security_policies=POLICIES, certificate_dir=directory
    ) as running:
        yield running


@pytest.fixture(scope="module")
def client_files(tmp_path_factory):
    directory = tmp_path_factory.mktemp("client")
    load_or_create_identity(str(directory), "urn:test:client", "client")
    return str(directory / "opcua_cert.der"), str(directory / "opcua_key.pem")


def make_client(server):
    port = server.server.server_port
    return Client(f"opc.tcp://127.0.0.1:{port}/conpot/server/", timeout=5)


async def read_temperature(client):
    async with client:
        return await client.get_node("ns=2;i=2").read_value()


class RawClient:
    """Speaks just enough UA TCP to send what asyncua's client refuses to."""

    def __init__(self, server):
        address = ("127.0.0.1", server.server.server_port)
        self.sock = socket.create_connection(address, timeout=10)
        self.sequence = 0
        self.channel = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()

    def hello(self):
        hello = ua.Hello()
        hello.ReceiveBufferSize = hello.SendBufferSize = 65535
        self.sock.sendall(uatcp_to_binary(ua.MessageType.Hello, hello))
        return self.receive()

    def receive(self):
        """Return one frame, or b"" once the server has closed."""
        header = self._read(8)
        if not header:
            return b""
        return header + self._read(struct.unpack("<I", header[4:])[0] - 8)

    def _read(self, size):
        data = b""
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    def send(self, security_header, body, message_type=b"MSGF"):
        self.sequence += 1
        body = (
            struct.pack("<I", self.channel)
            + security_header
            + struct.pack("<II", self.sequence, self.sequence)
            + body
        )
        self.sock.sendall(message_type + struct.pack("<I", len(body) + 8) + body)

    def open_channel(self, uri=NONE_URI, mode=ua.MessageSecurityMode.None_, **header):
        request = ua.OpenSecureChannelRequest()
        request.Parameters.SecurityMode = mode
        request.Parameters.RequestedLifetime = 3600000
        request.Parameters.ClientNonce = b""
        algorithm = ua.AsymmetricAlgorithmHeader(SecurityPolicyURI=uri, **header)
        self.send(struct_to_binary(algorithm), struct_to_binary(request), b"OPNF")
        reply = self.receive()
        if reply[:3] == b"OPN":
            self.channel = struct.unpack("<I", reply[8:12])[0]
        return reply


def error_code(frame):
    assert frame[:4] == b"ERRF"
    return struct.unpack("<I", frame[8:12])[0]


# Security policies


def test_endpoints_offer_every_configured_policy(secure_server):
    server, _ = secure_server
    endpoints = asyncio.run(make_client(server).connect_and_get_server_endpoints())
    offered = {(e.SecurityPolicyUri, e.SecurityMode) for e in endpoints}
    mode = ua.MessageSecurityMode
    assert offered == {
        (NONE_URI, mode.None_),
        (BASIC256SHA256_URI, mode.Sign),
        (BASIC256SHA256_URI, mode.SignAndEncrypt),
    }
    assert all(e.ServerCertificate == endpoints[0].ServerCertificate for e in endpoints)


@pytest.mark.parametrize("mode", ["Sign", "SignAndEncrypt"])
def test_secure_client_reads_a_value(secure_server, client_files, mode):
    server, handle = secure_server
    drain_log_queue(handle)

    async def run():
        client = make_client(server)
        await client.set_security(
            SecurityPolicyBasic256Sha256,
            *client_files,
            mode=ua.MessageSecurityMode[mode],
        )
        return await read_temperature(client)

    assert asyncio.run(run()) == 25.0
    opened = [
        e["data"]
        for e in drain_log_queue(handle)
        if e.get("request") == "OpenSecureChannel"
        and e["data"]["security_policy"] == BASIC256SHA256_URI
    ]
    with open(client_files[0], "rb") as f:
        assert opened[0]["client_certificate"] == f.read().hex()


def test_client_without_security_still_works(secure_server):
    assert asyncio.run(read_temperature(make_client(secure_server[0]))) == 25.0


def test_default_template_offers_only_none():
    with running_server() as (server, _):
        endpoints = asyncio.run(make_client(server).connect_and_get_server_endpoints())
        assert [e.SecurityPolicyUri for e in endpoints] == [NONE_URI]


@pytest.mark.parametrize(
    "uri, certificate, code",
    [
        (
            "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15",
            b"x",
            ua.StatusCodes.BadSecurityPolicyRejected,
        ),
        (BASIC256SHA256_URI, b"garbage", ua.StatusCodes.BadSecurityChecksFailed),
        (BASIC256SHA256_URI, None, ua.StatusCodes.BadSecurityChecksFailed),
    ],
)
def test_bad_channel_request_gets_an_error_message(
    secure_server, uri, certificate, code
):
    server, handle = secure_server
    drain_log_queue(handle)
    with RawClient(server) as client:
        client.hello()
        reply = client.open_channel(
            uri, ua.MessageSecurityMode.Sign, SenderCertificate=certificate
        )
        assert error_code(reply) == code
        assert client.receive() == b""
    events = drain_log_queue(handle)
    assert uri in [e["data"].get("security_policy") for e in events]
    (malformed,) = [e for e in events if e["event_type"] == "MALFORMED"]
    assert malformed["error"] == ua.StatusCode(code).name
    assert malformed["request"].startswith(b"OPNF".hex())


def test_identity_is_private_and_stable(tmp_path):
    directory = str(tmp_path / "opcua")
    first, _ = load_or_create_identity(directory, "urn:a", "A" * 100)
    key_path = os.path.join(directory, "opcua_key.pem")
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700

    os.chmod(key_path, 0o644)
    second, _ = load_or_create_identity(directory, "urn:a", "A" * 100)
    assert first == second
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600

    other, _ = load_or_create_identity(str(tmp_path / "other"), "urn:a", "A" * 100)
    assert other.public_key() != first.public_key()
    assert socket.gethostname().encode() not in uacrypto.der_from_x509(first)


def test_identity_problems_name_the_directory(tmp_path):
    load_or_create_identity(str(tmp_path / "a"), "urn:a", "a")
    load_or_create_identity(str(tmp_path / "b"), "urn:a", "a")
    (tmp_path / "a" / "opcua_key.pem").replace(tmp_path / "b" / "opcua_key.pem")
    with pytest.raises(ValueError, match="do not belong together"):
        load_or_create_identity(str(tmp_path / "b"), "urn:a", "a")
    (tmp_path / "b" / "opcua_key.pem").write_bytes(b"junk")
    with pytest.raises(ValueError, match="certificate_dir"):
        load_or_create_identity(str(tmp_path / "b"), "urn:a", "a")


def test_policies_need_a_certificate_dir():
    with pytest.raises(ValueError, match="certificate_dir"):
        OPCUAServer({"security_policies": POLICIES}, None, None)


def test_schema_refuses_unknown_policy():
    config = {"enabled": True, "host": "127.0.0.1", "port": 4840}
    schemas.opcua.validate({"opcua": {**config, "security_policies": POLICIES}})
    with pytest.raises(SchemaError):
        schemas.opcua.validate({"opcua": {**config, "security_policies": ["None"]}})


# Username logins

USERS = [{"name": "operator", "password": "s3cret"}]


@pytest.fixture(scope="module")
def login_server(tmp_path_factory):
    directory = str(tmp_path_factory.mktemp("login"))
    with running_server(
        security_policies=POLICIES, certificate_dir=directory, users=USERS
    ) as running:
        yield running


def login(running, username, password, client_files=None, mode="Sign"):
    """Log in with asyncua's client; return the resulting LOGIN event data."""
    server, handle = running
    drain_log_queue(handle)

    async def run():
        client = make_client(server)
        client.set_user(username)
        client.set_password(password)
        if client_files:
            await client.set_security(
                SecurityPolicyBasic256Sha256,
                *client_files,
                mode=ua.MessageSecurityMode[mode],
            )
        return await read_temperature(client)

    error = None
    try:
        assert asyncio.run(run()) == 25.0
    except ua.UaStatusCodeError as exc:
        error = exc.code
    events = [e for e in drain_log_queue(handle) if e.get("request") == "Login"]
    assert len(events) == 1
    return events[0]["data"], error


def test_listed_login_is_accepted_and_logged(login_server):
    data, error = login(login_server, "operator", "s3cret")
    assert error is None
    # The client encrypts the password even though the channel is open.
    assert data == {
        "username": "operator",
        "password": "s3cret",
        "password_encryption": "http://www.w3.org/2001/04/xmlenc#rsa-oaep",
        "accepted": True,
    }


@pytest.mark.parametrize("mode", ["Sign", "SignAndEncrypt"])
def test_login_over_a_secure_channel_is_logged(login_server, client_files, mode):
    data, error = login(login_server, "operator", "s3cret", client_files, mode)
    assert error is None
    assert (data["username"], data["password"]) == ("operator", "s3cret")


@pytest.mark.parametrize(
    "username, password",
    [("operator", "wrong"), ("root", "s3cret"), ("admin", "admin"), ("", "")],
)
def test_unlisted_login_is_rejected_and_logged(login_server, username, password):
    if not username:
        # asyncua's client sends an anonymous token for an empty name.
        data, error = raw_login(login_server, username, password.encode())
    else:
        data, error = login(login_server, username, password)
    assert error == ua.StatusCodes.BadUserAccessDenied
    assert (data["username"], data["password"]) == (username, password)
    assert data["accepted"] is False


def test_no_login_is_accepted_without_users():
    with running_server() as running:
        data, error = login(running, "admin", "admin")
        assert error == ua.StatusCodes.BadUserAccessDenied
        assert data["password_encryption"] is None
        assert data["password"] == "admin"
        assert asyncio.run(read_temperature(make_client(running[0]))) == 25.0


def service_request(client, request):
    """Send a request on an open raw channel; return the service result."""
    client.send(struct.pack("<I", 13), struct_to_binary(request))
    return service_result(client.receive())


def service_result(frame):
    assert frame[:4] == b"MSGF"
    # 24 bytes of headers, response type id (4), timestamp (8), handle (4)
    return struct.unpack("<I", frame[40:44])[0]


def raw_login(running, username, password, algorithm=None):
    server, handle = running
    drain_log_queue(handle)
    with RawClient(server) as client:
        client.hello()
        client.open_channel()
        assert service_request(client, ua.CreateSessionRequest()) == 0
        request = ua.ActivateSessionRequest()
        request.Parameters.UserIdentityToken = ua.UserNameIdentityToken(
            PolicyId="username",
            UserName=username,
            Password=password,
            EncryptionAlgorithm=algorithm,
        )
        result = service_request(client, request)
    events = [e for e in drain_log_queue(handle) if e.get("request") == "Login"]
    assert len(events) == 1
    return events[0]["data"], result


def test_undecryptable_password_is_logged_raw(login_server):
    data, error = raw_login(
        login_server,
        "operator",
        b"\x01\x02",
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep",
    )
    assert error == ua.StatusCodes.BadIdentityTokenInvalid
    assert data["password"] is None
    assert data["password_raw"] == "0102"
    assert data["accepted"] is False


def test_hostile_credentials_are_capped_and_serialisable(login_server):
    data, error = raw_login(login_server, "\udcff" * 5000, b"p" * 5000)
    assert error == ua.StatusCodes.BadUserAccessDenied
    assert data["username"].startswith("\\xff")
    data["username"].encode("utf-8")
    assert data["password"] == "p" * 256


def test_null_username_is_not_anonymous(login_server):
    data, error = raw_login(login_server, None, None)
    assert error == ua.StatusCodes.BadUserAccessDenied
    assert data["username"] == ""


def test_login_never_grants_admin(tmp_path):
    """asyncua makes "admin" an administrator, who can delete any node."""

    async def run(server):
        client = make_client(server)
        client.set_user("admin")
        client.set_password("admin")
        async with client:
            node = client.get_node("ns=2;i=2")
            with pytest.raises(ua.uaerrors.BadUserAccessDenied):
                await client.delete_nodes([node])
            return await node.read_value()

    with running_server(users=[{"name": "admin", "password": "admin"}]) as running:
        assert asyncio.run(run(running[0])) == 25.0
