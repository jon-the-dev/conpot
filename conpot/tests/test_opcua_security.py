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
import time
from contextlib import contextmanager
from unittest import mock

import pytest
from asyncua import Client, ua
from asyncua.crypto import uacrypto
from asyncua.crypto.security_policies import SecurityPolicyBasic256Sha256
from asyncua.ua.ua_binary import (
    struct_to_binary,
    uatcp_to_binary,
    variant_from_binary,
)
from schema import SchemaError

from conpot.protocols import schemas
from conpot.protocols.opcua import limits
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


# Resource limits

VALUE = ua.AttributeIds.Value
TEMPERATURE = ua.NodeId(2, 2)
CURRENT_TIME = ua.NodeId(ua.ObjectIds.Server_ServerStatus_CurrentTime)
STATUS = ua.StatusCodes


@pytest.fixture
def open_server():
    with running_server() as running:
        yield running


def internal_server(server):
    return server._ua.iserver


def wait_until(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


class Notifications:
    def __init__(self):
        self.received = []

    def datachange_notification(self, node, value, data):
        self.received.append(value)


def quiet_client(server):
    """A client that does not poll the server in the background."""
    port = server.server.server_port
    url = f"opc.tcp://127.0.0.1:{port}/conpot/server/"
    return Client(url, timeout=5, watchdog_intervall=1000)


def item_request(subscription_id, *items):
    """CreateMonitoredItems parameters for (node id, client handle, filter)."""
    params = ua.CreateMonitoredItemsParameters(SubscriptionId=subscription_id)
    for node_id, handle, wanted in items:
        item = ua.MonitoredItemCreateRequest()
        item.ItemToMonitor.NodeId = node_id
        item.ItemToMonitor.AttributeId = VALUE
        item.MonitoringMode = ua.MonitoringMode.Reporting
        item.RequestedParameters.ClientHandle = handle
        item.RequestedParameters.Filter = wanted or ua.ExtensionObject()
        params.ItemsToCreate.append(item)
    return params


def codes(results):
    return [result.StatusCode.value for result in results]


def subscription_request(interval=100.0):
    return ua.CreateSubscriptionParameters(
        RequestedPublishingInterval=interval,
        RequestedLifetimeCount=10000,
        RequestedMaxKeepAliveCount=10,
        PublishingEnabled=True,
    )


async def ignore(*args):
    pass


def test_two_items_with_the_same_client_handle_both_notify(open_server):
    async def run():
        async with make_client(open_server[0]) as client:
            notified = []

            async def published(result):
                for data in result.NotificationMessage.NotificationData:
                    notified.extend(
                        (i.ClientHandle, i.Value) for i in data.MonitoredItems
                    )

            created = await client.uaclient.create_subscription(
                subscription_request(), published
            )
            request = item_request(
                created.SubscriptionId,
                (TEMPERATURE, 7, None),
                (ua.NodeId(3, 2), 7, None),
            )
            results = await client.uaclient.create_monitored_items(request)
            assert codes(results) == [0, 0]
            assert results[0].MonitoredItemId != results[1].MonitoredItemId
            await asyncio.sleep(0.5)
            return sorted((handle, value.Value.Value) for handle, value in notified)

    assert asyncio.run(run()) == [(7, 25.0), (7, 101.3)]


def test_idle_connections_do_not_lock_out_new_clients(open_server):
    server, _ = open_server

    async def run():
        async with make_client(server) as first:
            idle = [RawClient(server) for _ in range(5)]
            # The connection with a session is older, but must survive.
            assert await first.get_node(TEMPERATURE).read_value() == 25.0
            assert await read_temperature(make_client(server)) == 25.0
            assert error_code(idle[0].receive()) == STATUS.BadTcpNotEnoughResources
            for client in idle:
                client.sock.close()

    with mock.patch.object(limits, "MAX_CONNECTIONS_PER_SOURCE", 3):
        asyncio.run(run())


def test_connection_is_refused_when_every_other_is_logged_in(open_server):
    server, _ = open_server

    async def run():
        async with make_client(server), make_client(server):
            with RawClient(server) as client:
                return error_code(client.receive())

    with mock.patch.object(limits, "MAX_CONNECTIONS", 2):
        assert asyncio.run(run()) == STATUS.BadTcpNotEnoughResources


def test_connection_that_never_logs_in_is_closed(open_server):
    """A byte now and then beats the idle timeout, but not the login timeout."""
    with mock.patch("conpot.protocols.opcua.session.LOGIN_TIMEOUT", 0.5):
        with RawClient(open_server[0]) as client:
            client.sock.sendall(b"HELF\x00\x01\x00\x00")
            client.sock.settimeout(0.2)
            for _ in range(20):
                try:
                    assert client.sock.recv(1) == b""
                    return
                except TimeoutError:
                    client.sock.sendall(b"x")
    pytest.fail("still connected")


def test_message_over_a_decoding_limit_gets_a_fault(open_server):
    """An ordinary request against a tiny limit shows the check is in place."""
    server, handle = open_server
    with RawClient(server) as client:
        client.hello()
        client.open_channel()
        with mock.patch.object(limits, "MAX_READS_PER_MESSAGE", 5):
            result = service_request(client, ua.GetEndpointsRequest())
        assert result == STATUS.BadEncodingLimitsExceeded
        # The channel is still good.
        assert service_request(client, ua.GetEndpointsRequest()) == 0
    (event,) = [e for e in drain_log_queue(handle) if e["event_type"] == "MALFORMED"]
    assert event["error"] == "BadEncodingLimitsExceeded"


def test_bounded_buffer_refuses_bad_lengths():
    with pytest.raises(ua.uaerrors.BadDecodingError):
        limits.BoundedBuffer(b"abcdef").read(-1)
    with pytest.raises(ua.uaerrors.BadDecodingError):
        limits.BoundedBuffer(b"abcdef").copy(3).read(4)
    with pytest.raises(ua.uaerrors.BadEncodingLimitsExceeded):
        variant_from_binary(limits.BoundedBuffer(b"\x80\x01\x00\x00\x00"))


def test_one_message_cannot_hold_endless_elements():
    count = limits.MAX_READS_PER_MESSAGE
    # An array of Variants, each a Null scalar of one byte.
    data = b"\x98" + struct.pack("<i", count) + bytes(count)
    with pytest.raises(ua.uaerrors.BadEncodingLimitsExceeded):
        variant_from_binary(limits.BoundedBuffer(data))


def test_message_with_too_many_chunks_is_refused(open_server):
    with RawClient(open_server[0]) as client:
        client.hello()
        client.open_channel()
        for _ in range(limits.MAX_CHUNKS + 1):
            client.sequence += 1
            body = struct.pack("<IIII", client.channel, 13, client.sequence, 99)
            client.sock.sendall(b"MSGC" + struct.pack("<I", 8 + len(body)) + body)
        assert error_code(client.receive()) == STATUS.BadRequestTooLarge


def test_tiny_receive_buffer_is_refused(open_server):
    hello = ua.Hello(ReceiveBufferSize=30, SendBufferSize=65535)
    with RawClient(open_server[0]) as client:
        client.sock.sendall(uatcp_to_binary(ua.MessageType.Hello, hello))
        assert error_code(client.receive()) == STATUS.BadTcpInternalError


def test_repeated_create_session_does_not_pile_up(open_server):
    sessions = internal_server(open_server[0])._external_sessions
    with RawClient(open_server[0]) as client:
        client.hello()
        client.open_channel()
        for _ in range(30):
            assert service_request(client, ua.CreateSessionRequest()) == 0
        assert len(sessions) == 1
    wait_until(lambda: not sessions)


def test_sessions_per_source_are_limited(open_server):
    with mock.patch.object(limits, "MAX_SESSIONS_PER_SOURCE", 2):
        clients = [RawClient(open_server[0]) for _ in range(3)]
        results = []
        for client in clients:
            client.hello()
            client.open_channel()
            results.append(service_request(client, ua.CreateSessionRequest()))
        assert results == [0, 0, STATUS.BadTooManySessions]
        for client in clients:
            client.sock.close()


def test_nan_timeout_and_interval_get_the_minimum(open_server):
    async def run():
        client = make_client(open_server[0])
        client.session_timeout = float("nan")
        async with client:
            (session,) = internal_server(open_server[0])._external_sessions.values()
            revised = [
                (
                    await client.uaclient.create_subscription(
                        subscription_request(interval), ignore
                    )
                ).RevisedPublishingInterval
                for interval in (float("nan"), 0.0, -1.0, float("inf"))
            ]
            return session.session_timeout, revised

    session_timeout, revised = asyncio.run(run())
    assert session_timeout == 5.0
    assert revised == [100.0, 100.0, 100.0, 60000.0]


def test_subscriptions_and_items_are_limited(open_server):
    async def run():
        async with make_client(open_server[0]) as client:
            ids = []
            for _ in range(limits.MAX_SUBSCRIPTIONS_PER_SESSION):
                created = await client.uaclient.create_subscription(
                    subscription_request(), ignore
                )
                ids.append(created.SubscriptionId)
            with pytest.raises(ua.uaerrors.BadTooManySubscriptions):
                await client.uaclient.create_subscription(
                    subscription_request(), ignore
                )

            most = limits.MAX_MONITORED_ITEMS_PER_SESSION
            item = (TEMPERATURE, 1, None)
            results = await client.uaclient.create_monitored_items(
                item_request(ids[0], *[item] * (most - 1))
            )
            assert codes(results) == [0] * (most - 1)
            assert results[0].RevisedQueueSize == limits.MAX_QUEUE_SIZE
            # The limit is for the session, whichever subscription is used.
            results = await client.uaclient.create_monitored_items(
                item_request(ids[1], item, item)
            )
            assert codes(results) == [0, STATUS.BadTooManyMonitoredItems]
            with pytest.raises(ua.uaerrors.BadTooManyOperations):
                await client.uaclient.create_monitored_items(
                    item_request(ids[1], *[item] * (most + 1))
                )

    asyncio.run(run())


def test_modify_cannot_lift_the_queue_limit(open_server):
    async def run():
        async with make_client(open_server[0]) as client:
            created = await client.uaclient.create_subscription(
                subscription_request(), ignore
            )
            (item,) = await client.uaclient.create_monitored_items(
                item_request(created.SubscriptionId, (TEMPERATURE, 1, None))
            )
            params = ua.ModifyMonitoredItemsParameters(
                SubscriptionId=created.SubscriptionId
            )
            for item_id, size in ((item.MonitoredItemId, 10**6), (99999, 1)):
                change = ua.MonitoredItemModifyRequest(MonitoredItemId=item_id)
                change.RequestedParameters.QueueSize = size
                params.ItemsToModify.append(change)
            return await client.uaclient.modify_monitored_items(params)

    results = asyncio.run(run())
    assert codes(results) == [0, STATUS.BadMonitoredItemIdInvalid]
    assert results[0].RevisedQueueSize == limits.MAX_QUEUE_SIZE


def test_filter_that_cannot_apply_is_refused(open_server):
    """asyncua accepts these, then logs a traceback on every value change."""
    deadband = ua.DataChangeFilter(DeadbandType=1, DeadbandValue=1.0)

    async def run():
        async with make_client(open_server[0]) as client:
            created = await client.uaclient.create_subscription(
                subscription_request(), ignore
            )
            return await client.uaclient.create_monitored_items(
                item_request(
                    created.SubscriptionId,
                    (TEMPERATURE, 1, deadband),
                    (CURRENT_TIME, 2, deadband),
                    (TEMPERATURE, 3, ua.EventFilter()),
                )
            )

    assert codes(asyncio.run(run())) == [
        0,
        STATUS.BadFilterNotAllowed,
        STATUS.BadMonitoredItemFilterUnsupported,
    ]


def test_client_cannot_use_another_clients_subscription(open_server):
    async def run():
        async with make_client(open_server[0]) as owner:
            created = await owner.uaclient.create_subscription(
                subscription_request(), ignore
            )
            theirs = created.SubscriptionId
            async with make_client(open_server[0]) as other:
                with pytest.raises(ua.uaerrors.BadSubscriptionIdInvalid):
                    await other.uaclient.create_monitored_items(
                        item_request(theirs, (TEMPERATURE, 1, None))
                    )
                (result,) = await other.uaclient.delete_subscriptions([theirs])
                assert result.value == STATUS.BadSubscriptionIdInvalid
            subscriptions = internal_server(open_server[0]).subscription_service
            assert theirs in subscriptions.subscriptions

    asyncio.run(run())


@pytest.mark.parametrize("how", ["drop", "close"])
def test_nothing_is_left_after_a_client_is_gone(open_server, how):
    iserver = internal_server(open_server[0])
    iserver.min_session_timeout_ms = 500

    async def run():
        client = quiet_client(open_server[0])
        client.session_timeout = 500
        await client.connect()
        created = await client.uaclient.create_subscription(
            subscription_request(), ignore
        )
        await client.uaclient.create_monitored_items(
            item_request(created.SubscriptionId, (TEMPERATURE, 1, None))
        )
        assert iserver.aspace._handle_to_attribute_map
        if how == "close":
            # "Keep my subscriptions", which nobody could ever use again.
            await client.uaclient.close_session(False)
            assert not iserver.subscription_service.subscriptions
        client.uaclient.disconnect_socket()

    asyncio.run(run())
    wait_until(
        lambda: (
            not iserver.subscription_service.subscriptions
            and not iserver.aspace._handle_to_attribute_map
            and not iserver._external_sessions
            and not open_server[0]._connections._open
        )
    )


def test_quiet_subscriber_outlives_the_idle_timeout():
    async def run(server):
        async with quiet_client(server) as client:
            handler = Notifications()
            subscription = await client.create_subscription(100, handler)
            node = client.get_node(TEMPERATURE)
            await subscription.subscribe_data_change(node)
            await asyncio.sleep(2)
            await node.write_value(26.0)
            await asyncio.sleep(0.3)
            return handler.received

    with running_server(timeout=1) as (server, _):
        assert asyncio.run(run(server)) == [25.0, 26.0]


def test_client_that_stops_reading_is_dropped():
    with running_server(timeout=1) as (server, handle):
        with RawClient(server) as client:
            client.hello()
            client.open_channel()
            service_request(client, ua.CreateSessionRequest())
            request = ua.ActivateSessionRequest()
            request.Parameters.UserIdentityToken = ua.AnonymousIdentityToken()
            assert service_request(client, request) == 0
            browse = ua.BrowseRequest()
            browse.Parameters.NodesToBrowse = [
                ua.BrowseDescription(NodeId=ua.NodeId(22), ResultMask=63)
            ] * 50
            client.sock.settimeout(1)
            try:
                for _ in range(10):
                    client.send(struct.pack("<I", 13), struct_to_binary(browse))
            except OSError:
                pass

            def open_connections():
                tasks = asyncio.all_tasks(handle._loop)
                return [task for task in tasks if "_on_client" in repr(task)]

            assert open_connections()
            wait_until(lambda: not open_connections(), timeout=15)


DOUBLE = ua.VariantType.Double


@pytest.mark.parametrize(
    "value, code",
    [
        (ua.DataValue(ua.Variant(float("nan"))), 0),
        (ua.DataValue(ua.Variant(float("inf"))), 0),
        (ua.DataValue(ua.Variant("text")), STATUS.BadTypeMismatch),
        (ua.DataValue(ua.Variant(1, ua.VariantType.Int32)), STATUS.BadTypeMismatch),
        (ua.DataValue(ua.Variant([1.0, 2.0])), STATUS.BadTypeMismatch),
        (ua.DataValue(ua.Variant([], DOUBLE, is_array=True)), STATUS.BadTypeMismatch),
        (ua.DataValue(ua.Variant(None)), STATUS.BadTypeMismatch),
        (ua.DataValue(), STATUS.BadTypeMismatch),
        (
            ua.DataValue(ua.Variant(1.0), StatusCode=ua.StatusCode(STATUS.Bad)),
            STATUS.BadWriteNotSupported,
        ),
    ],
)
def test_written_values_keep_the_type_of_the_node(open_server, value, code):
    async def run():
        async with make_client(open_server[0]) as client:
            handler = Notifications()
            subscription = await client.create_subscription(100, handler)
            node = client.get_node(TEMPERATURE)
            await subscription.subscribe_data_change(node)
            params = ua.WriteParameters()
            for node_id, written in (
                (TEMPERATURE, value),
                (ua.NodeId(5, 2), ua.DataValue(ua.Variant(43))),
            ):
                params.NodesToWrite.append(
                    ua.WriteValue(NodeId=node_id, AttributeId=VALUE, Value=written)
                )
            results = await client.uaclient.write(params)
            # One refused item does not affect the others or their order.
            assert [result.value for result in results] == [code, 0]
            stored = await node.read_value()
            assert isinstance(stored, float)
            if code:
                assert stored == 25.0
            # Subscribers still hear about the next change.
            await node.write_value(30.0)
            await asyncio.sleep(0.3)
            assert handler.received[-1] == 30.0

    asyncio.run(run())


def test_written_strings_are_capped():
    variables = [{"name": "Label", "type": "string", "value": "a"}]

    async def run(server):
        async with make_client(server) as client:
            node = client.get_node(TEMPERATURE)
            await node.write_value("b" * limits.MAX_WRITTEN_LENGTH)
            with pytest.raises(ua.uaerrors.BadOutOfRange):
                await node.write_value("c" * (limits.MAX_WRITTEN_LENGTH + 1))
            return await node.read_value()

    with running_server(variables=variables) as (server, _):
        assert asyncio.run(run(server)) == "b" * limits.MAX_WRITTEN_LENGTH


def test_operations_per_request_are_limited_as_advertised(open_server):
    async def run():
        async with make_client(open_server[0]) as client:
            advertised = client.get_node(
                ua.ObjectIds.Server_ServerCapabilities_OperationLimits_MaxNodesPerRead
            )
            most = await advertised.read_value()
            params = ua.ReadParameters()
            params.NodesToRead = [
                ua.ReadValueId(NodeId=TEMPERATURE, AttributeId=VALUE)
            ] * most
            assert len(await client.uaclient.read(params)) == most
            params.NodesToRead = params.NodesToRead + params.NodesToRead[:1]
            with pytest.raises(ua.uaerrors.BadTooManyOperations):
                await client.uaclient.read(params)

    asyncio.run(run())


def test_register_server_cannot_replace_our_own_entry(open_server):
    request = ua.RegisterServerRequest()
    request.Server.ServerUri = "urn:conpot:opcua"
    request.Server.ServerNames = [ua.LocalizedText("intruder")]
    with RawClient(open_server[0]) as client:
        client.hello()
        client.open_channel()
        assert service_request(client, request) == STATUS.BadServiceUnsupported

    async def run():
        async with make_client(open_server[0]) as client:
            return [s.ApplicationName.Text for s in await client.find_servers()]

    assert asyncio.run(run()) == ["Conpot OPC UA Server"]
