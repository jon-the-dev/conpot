# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""asyncua InternalServer with the checks a public honeypot needs."""

import asyncio
import hmac
import math

from asyncua import ua
from asyncua.common.utils import ServiceError
from asyncua.crypto.permission_rules import User, UserRole
from asyncua.server.internal_server import InternalServer
from asyncua.server.internal_session import InternalSession
from asyncua.ua import uaprotocol_auto

from conpot.protocols.opcua import limits

# Nodes per request, by the name of the node that advertises the limit. Browse
# is the expensive one: a type node can have hundreds of references.
MAX_OPERATIONS = {
    "MaxNodesPerRead": 1000,
    "MaxNodesPerWrite": 100,
    "MaxNodesPerMethodCall": 100,
    "MaxNodesPerBrowse": 100,
    "MaxNodesPerTranslateBrowsePathsToNodeIds": 1000,
    "MaxMonitoredItemsPerCall": limits.MAX_MONITORED_ITEMS_PER_SESSION,
}

# Longest raw value (bytes) or string (characters) copied into an event.
MAX_LOGGED_BYTES = 4096
MAX_LOGGED_CHARS = 256


def printable(text: str) -> str:
    """Cap attacker text and make it valid UTF-8 for the log sinks."""
    raw = text[:MAX_LOGGED_CHARS].encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "backslashreplace")


class TemplateUserManager:
    """Accept anonymous clients and the template's username/password pairs.

    asyncua's default manager accepts every login and makes "admin" an
    administrator, who may add and delete nodes in the shared address space.
    """

    def __init__(self, users):
        self._passwords = {user["name"]: user["password"] for user in users}

    def get_user(self, iserver, username=None, password=None, certificate=None):
        if username is None:
            return User(role=UserRole.User)
        expected = self._passwords.get(username)
        if expected is None or password is None:
            return None
        given = password.encode("utf-8", "surrogateescape")
        if not hmac.compare_digest(expected.encode("utf-8"), given):
            return None
        return User(role=UserRole.User, name=username)


class ConpotInternalServer(InternalServer):
    """InternalServer with ConpotSession, which also keeps logins to log."""

    def __init__(self, users):
        super().__init__(user_manager=TemplateUserManager(users))
        self.supported_tokens = (ua.AnonymousIdentityToken, ua.UserNameIdentityToken)
        self.max_session_timeout_ms = limits.MAX_SESSION_TIMEOUT_MS
        self.max_monitored_item_queue_size = limits.MAX_QUEUE_SIZE
        self.max_unacked_messages_per_subscription = limits.MAX_UNACKED_MESSAGES

    def decrypt_user_token(self, isession, token):
        """Return (username, password) and leave them on the session to log."""
        # A null name must not reach the user manager as None: that means
        # anonymous there.
        username = token.UserName or ""
        login = {
            "username": printable(username),
            "password": None,
            "password_encryption": None,
            "accepted": False,
        }
        if token.EncryptionAlgorithm:
            login["password_encryption"] = printable(token.EncryptionAlgorithm)
        isession.login = login
        try:
            _, password = super().decrypt_user_token(isession, token)
        except Exception:
            login["password_raw"] = (token.Password or b"")[:MAX_LOGGED_BYTES].hex()
            raise
        if password is not None:
            login["password"] = printable(password)
        login["accepted"] = (
            self.user_manager.get_user(self, username, password) is not None
        )
        return username, password

    async def setup_nodes(self):
        """Advertise the operation limits that ConpotSession enforces."""
        await super().setup_nodes()
        prefix = "Server_ServerCapabilities_OperationLimits_"
        for name, limit in MAX_OPERATIONS.items():
            node_id = ua.NodeId(getattr(ua.ObjectIds, prefix + name))
            value = ua.DataValue(ua.Variant(limit, ua.VariantType.UInt32))
            await self.write_attribute_value(node_id, value)

    def create_session(self, name, user=User(role=UserRole.Anonymous), external=False):
        if external:
            sources = [session.name[0] for session in self._external_sessions.values()]
            if (
                len(sources) >= limits.MAX_SESSIONS
                or sources.count(name[0]) >= limits.MAX_SESSIONS_PER_SOURCE
            ):
                raise ServiceError(ua.StatusCodes.BadTooManySessions)
        return ConpotSession(
            self, self.aspace, self.subscription_service, name, user, external
        )

    def register_server(self, server, conf=None):
        """Refuse: only discovery servers register others.

        asyncua would let anyone, before login, replace this server's own entry
        in FindServers and add entries without limit.
        """
        raise ServiceError(ua.StatusCodes.BadServiceUnsupported)


class ConpotSession(InternalSession):
    """InternalSession with limits and checks on client requests."""

    async def create_session(self, params, sockname=None):
        if not math.isfinite(params.RequestedSessionTimeout or 0):
            # NaN passes asyncua's clamp and the session would never expire.
            params.RequestedSessionTimeout = 0
        return await super().create_session(params, sockname)

    async def close_session(self, delete_subs=True):
        # Nobody is left to own a subscription after this, and asyncua would
        # run it until its lifetime count expires.
        await super().close_session(True)

    async def _apply(self, items, refuse, call):
        """Call the service with the items that refuse() has no status for.

        Returns the results in request order, a status code for refused items.
        """
        refused = [refuse(item) for item in items]
        accepted = [item for item, code in zip(items, refused) if code is None]
        results = iter(await call(accepted)) if accepted else iter(())
        return [
            next(results) if code is None else ua.StatusCode(code) for code in refused
        ]

    async def read(self, params):
        _check_operations("MaxNodesPerRead", params.NodesToRead)
        return await super().read(params)

    async def browse(self, params):
        _check_operations("MaxNodesPerBrowse", params.NodesToBrowse)
        return await super().browse(params)

    async def translate_browsepaths_to_nodeids(self, params):
        _check_operations("MaxNodesPerTranslateBrowsePathsToNodeIds", params)
        return await super().translate_browsepaths_to_nodeids(params)

    async def call(self, params):
        _check_operations("MaxNodesPerMethodCall", params)
        return await super().call(params)

    async def write(self, params):
        _check_operations("MaxNodesPerWrite", params.NodesToWrite)

        async def write(items):
            results = []
            for item in items:
                params.NodesToWrite = [item]
                results += await super(ConpotSession, self).write(params)
                # A write notifies every monitored item of the node. Let other
                # clients in between.
                await asyncio.sleep(0)
            return results

        return await self._apply(params.NodesToWrite, self._refuse_write, write)

    def _refuse_write(self, item):
        """Status code for a value asyncua would store in the wrong shape."""
        if item.AttributeId != ua.AttributeIds.Value:
            return None
        current = self.aspace.read_attribute_value(item.NodeId, item.AttributeId).Value
        if current is None:
            return None
        status, variant = item.Value.StatusCode, item.Value.Value
        if status is not None and not status.is_good():
            # asyncua would drop the value and leave the node without one.
            return ua.StatusCodes.BadWriteNotSupported
        if variant is None or variant.VariantType == ua.VariantType.Null:
            return ua.StatusCodes.BadTypeMismatch
        if variant.is_array != current.is_array:
            return ua.StatusCodes.BadTypeMismatch
        if isinstance(variant.Value, str | bytes):
            if len(variant.Value) > limits.MAX_WRITTEN_LENGTH:
                return ua.StatusCodes.BadOutOfRange
        return None

    def subscriptions(self):
        return [
            sub
            for sub in self.subscription_service.subscriptions.values()
            if sub.session_id == self.session_id
        ]

    def _own_subscription(self, subscription_id):
        """Ids are sequential, so clients can guess each other's."""
        for sub in self.subscriptions():
            if sub.data.SubscriptionId == subscription_id:
                return sub
        raise ServiceError(ua.StatusCodes.BadSubscriptionIdInvalid)

    async def create_subscription(self, params, callback, request_callback=None):
        if len(self.subscriptions()) >= limits.MAX_SUBSCRIPTIONS_PER_SESSION:
            raise ServiceError(ua.StatusCodes.BadTooManySubscriptions)
        interval = params.RequestedPublishingInterval
        # Written so that NaN gets the minimum too.
        if not interval >= limits.MIN_PUBLISHING_INTERVAL_MS:
            interval = limits.MIN_PUBLISHING_INTERVAL_MS
        params.RequestedPublishingInterval = min(
            interval, limits.MAX_PUBLISHING_INTERVAL_MS
        )
        return await super().create_subscription(params, callback, request_callback)

    async def delete_subscriptions(self, ids):
        own = {sub.data.SubscriptionId for sub in self.subscriptions()}
        # No subscription has id 0, so the others get BadSubscriptionIdInvalid.
        return await super().delete_subscriptions([i if i in own else 0 for i in ids])

    async def create_monitored_items(self, params):
        _check_operations("MaxMonitoredItemsPerCall", params.ItemsToCreate)
        self._own_subscription(params.SubscriptionId)
        room = min(
            limits.MAX_MONITORED_ITEMS_PER_SESSION - _count_items(self.subscriptions()),
            limits.MAX_MONITORED_ITEMS
            - _count_items(self.subscription_service.subscriptions.values()),
        )

        def refuse(item):
            nonlocal room
            if room <= 0:
                return ua.StatusCodes.BadTooManyMonitoredItems
            monitor = item.ItemToMonitor
            code = _refuse_filter(
                item.RequestedParameters.Filter,
                self.aspace.read_attribute_value(monitor.NodeId, monitor.AttributeId),
                monitor.AttributeId == ua.AttributeIds.EventNotifier,
            )
            room -= code is None
            return code

        async def create(items):
            params.ItemsToCreate = items
            return await super(ConpotSession, self).create_monitored_items(params)

        results = await self._apply(params.ItemsToCreate, refuse, create)
        return [
            (
                ua.MonitoredItemCreateResult(StatusCode=result)
                if isinstance(result, ua.StatusCode)
                else result
            )
            for result in results
        ]

    async def modify_monitored_items(self, params):
        sub = self._own_subscription(params.SubscriptionId)
        items = sub.monitored_item_srv._monitored_items

        def refuse(item):
            data = items.get(item.MonitoredItemId)
            if data is None:
                return ua.StatusCodes.BadMonitoredItemIdInvalid
            wanted = item.RequestedParameters
            # asyncua clamps this on create only. 0 asks for the maximum.
            wanted.QueueSize = min(
                wanted.QueueSize or limits.MAX_QUEUE_SIZE, limits.MAX_QUEUE_SIZE
            )
            return _refuse_filter(
                wanted.Filter,
                data.mvalue.get_current_datavalue(),
                data.where_clause_evaluator is not None,
            )

        async def modify(accepted):
            params.ItemsToModify = accepted
            return await super(ConpotSession, self).modify_monitored_items(params)

        results = await self._apply(params.ItemsToModify, refuse, modify)
        return [
            (
                ua.MonitoredItemModifyResult(StatusCode=result)
                if isinstance(result, ua.StatusCode)
                else result
            )
            for result in results
        ]

    async def delete_monitored_items(self, params):
        self._own_subscription(params.SubscriptionId)
        return await super().delete_monitored_items(params)


def _count_items(subscriptions):
    return sum(len(sub.monitored_item_srv._monitored_items) for sub in subscriptions)


def _check_operations(name, items):
    if len(items or ()) > MAX_OPERATIONS[name]:
        raise ServiceError(ua.StatusCodes.BadTooManyOperations)


def _refuse_filter(wanted, value, is_event):
    """Status code for a filter that would raise on every later value change.

    The decoder builds the uaprotocol_auto classes, which ua hides behind its
    own subclasses.
    """
    if is_event:
        if isinstance(wanted, uaprotocol_auto.EventFilter):
            return None
        return ua.StatusCodes.BadMonitoredItemFilterInvalid
    if not wanted:
        return None
    if not isinstance(wanted, uaprotocol_auto.DataChangeFilter):
        return ua.StatusCodes.BadMonitoredItemFilterUnsupported
    if wanted.DeadbandType != ua.DeadbandType.None_:
        current = value.Value.Value if value and value.Value else None
        if isinstance(current, bool) or not isinstance(current, int | float):
            return ua.StatusCodes.BadFilterNotAllowed
    return None
