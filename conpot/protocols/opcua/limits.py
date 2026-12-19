# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Bounds on what one OPC UA client can make the server do."""

import asyncio
import struct
from dataclasses import dataclass

from asyncua import ua
from asyncua.common.connection import TransportLimits
from asyncua.common.utils import Buffer
from asyncua.ua import ua_binary

# One source may not use up the connections or sessions of all the others.
MAX_CONNECTIONS = 500
MAX_CONNECTIONS_PER_SOURCE = 100
MAX_SESSIONS = 200
MAX_SESSIONS_PER_SOURCE = 25
MAX_SUBSCRIPTIONS_PER_SESSION = 5
# Every item costs about 20 us whenever its value changes, and the server clock
# changes each second.
MAX_MONITORED_ITEMS = 5000
MAX_MONITORED_ITEMS_PER_SESSION = 100
MAX_QUEUE_SIZE = 20
MAX_UNACKED_MESSAGES = 10
MAX_PUBLISH_REQUESTS = 2 * MAX_SUBSCRIPTIONS_PER_SESSION

# Seconds a connection may take to activate a session.
LOGIN_TIMEOUT = 30
# How long a session and its subscriptions outlive a lost connection.
MAX_SESSION_TIMEOUT_MS = 60_000
MIN_PUBLISHING_INTERVAL_MS = 100.0
MAX_PUBLISHING_INTERVAL_MS = 60_000.0

# Longest string or ByteString a client can store in a variable.
MAX_WRITTEN_LENGTH = 4096

MAX_CHUNK_SIZE = 65535
MAX_CHUNKS = 16
# OPC 10000-6 asks for at least 8192. A tiny buffer would split every response
# into thousands of chunks.
MIN_SEND_BUFFER = 1024
# Enough to decode a 10000-node Read. Keeps one message well under a second.
MAX_READS_PER_MESSAGE = 100_000

# asyncua's own setting for multi-dimensional values. No node here has one.
ua_binary.MAX_RESHAPE_ELEMENTS = 16


def transport_limits():
    return TransportLimits(
        max_recv_buffer=MAX_CHUNK_SIZE,
        max_send_buffer=MAX_CHUNK_SIZE,
        max_chunk_count=MAX_CHUNKS,
        max_message_size=MAX_CHUNKS * MAX_CHUNK_SIZE,
    )


class BoundedBuffer(Buffer):
    """Message body that checks declared lengths and bounds decoding work."""

    def __init__(self, data, start_pos=0, size=-1, state=None):
        super().__init__(data, start_pos, size)
        # Shared with copies, which asyncua makes for nested structures.
        self._state = state or {"reads": 0, "error": None}

    @property
    def error(self):
        """Status code name of the limit this message hit, or None."""
        return self._state["error"]

    def _refuse(self, code):
        self._state["error"] = ua.StatusCode(code).name
        raise ua.UaStatusCodeError(code)

    def read(self, size):
        if not 0 <= size <= len(self):
            self._refuse(ua.StatusCodes.BadDecodingError)
        self._state["reads"] += 1
        if self._state["reads"] > MAX_READS_PER_MESSAGE:
            self._refuse(ua.StatusCodes.BadEncodingLimitsExceeded)
        # A Variant's encoding byte that says "array of Null", then its length.
        previous = self._data[self._cur_pos - 1] if self._cur_pos else 0
        data = super().read(size)
        if size == 4 and self._state.get("byte") and previous & 0xBF == 0x80:
            if struct.unpack("<i", data)[0] > 0:
                self._refuse(ua.StatusCodes.BadEncodingLimitsExceeded)
        self._state["byte"] = size == 1
        return data

    def copy(self, size=-1):
        copied = super().copy(size)
        return BoundedBuffer(
            copied._data, copied._cur_pos, copied._size, state=self._state
        )


@dataclass(eq=False)
class Connection:
    source: str
    writer: asyncio.StreamWriter
    logged_in: bool = False


class ConnectionLimiter:
    """Open connections, limited in total and per source address.

    At a limit the oldest connection without a session makes room. Refusing the
    new one instead would let idle connections lock out everyone who shares the
    source address, which behind a NAT or Docker's proxy is every client.
    """

    def __init__(self):
        self._open = {}

    def add(self, source, writer):
        """Return (connection, evicted); connection is None if there's no room."""
        same = [c for c in self._open if c.source == source]
        evicted = None
        if len(same) >= MAX_CONNECTIONS_PER_SOURCE:
            candidates = same
        else:
            candidates = self._open
        if candidates is same or len(self._open) >= MAX_CONNECTIONS:
            evicted = next((c for c in candidates if not c.logged_in), None)
            if evicted is None:
                return None, None
            self.remove(evicted)
        connection = Connection(source, writer)
        self._open[connection] = True
        return connection, evicted

    def remove(self, connection):
        self._open.pop(connection, None)
