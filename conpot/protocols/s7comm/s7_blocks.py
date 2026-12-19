# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Program blocks of the emulated CPU, and capture of downloaded ones.

Downloaded blocks are attacker data: they are kept as opaque bytes, never
executed, and stored under their SHA-256, never under a name a client sent.
"""

import hashlib
import logging
import re
import threading
from collections import OrderedDict
from struct import pack

from fs.errors import FSError

from conpot.core.upload_quota import UploadQuota

logger = logging.getLogger(__name__)

# Block type characters, in the order a CPU 315-2 PN/DP lists them
BLOCK_TYPES = OrderedDict(
    [
        ("8", "OB"),
        ("E", "FB"),
        ("C", "FC"),
        ("A", "DB"),
        ("B", "SDB"),
        ("D", "SFC"),
        ("F", "SFB"),
    ]
)
_TYPE_BY_NAME = {name: char for char, name in BLOCK_TYPES.items()}
# Optional '_', '0', type, number, file system
_BLOCK_NAME = re.compile(rb"_?0([8A-F])([0-9]{5})[ABP]")

MAX_BLOCK_NUMBER = 0xFFFF
HEADER_SIZE = 36
FOOTER_SIZE = 36
_LANGUAGE_AWL = 0x01
_LANGUAGE_DB = 0x05
# Time stamp of template blocks: 0 ms on day 11632 after 1984-01-01
_BLOCK_DATE = bytes.fromhex("000000002d70")

# Downloaded blocks kept in memory; the oldest is dropped for a new one.
MAX_DOWNLOADED_BLOCKS = 64
# Largest block a client may download, in bytes.
DEFAULT_MAX_BLOCK_SIZE = 128 * 1024
# Bytes one source address may store, in this run.
DEFAULT_MAX_SOURCE_UPLOAD_SIZE = 4 * 1024 * 1024


def parse_block_name(name):
    """Return (type character, number) of e.g. ``_0A00001P``, or None."""
    match = _BLOCK_NAME.fullmatch(name)
    if match is None or int(match.group(2)) > MAX_BLOCK_NUMBER:
        return None
    return match.group(1).decode(), int(match.group(2))


def block_label(block_type, number):
    return "{0}{1}".format(BLOCK_TYPES[block_type], number)


def _build_block(config):
    """Build a block from its template entry: header, MC7 code or data, footer.

    The layout is that of blocks captured from S7-300 CPUs. The interface
    section is empty and the checksum 0 (UNVERIFIED: how STEP 7 takes that).
    """
    block_type = _TYPE_BY_NAME[config["type"]]
    body = bytes.fromhex(config.get("data", "")) or bytes(config.get("size", 0))
    language = _LANGUAGE_DB if config["type"] in ("DB", "SDB") else _LANGUAGE_AWL
    header = pack(
        "!2sBBBBHII6s6sHHHH",
        b"pp",
        1,  # version
        1,  # attributes
        language,
        int(block_type, 16),
        config["number"],
        HEADER_SIZE + len(body) + FOOTER_SIZE,
        0,  # know-how protection
        _BLOCK_DATE,  # code
        _BLOCK_DATE,  # interface
        0,  # interface length
        0,  # segment table length
        0,  # local data length
        len(body),
    )
    texts = b"".join(
        config.get(key, "").encode("ascii").ljust(8, b"\x00")
        for key in ("author", "family", "name")
    )
    return header + body + texts + b"\x01" + bytes(11)


class S7BlockStore(object):
    """Blocks of one emulated CPU. Thread safe."""

    def __init__(self, config, data_fs):
        self.data_fs = data_fs
        self.quota = UploadQuota.from_config(
            data_fs, "S7", {"max_upload_size": DEFAULT_MAX_BLOCK_SIZE, **config}
        )
        self.max_source_size = config.get(
            "max_source_upload_size", DEFAULT_MAX_SOURCE_UPLOAD_SIZE
        )
        self._lock = threading.Lock()
        self._blocks = {}
        self._downloaded = OrderedDict()
        # Source address -> stored bytes. Only sources that stored a file are
        # in here, so the file quota bounds it.
        self._source_bytes = {}
        for block in config.get("blocks", []):
            key = (_TYPE_BY_NAME[block["type"]], block["number"])
            self._blocks[key] = _build_block(block)

    def get(self, block_type, number):
        with self._lock:
            return self._blocks.get((block_type, number))

    def numbers(self, block_type):
        """Sorted (number, language) pairs of one block type."""
        with self._lock:
            return sorted(
                (number, data[4] if len(data) > 4 else 0)
                for (kind, number), data in self._blocks.items()
                if kind == block_type
            )

    def put(self, block_type, number, data):
        """Add a downloaded block, replacing one with the same name."""
        key = (block_type, number)
        with self._lock:
            self._blocks[key] = data
            self._downloaded.pop(key, None)
            self._downloaded[key] = True
            if len(self._downloaded) > MAX_DOWNLOADED_BLOCKS:
                oldest, _ = self._downloaded.popitem(last=False)
                del self._blocks[oldest]

    def delete(self, block_type, number):
        """Remove a block. False if there is none."""
        with self._lock:
            self._downloaded.pop((block_type, number), None)
            return self._blocks.pop((block_type, number), None) is not None

    def allowance(self, source):
        """Bytes ``source`` may still store with its next block."""
        with self._lock:
            used = self._source_bytes.get(source, 0)
        return min(self.quota.allowance(), self.max_source_size - used)

    def capture(self, source, data):
        """Store a downloaded block as a file named by its SHA-256.

        :return: (SHA-256, True if the content is on disk)
        """
        digest = hashlib.sha256(data).hexdigest()
        with self._lock:
            if self.data_fs.exists(digest):
                return digest, True
            used = self._source_bytes.get(source, 0)
            if used + len(data) > self.max_source_size:
                return digest, False
            if not self.quota.reserve(len(data)):
                return digest, False
            self._source_bytes[source] = used + len(data)
            try:
                self.data_fs.writebytes(digest, data)
            except FSError, OSError:
                logger.exception("Unable to store S7 block %s", digest)
                return digest, False
        return digest, True


class BlockDownload(object):
    """A block a client is sending: the CPU asks for it piece by piece."""

    def __init__(self, name, size):
        self.name = name  # as the client wrote it, checked by parse_block_name
        self.size = size
        self.data = b""
        # Request ID and function code of the job the client has to answer
        self.request_id = None
        self.function = None

    def add(self, parameters, data):
        """Take one reply to a download job. False if it breaks the protocol."""
        if len(parameters) != 2 or len(data) <= 4:
            return False
        if data[:4] != pack("!HH", len(data) - 4, 0x00FB):
            return False
        self.data += data[4:]
        return len(self.data) <= self.size


class BlockUpload(object):
    """A block a client is reading."""

    def __init__(self, data):
        self.data = data
        self.offset = 0

    def read(self, size):
        """Return (piece, True if more follow)."""
        piece = self.data[self.offset : self.offset + size]
        self.offset += size
        return piece, self.offset < len(self.data)
