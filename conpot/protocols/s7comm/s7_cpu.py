# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Emulated S7 CPU state, reported in the status SZLs.

The record layouts and the values for a running CPU are those of a CPU 315-2
PN/DP (github.com/gymgit/s7-pcaps, tia_s300_goOnline.pcapng frames 42, 58 and
62, step7_s300_stop.pcapng frame 3).
"""

import threading
from collections import deque
from datetime import datetime
from struct import pack

# Entries SZL 0x00A0 returned for index 0 in the capture.
DIAGNOSTIC_BUFFER_SIZE = 10

# Diagnostic events without their time stamp: event ID, priority class, mode
# transition (old and new mode in one nibble each), 8 bytes of information.
_EVENT_PG_STOP = bytes.fromhex("4304ff840000000000000000")
_EVENTS_PG_WARM_RESTART = (
    bytes.fromhex("4301ff46c772430408147714"),
    bytes.fromhex("13811b64c772430408147714"),
    bytes.fromhex("4302ff68c700000008147714"),
)

# PDU size the captured S7-300 CPUs grant, whatever the client asks for
DEFAULT_PDU_SIZE = 240

# Operating modes in SZL 0x0424
_MODE_STOP = 0x04
_MODE_RUN = 0x08

# LED IDs the captured CPU reports in SZL 0x0019 and 0x0074
_LED_RUN = 0x04
_LED_STOP = 0x05
_LEDS = (0x01, _LED_RUN, _LED_STOP, 0x06, 0x0B, 0x0C, 0x15)


def _timestamp(moment):
    """8-byte BCD DATE_AND_TIME; the last nibble is the weekday, Sunday = 1."""
    digits = "{0:%y%m%d%H%M%S}{1:03d}{2}".format(
        moment, moment.microsecond // 1000, moment.isoweekday() % 7 + 1
    )
    return bytes.fromhex(digits)


class S7CPU(object):
    """Operating mode, diagnostic buffer and protection of one emulated CPU.

    Protection level 1 allows everything, 2 refuses writes and 3 refuses reads
    and writes until the connection sends the password.

    Thread safe: every client connection has its own worker thread.
    """

    def __init__(self, protection_level=1, password="", blocks=None):
        self.max_pdu_size = DEFAULT_PDU_SIZE
        self.blocks = blocks  # S7BlockStore
        self.protection_level = protection_level
        self.password = password
        self._lock = threading.Lock()
        self._events = deque(maxlen=DIAGNOSTIC_BUFFER_SIZE)
        self.running = False
        self.start()

    def _set_mode(self, running, events):
        with self._lock:
            if self.running == running:
                return
            self.running = running
            for event in events:
                self._events.appendleft(event + _timestamp(datetime.now()))

    def start(self):
        # A cold start is recorded as a warm restart too: its events are not
        # in the captures.
        self._set_mode(True, _EVENTS_PG_WARM_RESTART)

    def stop(self):
        self._set_mode(False, (_EVENT_PG_STOP,))

    def mode_record(self):
        """Record of SZL 0x0424, the current operating mode.

        UNVERIFIED: the event ID 0x5144 was captured in RUN only; here STOP
        differs in the mode byte alone.
        """
        mode = _MODE_RUN if self.running else _MODE_STOP
        return pack("!HBB8x", 0x5144, 0xFF, mode) + _timestamp(datetime.now())

    def led_records(self):
        """Records of SZL 0x0019 and 0x0074: LED ID, on, flashing."""
        lit = _LED_RUN if self.running else _LED_STOP
        return [pack("!HBB", led, led == lit, 0) for led in _LEDS]

    def diagnostic_records(self):
        """Records of SZL 0x00A0, newest first."""
        with self._lock:
            return list(self._events)

    def protection_record(self):
        """Record of SZL 0x0132 and 0x0232, index 4.

        Index, protection level set by the mode selector, by parameters, and
        in effect, then mode selector position (2 = RUN-P) and startup switch.
        The captured CPU fills the rest with checksums, here 0.
        """
        level = self.protection_level
        parameter_level = level if level > 1 else 0
        return pack("!7H2s24x", 4, 1, parameter_level, level, 2, 0, 0, b"VV")


class S7Connection(object):
    """State of one client connection to an S7CPU."""

    def __init__(self, cpu, reference=0):
        self.cpu = cpu
        # COTP source reference of this connection
        self.reference = reference
        self._unlocked = False
        self.pdu_size = DEFAULT_PDU_SIZE
        # Largest PDU the confirmed TPDU size holds; None if none was confirmed
        self._tpdu_limit = None
        self.upload = None  # BlockUpload
        self.download = None  # BlockDownload
        self._request_id = 0
        self._unit_reference = 0
        self._fragments = None

    def next_request_id(self):
        """ID for a job the CPU sends to the client."""
        self._request_id = self._request_id % 0xFFFF + 1
        return self._request_id

    def limit_to_tpdu(self, code):
        """Keep PDUs within the confirmed TPDU size code; 0 sets no limit."""
        # A PDU travels in one TPDU behind the 3 byte COTP DT header.
        self._tpdu_limit = 2**code - 3 if code else None
        self.pdu_size = self._within_tpdu(DEFAULT_PDU_SIZE)

    def _within_tpdu(self, size):
        return size if self._tpdu_limit is None else min(size, self._tpdu_limit)

    def negotiate(self, pdu_size):
        """Return the PDU size granted for the requested one."""
        granted = max(min(pdu_size, self.cpu.max_pdu_size), DEFAULT_PDU_SIZE)
        self.pdu_size = self._within_tpdu(granted)
        return self.pdu_size

    def start_fragments(self, function, data):
        """Keep a userdata reply that takes several fragments.

        A client reads one long reply at a time, so a new one replaces it.
        """
        self._unit_reference = self._unit_reference % 0xFF + 1
        self._fragments = (function, data)

    def next_fragment(self, function, size):
        """Return (unit reference, piece, True if more follow), or None."""
        if self._fragments is None or self._fragments[0] != function:
            return None
        piece, rest = self._fragments[1][:size], self._fragments[1][size:]
        self._fragments = (function, rest) if rest else None
        return self._unit_reference, piece, bool(rest)

    def may_access(self, required_level):
        """True if functions refused from ``required_level`` on are allowed."""
        return self._unlocked or self.cpu.protection_level < required_level

    def unlock(self, password):
        self._unlocked = password == self.cpu.password
        return self._unlocked

    def lock(self):
        self._unlocked = False
