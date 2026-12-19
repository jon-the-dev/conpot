# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""SunSpec inverter whose registers follow the time of day.

Register layouts: https://github.com/sunspec/models, json/model_1.json (common)
and json/model_103.json (three-phase inverter). The "SunS" marker, the end
model and the "not implemented" values are from the SunSpec Device Information
Model Specification.
"""

import math
import random
import struct
from datetime import date, datetime

# Values that mark a point the device does not implement.
NA_UINT16 = 0xFFFF
NA_INT16 = -0x8000
NA_UINT32 = 0xFFFFFFFF

STATE_SLEEPING = 2
STATE_MPPT = 4

# The sun is up from 6:00 to 18:00 local time and its output is a half sine.
SUNRISE = 6.0
DAY_HOURS = 12.0
# Share of the rating reached at noon, before ripple.
PEAK = 0.85
MIN_LOAD = 0.01
POWER_FACTOR = 0.998
EFFICIENCY = 0.975
GRID_VOLTS = 230.0
GRID_HERTZ = 50.0

MAX_WATTS = 32000  # W and VA are int16 with scale factor 0


def _ascii(text, size):
    raw = text.encode("ascii")
    if len(raw) > size:
        raise ValueError("SunSpec string %r is longer than %d bytes" % (text, size))
    return raw


class ThreePhaseInverter:
    """Databus emulator: the holding registers from SunS to the end model.

    :param identity:     [manufacturer, model, version, serial number]
    :param rated_watts:  AC rating, up to 32000
    :param commissioned: ISO date from which lifetime energy is counted
    """

    def __init__(self, identity, rated_watts, commissioned):
        if not 0 < rated_watts <= MAX_WATTS:
            raise ValueError("rated_watts must be 1..%d" % MAX_WATTS)
        self.rated_watts = rated_watts
        self.commissioned = date.fromisoformat(commissioned)
        # Two sensors must not ripple in step.
        self._phase = random.uniform(0, 2 * math.pi)
        self._common = self._common_model(*identity)

    def get_value(self):
        return self.registers_at(datetime.now())

    def registers_at(self, now):
        end_model = struct.pack(">HH", 0xFFFF, 0)
        image = b"SunS" + self._common + self._inverter_model(now) + end_model
        return list(struct.unpack(">%dH" % (len(image) // 2), image))

    @staticmethod
    def _common_model(manufacturer, model, version, serial):
        return struct.pack(
            ">HH32s32s16s16s32sHH",
            1,
            66,
            _ascii(manufacturer, 32),
            _ascii(model, 32),
            b"",  # Opt
            _ascii(version, 16),
            _ascii(serial, 32),
            1,  # DA: the unit id in modbus.toml
            0x8000,  # Pad
        )

    def _ripple(self, seconds, period):
        return math.sin(2 * math.pi * seconds / period + self._phase)

    def _watts(self, hours, seconds):
        """AC power. The ripple averages out, so _watt_hours() leaves it out."""
        angle = math.pi * (hours - SUNRISE) / DAY_HOURS
        if not 0 < angle < math.pi:
            return 0.0
        load = PEAK * math.sin(angle)
        load *= 1 + 0.03 * self._ripple(seconds, 233) + 0.02 * self._ripple(seconds, 71)
        return self.rated_watts * load if load > MIN_LOAD else 0.0

    def _watt_hours(self, now, hours):
        """Lifetime energy: the integral of the half sine, over all days."""
        half_day = self.rated_watts * PEAK * DAY_HOURS / math.pi
        angle = math.pi * min(max((hours - SUNRISE) / DAY_HOURS, 0.0), 1.0)
        days = max((now.date() - self.commissioned).days, 0)
        return int(half_day * (2 * days + 1 - math.cos(angle))) % 2**32

    def _inverter_model(self, now):
        seconds = now.hour * 3600 + now.minute * 60 + now.second
        hours = seconds / 3600
        watts = self._watts(hours, seconds)
        running = watts > 0
        apparent = watts / POWER_FACTOR
        volts = [
            GRID_VOLTS + offset + self._ripple(seconds, period)
            for offset, period in ((0.4, 97), (-0.7, 113), (0.9, 131))
        ]
        amps = [apparent / 3 / phase for phase in volts]
        dc_watts = watts / EFFICIENCY
        dc_volts = 620 + 8 * self._ripple(seconds, 173) if running else 0.0
        dc_amps = dc_watts / dc_volts if running else 0.0
        cabinet = 18 + 25 * watts / self.rated_watts

        return struct.pack(
            # ID L, A x4 SF, PPV x3, PhV x3 SF, W SF, Hz SF, VA SF, VAr SF, PF SF
            ">HH4Hh3H3Hhhh" + "Hhhhhhhh"
            # WH SF, DCA SF, DCV SF, DCW SF, Tmp x4 SF, St StVnd, Evt1 2, Vnd1-4
            + "IhHhHhhh4hhHH2I4I",
            103,
            50,
            round(sum(amps) * 100),
            *(round(phase * 100) for phase in amps),
            -2,
            *(NA_UINT16,) * 3,
            *(round(phase * 10) for phase in volts),
            -1,
            round(watts),
            0,
            round((GRID_HERTZ + 0.02 * self._ripple(seconds, 47)) * 100),
            -2,
            round(apparent),
            0,
            round(apparent * math.sqrt(1 - POWER_FACTOR**2)),
            0,
            round(POWER_FACTOR * 1000) if running else 0,
            -1,
            self._watt_hours(now, hours),
            0,
            round(dc_amps * 100),
            -2,
            round(dc_volts * 10),
            -1,
            round(dc_watts),
            0,
            round(cabinet * 10),
            *(NA_INT16,) * 3,
            -1,
            STATE_MPPT if running else STATE_SLEEPING,
            NA_UINT16,
            0,
            0,
            *(NA_UINT32,) * 4,
        )
