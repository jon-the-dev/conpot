# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""DNP3 outstation with controllable outputs, on top of dnp3py.

dnp3py 0.4.0 keeps one select state for all clients, drops the trip/close bits
of a control code, and has no analog output select, analog output status
(group 40) or device attributes (group 0). This subclass adds them.
"""

from __future__ import annotations

import math
import struct
import time
from dataclasses import dataclass, field

from dnp3.application.builder import build_null_response, build_response
from dnp3.application.fragment import ObjectBlock, RequestFragment
from dnp3.application.parser import (
    ParseError,
    _parse_object_block,
    parse_request_header,
)
from dnp3.core.enums import CommandStatus, ControlCode, FunctionCode
from dnp3.core.flags import IIN, AnalogQuality, BinaryQuality
from dnp3.outstation import Outstation
from dnp3.outstation.handler import CommandResult, DefaultCommandHandler
from dnp3.outstation.outstation import (
    _build_start_stop_header,
    _build_static_blocks,
    _split_response_objects,
    _static_block_capacity,
)

# UNVERIFIED: plausible restart delays in milliseconds, not taken from a device.
COLD_RESTART_DELAY = 5000
WARM_RESTART_DELAY = 1000

CONTROL_FUNCTIONS = (
    FunctionCode.SELECT,
    FunctionCode.OPERATE,
    FunctionCode.DIRECT_OPERATE,
    FunctionCode.DIRECT_OPERATE_NO_ACK,
)

GROUP_ATTRIBUTES = 0
GROUP_CROB = 12
GROUP_ANALOG_STATUS = 40
GROUP_ANALOG_COMMAND = 41

# Value formats of g41 commands and g40 status, by variation
ANALOG_FORMATS = {1: "<i", 2: "<h", 3: "<f", 4: "<d"}
CROB_FORMAT = "<BBII"
# Qualifiers allowed for commands: count and index, both of 1 or 2 bytes
INDEX_SIZES = {0x17: 1, 0x28: 2}

FLOAT32_MAX = struct.unpack("<f", b"\xff\xff\x7f\x7f")[0]

# Output state after each supported control code. A pulse without a trip/close
# code leaves the relay off once it ends. Other codes are refused.
CONTROL_STATES = {
    ControlCode.LATCH_ON: True,
    ControlCode.LATCH_OFF: False,
    ControlCode.CLOSE_PULSE_ON: True,
    ControlCode.TRIP_PULSE_ON: False,
    ControlCode.PULSE_ON: False,
}
TRIP_CLOSE_NAMES = ("NUL", "CLOSE", "TRIP", "RESERVED")

ATTRIBUTE_LIST = 255
ALL_ATTRIBUTES = 254
ATTRIBUTE_VARIATIONS = {"product_code": 250, "vendor_name": 252}
TYPE_VISIBLE_STRING = 1
TYPE_ATTRIBUTE_LIST = 254


def _now() -> float:
    return time.monotonic()


@dataclass(frozen=True)
class OutputPoint:
    """Output whose value lives in the databus. Read by dnp3py like its own points."""

    index: int
    key: str
    databus: object
    quality: int

    @property
    def value(self):
        return self.databus.get_value(self.key)


class OutputCommandHandler(DefaultCommandHandler):
    """Apply commands to the configured outputs and refuse all others."""

    def __init__(self, databus):
        self.databus = databus
        self.binary_outputs = {}
        self.analog_outputs = {}

    def add_binary_output(self, index, value):
        key = f"dnp3_binary_output_{index}"
        self.databus.set_value(key, value)
        point = OutputPoint(index, key, self.databus, BinaryQuality.ONLINE)
        self.binary_outputs[index] = point

    def add_analog_output(self, index, value):
        key = f"dnp3_analog_output_{index}"
        self.databus.set_value(key, value)
        point = OutputPoint(index, key, self.databus, AnalogQuality.ONLINE)
        self.analog_outputs[index] = point

    def select_binary_output(self, index, code, count, on_time, off_time):
        if index not in self.binary_outputs or code not in CONTROL_STATES:
            return CommandResult.not_supported()
        return CommandResult.success()

    def direct_operate_binary_output(self, index, code, count, on_time, off_time):
        result = self.select_binary_output(index, code, count, on_time, off_time)
        if result.is_success and count:
            key = self.binary_outputs[index].key
            self.databus.set_value(key, CONTROL_STATES[code])
        return result

    def operate_binary_output(
        self, index, code, count, on_time, off_time, select_sequence
    ):
        return self.direct_operate_binary_output(index, code, count, on_time, off_time)

    def select_analog_output(self, index, value):
        if index not in self.analog_outputs:
            return CommandResult.not_supported()
        # Also refuses NaN, which no later poll could report as an integer
        if not abs(value) <= FLOAT32_MAX:
            return CommandResult.out_of_range()
        return CommandResult.success()

    def direct_operate_analog_output(self, index, value):
        result = self.select_analog_output(index, value)
        if result.is_success:
            self.databus.set_value(self.analog_outputs[index].key, value)
        return result

    def operate_analog_output(self, index, value, select_sequence):
        return self.direct_operate_analog_output(index, value)

    def cold_restart(self):
        return COLD_RESTART_DELAY

    def warm_restart(self):
        return WARM_RESTART_DELAY


@dataclass(frozen=True)
class Selection:
    sequence: int
    time: float
    objects: bytes


@dataclass
class Association:
    """State of one client: its pending select and the commands it just sent."""

    selection: Selection | None = None
    commands: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class Control:
    """One command object. values is (code, count, on, off) or (analog value,)."""

    block: int
    index: int
    values: tuple
    status_offset: int

    @property
    def is_binary(self) -> bool:
        return len(self.values) > 1

    def describe(self, status: CommandStatus) -> dict:
        if self.is_binary:
            code, count, on_time, off_time = self.values
            try:
                operation = ControlCode(code & 0x0F).name
            except ValueError:
                operation = "UNDEFINED"
            details = {
                "point": "binary_output",
                "index": self.index,
                "operation": operation,
                "trip_close": TRIP_CLOSE_NAMES[code >> 6],
                "code": code,
                "count": count,
                "on_time": on_time,
                "off_time": off_time,
            }
        else:
            value = float(self.values[0])
            details = {
                "point": "analog_output",
                "index": self.index,
                # JSON has no NaN or infinity
                "value": value if math.isfinite(value) else str(value),
            }
        return {**details, "status": status.name}


def _command_format(group: int, variation: int) -> str | None:
    if group == GROUP_CROB and variation == 1:
        return CROB_FORMAT
    if group == GROUP_ANALOG_COMMAND:
        return ANALOG_FORMATS.get(variation)
    return None


def _parse_blocks(data: bytes, is_control: bool) -> list[ObjectBlock]:
    """Split request objects by their real size.

    dnp3py's request parser gives the first block with a range or count the
    rest of the fragment, which hides the blocks after it.
    """
    blocks = []
    while data:
        size = 0
        if is_control and len(data) >= 2:
            value_format = _command_format(data[0], data[1])
            if value_format is None:
                raise LookupError("unknown control object")
            size = struct.calcsize(value_format) + 1  # status byte
        block, consumed = _parse_object_block(data, size)
        if consumed < 3:  # a stop index below the start gives a negative size
            raise ParseError("invalid range")
        if is_control and block.header.qualifier not in INDEX_SIZES:
            raise ParseError("invalid control qualifier")
        blocks.append(block)
        data = data[consumed:]
    return blocks


def _parse_controls(blocks: list[ObjectBlock]) -> list[Control]:
    controls = []
    for number, block in enumerate(blocks):
        value_format = _command_format(block.header.group, block.header.variation)
        index_size = INDEX_SIZES[block.header.qualifier]
        value_size = struct.calcsize(value_format)
        step = index_size + value_size + 1
        for offset in range(index_size, len(block.data), step):
            value_offset = offset + index_size
            controls.append(
                Control(
                    block=number,
                    index=int.from_bytes(block.data[offset:value_offset], "little"),
                    values=struct.unpack_from(value_format, block.data, value_offset),
                    status_offset=value_offset + value_size,
                )
            )
    return controls


class ControlOutstation(Outstation):
    """dnp3py Outstation with per-client selects, g40 status and g0 attributes."""

    def __init__(self, config, database, handler, device_info):
        super().__init__(config=config, database=database, handler=handler)
        # dnp3py reports these in g10 reads and class 0 polls
        database.binary_outputs.update(handler.binary_outputs)
        self.attributes = {
            ATTRIBUTE_VARIATIONS[key]: value.encode("ascii", "replace")[:255]
            for key, value in sorted(device_info.items())
        }

    def process_request(self, data, association=None):
        association = association or Association()
        association.commands = []
        try:
            header, size = parse_request_header(data)
        except ParseError:
            return super().process_request(data)

        function, seq = header.function, header.control.seq
        is_control = function in CONTROL_FUNCTIONS
        if is_control or function == FunctionCode.READ:
            error = IIN.PARAMETER_ERROR
            try:
                blocks = _parse_blocks(data[size:], is_control)
            except LookupError:
                blocks, error = [], IIN.OBJECT_UNKNOWN
            except ParseError, ValueError:
                blocks = None
            if is_control and blocks:
                responses = [self._control(header, blocks, data[size:], association)]
            elif blocks is None or is_control:
                responses = [build_null_response(iin=self.iin | error, seq=seq)]
            else:
                responses = self._handle_read(RequestFragment(header, tuple(blocks)))
            return [] if function == FunctionCode.DIRECT_OPERATE_NO_ACK else responses

        responses = super().process_request(data)
        if function in (FunctionCode.COLD_RESTART, FunctionCode.WARM_RESTART):
            # Show the restart from the next response on
            self._state.set_restart()
            association.selection = None
        return responses

    def _control(self, header, blocks, objects, association):
        """Run the commands of one request and echo them with their status."""
        function, seq = header.function, header.control.seq
        controls = _parse_controls(blocks)
        refusal = None
        if function == FunctionCode.OPERATE:
            refusal = self._check_selection(association.selection, seq, objects)
            association.selection = None

        limit = self.config.max_controls_per_request
        echoes = [bytearray(block.data) for block in blocks]
        selected = True
        for number, control in enumerate(controls):
            if number >= limit:
                status = CommandStatus.TOO_MANY_OBJS
            else:
                status = refusal or self._run(function, control)
                association.commands.append(control.describe(status))
            selected = selected and status == CommandStatus.SUCCESS
            echoes[control.block][control.status_offset] = status

        if function == FunctionCode.SELECT:
            association.selection = (
                Selection(seq, _now(), objects) if selected else None
            )
        return build_response(
            objects=tuple(
                ObjectBlock(header=block.header, data=bytes(echo))
                for block, echo in zip(blocks, echoes)
            ),
            iin=self.iin,
            seq=seq,
        )

    def _check_selection(self, selection, seq, objects) -> CommandStatus | None:
        """Return why an OPERATE is refused, or None if it matches the SELECT."""
        if selection is None or seq != (selection.sequence + 1) % 16:
            return CommandStatus.NO_SELECT
        if _now() - selection.time > self.config.select_timeout:
            return CommandStatus.TIMEOUT
        if objects != selection.objects:
            return CommandStatus.NO_SELECT
        return None

    def _run(self, function, control) -> CommandStatus:
        values = control.values
        if control.is_binary:
            try:
                values = (ControlCode(values[0]), *values[1:])
            except ValueError:
                return CommandStatus.NOT_SUPPORTED
        else:
            values = (float(values[0]),)
        kind = "binary" if control.is_binary else "analog"
        # A valid OPERATE was checked against its SELECT, so it runs as a direct one
        action = "select" if function == FunctionCode.SELECT else "direct_operate"
        method = getattr(self.handler, f"{action}_{kind}_output")
        return method(control.index, *values).status

    def _handle_read(self, request):
        objects = []
        error = IIN(0)
        for block in request.objects:
            if block.header.group == GROUP_ATTRIBUTES:
                found = self._read_attributes(block)
            elif block.header.group == GROUP_ANALOG_STATUS:
                found = self._read_analog_outputs(block.header.variation or 1)
            else:
                single = RequestFragment(header=request.header, objects=(block,))
                for fragment in super()._handle_read(single):
                    objects.extend(fragment.objects)
                    error |= fragment.header.iin
                continue
            if found is None:
                error |= IIN.OBJECT_UNKNOWN
            else:
                objects.extend(found)
        return _split_response_objects(
            objects=objects,
            iin=self.iin | error,
            seq=request.header.control.seq,
            max_fragment_size=self.config.max_fragment_size,
        )

    def _read_all_static_data(self):
        return super()._read_all_static_data() + self._read_analog_outputs(1)

    def _read_analog_outputs(self, variation):
        value_format = ANALOG_FORMATS.get(variation)
        if value_format is None:
            return None

        def serialize(point):
            value, flags = point.value, point.quality
            if variation in (1, 2):
                limit = 2 ** (8 * struct.calcsize(value_format) - 1)
                clamped = max(-limit, min(limit - 1, int(value)))
                if clamped != int(value):
                    flags |= AnalogQuality.OVER_RANGE
                value = clamped
            return bytes([flags]) + struct.pack(value_format, value)

        size = 1 + struct.calcsize(value_format)
        outputs = self.handler.analog_outputs
        return _build_static_blocks(
            group=GROUP_ANALOG_STATUS,
            variation=variation,
            points=[outputs[index] for index in sorted(outputs)],
            serialize=serialize,
            max_points_per_block=_static_block_capacity(
                self.config.max_fragment_size, size
            ),
        )

    def _read_attributes(self, block):
        """Read device attributes. Only set 0, the standard one, exists."""
        if any(block.data) or not self.attributes:
            return None
        variation = block.header.variation
        if variation == ATTRIBUTE_LIST:
            # Pairs of variation and properties, where 0 means read-only
            pairs = b"".join(bytes([number, 0]) for number in sorted(self.attributes))
            return [_attribute(variation, TYPE_ATTRIBUTE_LIST, pairs)]
        if variation == ALL_ATTRIBUTES:
            wanted = sorted(self.attributes)
        elif variation in self.attributes:
            wanted = [variation]
        else:
            return None
        return [
            _attribute(number, TYPE_VISIBLE_STRING, self.attributes[number])
            for number in wanted
        ]


def _attribute(variation, data_type, value) -> ObjectBlock:
    header, index_range = _build_start_stop_header(GROUP_ATTRIBUTES, variation, 0, 0)
    return ObjectBlock(
        header=header, data=index_range + bytes([data_type, len(value)]) + value
    )
