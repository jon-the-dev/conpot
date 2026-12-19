# References: S7_300-400_full_reference_handbook_ENGLISH.pdf
#             http://www.bj-ig.de/147.html
#             https://code.google.com/p/plcscan/source/browse/trunk/s7.py


from struct import pack, unpack

import struct
import conpot.core as conpot_core
from conpot.protocols.s7comm.exceptions import (
    AssembleException,
    ParseException,
    S7RequestError,
)
from conpot.protocols.s7comm.s7_blocks import (
    BLOCK_TYPES,
    BlockDownload,
    BlockUpload,
    FOOTER_SIZE,
    HEADER_SIZE,
    block_label,
    parse_block_name,
)
from conpot.protocols.s7comm.s7_memory_map import (
    AREA_C,
    AREA_T,
    S7AddressError,
    S7AreaError,
    S7MemoryMap,
)
from conpot.utils.networking import str_to_bytes
import logging

logger = logging.getLogger(__name__)

# PI services acknowledged without any effect on the emulated CPU: compress
# memory, copy RAM to ROM.
_ACKNOWLEDGED_PI_SERVICES = frozenset({b"_GARB", b"_MODU"})
# PI services on blocks: activate after a download, delete
_BLOCK_PI_SERVICES = frozenset({b"_INSE", b"_DELE"})
# Upload ID the captured CPU hands out; one upload at a time per connection
_UPLOAD_ID = pack("!I", 7)
# Bytes of an upload reply that are not block data: header, parameters, length
_UPLOAD_OVERHEAD = 18
# PI-Service object for CPU control, and the start modes accepted in the data.
_CPU_CONTROL_OBJECT = b"P_PROGRAM"
_CPU_START_MODES = frozenset(
    {
        b"WARM",
        b"COLD",
        b"HOT",
        b"WARM_START",
        b"COLD_START",
        b"HOT_START",
    }
)

# S7 PDU types (ROSCTR)
PDU_JOB = 1
PDU_ACK = 2
PDU_ACK_DATA = 3
PDU_USERDATA = 7

# Error codes, named after Siemens' texts as listed by Wireshark's S7comm
# dissector. ERROR_SZL_INDEX is what a CPU 315-2 PN/DP sends for an index it
# does not know (github.com/gymgit/s7-pcaps, tia_s300_goOnline.pcapng frame
# 198). UNVERIFIED on a real CPU: which of the other codes it picks.
ERROR_NOT_IMPLEMENTED = 0x8104
ERROR_WRONG_FRAME = 0x8500
ERROR_SZL_ID = 0xD401
ERROR_SZL_INDEX = 0xD402
ERROR_PROTECTED = 0xD241
ERROR_SEQUENCE = 0x8401
ERROR_NO_MEMORY = 0x8301
ERROR_BLOCK_NAME = 0xD201
# Captured from a CPU 315-2 PN/DP for a missing DB (block info) and a missing
# OB (upload), snap7_s300_everything.pcapng frames 24 and 44
ERROR_BLOCK_NOT_FOUND = 0xD209
ERROR_OB_NOT_FOUND = 0xD20C
ERROR_NO_BLOCKS = 0xD20E
ERROR_BLOCK_TOO_LARGE = 0xD20F
ERROR_BLOCK_LENGTH = 0xD219
ERROR_PASSWORD_SYNTAX = 0xD601
ERROR_WRONG_PASSWORD = 0xD602
ERROR_NO_PASSWORD = 0xD605

# Jobs refused from a protection level on: writes and CPU control from level 2,
# reads from level 3. UNVERIFIED: whether a real CPU also protects variables
# (0x04, 0x05), and not only blocks and CPU control.
_PROTECTED_JOBS = {
    0x05: 2,  # write variables
    0x1A: 2,  # request download
    0x28: 2,  # PI service
    0x29: 2,  # PLC stop
    0x04: 3,  # read variables
    0x1D: 3,  # start upload
}

# Parallel jobs the captured CPUs grant at most
MAX_PARALLEL_JOBS = 2
# Bytes of a userdata reply that are not its body: header, parameters, data head
_USERDATA_OVERHEAD = 26

# Item return codes. 0x03 (write to timers and counters) and 0x0A (missing DB)
# were captured from S7-300 CPUs (github.com/gymgit/s7-pcaps,
# snap7_s300_everything.pcapng frame 54, snap7_s300_readVar.pcapng frame 2);
# Snap7 knows the others by the same meaning.
S7_ITEM_OK = 0xFF
S7_ITEM_ACCESS_DENIED = 0x03
S7_ITEM_ADDRESS_ERROR = 0x05
S7_ITEM_TYPE_ERROR = 0x06
S7_ITEM_SIZE_ERROR = 0x07
S7_ITEM_NOT_AVAILABLE = 0x0A

# Data transport sizes. The length field counts bits for the first three and
# bytes for the others.
_TRANSPORT_BIT = 0x03
_TRANSPORT_BYTE = 0x04
_TRANSPORT_INT = 0x05
_TRANSPORT_REAL = 0x07
_TRANSPORT_OCTET = 0x09
_BIT_LENGTH_TRANSPORTS = (_TRANSPORT_BIT, _TRANSPORT_BYTE, _TRANSPORT_INT)

# Request-item word lengths (any-type): bytes per element, reply transport size
_WORD_LEN_BIT = 0x01
_WORD_LENGTHS = {
    _WORD_LEN_BIT: (1, _TRANSPORT_BIT),
    0x02: (1, _TRANSPORT_BYTE),  # BYTE
    0x03: (1, _TRANSPORT_OCTET),  # CHAR
    0x04: (2, _TRANSPORT_BYTE),  # WORD
    0x05: (2, _TRANSPORT_INT),  # INT
    0x06: (4, _TRANSPORT_BYTE),  # DWORD
    0x07: (4, _TRANSPORT_INT),  # DINT
    0x08: (4, _TRANSPORT_REAL),  # REAL
    AREA_C: (2, _TRANSPORT_OCTET),  # COUNTER
    AREA_T: (2, _TRANSPORT_OCTET),  # TIMER
}


class _ItemError(Exception):
    """One item of a read or write request fails with this return code."""

    def __init__(self, return_code):
        super().__init__(return_code)
        self.return_code = return_code


def _item_layout(item):
    """Return (byte offset, byte length, transport size) of a request item."""
    if item["word_len"] not in _WORD_LENGTHS:
        raise _ItemError(S7_ITEM_TYPE_ERROR)
    size, transport = _WORD_LENGTHS[item["word_len"]]
    if item["word_len"] == _WORD_LEN_BIT and item["count"] != 1:
        raise _ItemError(S7_ITEM_TYPE_ERROR)
    # Timers and counters are addressed by number, everything else by bit.
    by_number = item["area"] in (AREA_C, AREA_T)
    if by_number != (item["word_len"] in (AREA_C, AREA_T)):
        raise _ItemError(S7_ITEM_TYPE_ERROR)
    offset = item["bit_addr"] * 2 if by_number else item["bit_addr"] >> 3
    return offset, size * item["count"], transport


# SZL 0x0011 returns these records: module, basic hardware, basic firmware,
# and the boot loader record (0x0081) when the template configures one.
_MODULE_IDENTIFICATION_INDEXES = (1, 6, 7, 0x81)

# BGTyp (module type class) reported by S7-300 CPUs for records 1, 6 and 7.
_CPU_MODULE_TYPE_CLASS = 0x00C0


def _userdata_response_params(
    group, subfunction, error_code=0x0000, unit_reference=0, more=False
):
    """Userdata parameter block for a response (12 bytes).

    The length byte announces 8 trailing bytes, so the data unit reference,
    last-data-unit flag and error code must be present; clients such as
    nmap's s7-info read the SZL data at offsets that assume them.
    """
    return pack(
        "!BBBBBBBBBBH",
        0x00,  # parameter head
        0x01,
        0x12,
        0x08,  # length of the parameters that follow
        0x12,  # method: response
        0x80 | group,  # type 8 (response) | function group
        subfunction,
        0x01,  # sequence number
        unit_reference,  # of a reply in several fragments, else 0
        more,  # last data unit (0x00 = yes)
        error_code,
    )


# Data section of a userdata response without data
_USERDATA_NO_DATA = b"\x0a\x00\x00\x00"


def _szl_response_params():
    return _userdata_response_params(0x04, 0x01)


def _decode_password(encoded):
    """Undo the S7 password encoding: XOR 0x55 and the byte two places before."""
    return bytes(
        byte ^ 0x55 ^ (encoded[i - 2] if i > 1 else 0) for i, byte in enumerate(encoded)
    )


def _blank_padded(value, size):
    """Pad or truncate to a fixed-width field using blanks, as Siemens does."""
    return value[:size].ljust(size, b" ")


def _version_numbers(text, count):
    """Pull ``count`` dotted numbers (0-255) from text such as '3.2.8'."""
    parts = text.split(".")
    numbers = []
    for part in parts[:count]:
        try:
            numbers.append(max(0, min(255, int(part))))
        except ValueError:
            numbers.append(0)
    numbers += [0] * (count - len(numbers))
    return numbers


def _parse_firmware_version(text, default_prefix="V"):
    """Turn 'V3.2.8' into (ord('V'), 3, 2, 8).

    The leading letter (e.g. 'V' for firmware, 'A' for the boot loader)
    goes in the high byte of Ausbg1; the numbers are binary. A missing
    letter falls back to ``default_prefix``.
    """
    if isinstance(text, bytes):
        text = text.decode("ascii", "ignore")
    text = str(text).strip()
    prefix = default_prefix
    if text and text[0].isalpha():
        prefix, text = text[0], text[1:]
    return (ord(prefix), *_version_numbers(text, 3))


def _parse_hardware_version(text):
    """Turn '3.1' into the two Ausbg words (3, 1) of a module record."""
    if isinstance(text, bytes):
        text = text.decode("ascii", "ignore")
    text = str(text).strip().lstrip("Vv")
    if not text:
        return 0, 0
    return tuple(_version_numbers(text, 2))


def _length_prefixed_strings(blob):
    """Pull ASCII strings stored as a length byte plus that many characters."""
    found = []
    index = 0
    while index < len(blob):
        length = blob[index]
        end = index + 1 + length
        if length and end <= len(blob):
            chunk = blob[index + 1 : end]
            if all(32 <= byte <= 126 for byte in chunk):
                found.append(chunk)
                index = end
                continue
        index += 1
    return found


# S7 packet
class S7(object):
    ssl_lists = {}
    # Optional per-item databus keys for version words, keyed like ssl_lists
    ssl_versions = {}
    memory_map = S7MemoryMap()

    def __init__(
        self,
        pdu_type=0,
        reserved=0,
        request_id=0,
        result_info=0,
        parameters="",
        data="",
    ):
        self.magic = 0x32
        self.pdu_type = pdu_type
        self.reserved = reserved
        self.request_id = request_id
        # sometimes "parameters"/"data" happen to be of type int, and not a byte string
        self.param_length = (
            len(parameters) if isinstance(parameters, bytes) else len(str(parameters))
        )
        self.data_length = (
            len(data) if isinstance(data, (bytes, str)) else len(str(data))
        )
        self.result_info = result_info
        self.parameters = parameters
        self.data = data
        self._session = None
        self._connection = None
        # Decoded fields of the request, for the session log
        self.decoded = {}

        # param codes (http://www.bj-ig.de/147.html):
        # maps request types to methods
        self.param_mapping = {
            0x04: ("read", self.request_read_var),
            0x05: ("write", self.request_write_var),
            0x1A: ("request_download", self.request_download),
            0x1D: ("start_upload", self.start_upload),
            0x1E: ("upload", self.upload_block),
            0x1F: ("end_upload", self.end_upload),
            0x28: ("plc_control", self.plc_control),
            0x29: ("plc_stop", self.plc_stop_signal),
        }

        # maps valid pdu codes to name
        self.pdu_mapping = {
            0x01: set("request_pdu"),
            0x02: set("known_but_unindentified_pdu"),
            0x03: set("response_pdu"),
            0x07: set("system_status_list"),
        }

        self.data_bus = conpot_core.get_databus()

    def __len__(self):
        if self.pdu_type in (2, 3):
            return 12 + int(self.param_length) + int(self.data_length)
        else:
            return 10 + int(self.param_length) + int(self.data_length)

    def respond(self, connection, current_client=None, session=None):
        """Answer this request of an S7Connection.

        :return: (list of packets to send, refusal). Replies of the client to
            a job of the CPU may need no packet; refusal is the S7RequestError
            or None.
        """
        self._session = session
        self._connection = connection
        self.decoded = {"pdu_type": self.pdu_type}
        if self.pdu_type in (PDU_ACK, PDU_ACK_DATA):
            return self._continue_download()
        is_userdata = self.pdu_type == PDU_USERDATA
        try:
            if self.truncated:
                raise S7RequestError(ERROR_WRONG_FRAME, "lengths exceed the frame")
            if is_userdata:
                params, data = self._handle_userdata()
            elif self.pdu_type == PDU_JOB:
                params, data = self._handle_job(current_client)
            else:
                raise S7RequestError(ERROR_NOT_IMPLEMENTED, "unknown PDU type")
        except S7RequestError as error:
            return [self._refusal(error)], error
        pdu_type = PDU_USERDATA if is_userdata else PDU_ACK_DATA
        packets = [S7(pdu_type, 0, self.request_id, 0, params, data)]
        if self.param == 0x1A and not is_userdata:
            packets.append(self._download_job(0x1B))
        return packets, None

    def _refusal(self, error):
        """Error reply: in the parameters for userdata, in the header for jobs."""
        if self.pdu_type != PDU_USERDATA:
            return S7(PDU_ACK, 0, self.request_id, error.error_code, b"", b"")
        params = _userdata_response_params(
            self.decoded.get("group", 0),
            self.decoded.get("subfunction", 0),
            error_code=error.error_code,
        )
        return S7(PDU_USERDATA, 0, self.request_id, 0, params, _USERDATA_NO_DATA)

    def _handle_job(self, current_client):
        self.decoded["function"] = self.param
        if self.param is None:
            raise S7RequestError(ERROR_WRONG_FRAME, "job without a function code")
        if self.param == 0xF0:
            if len(self.parameters) != 8:
                raise S7RequestError(ERROR_WRONG_FRAME, "malformed setup")
            return self.setup_communication()
        required_level = _PROTECTED_JOBS.get(self.param)
        if required_level and not self._connection.may_access(required_level):
            raise S7RequestError(ERROR_PROTECTED, "refused by the protection level")
        if self.param not in self.param_mapping:
            return self.request_not_implemented()
        if self.param == 0x29:
            return self.plc_stop_signal(current_client)
        return self.param_mapping[self.param][1]()

    def setup_communication(self):
        """Grant at most the parallel jobs and PDU size of the emulated CPU."""
        _, calling, called, pdu_size = unpack("!HHHH", self.parameters)
        return (
            pack(
                "!BBHHH",
                0xF0,
                0,
                min(calling, MAX_PARALLEL_JOBS),
                min(called, MAX_PARALLEL_JOBS),
                self._connection.negotiate(pdu_size),
            ),
            b"",
        )

    def _handle_userdata(self):
        if len(self.parameters) < 8:
            raise S7RequestError(ERROR_WRONG_FRAME, "truncated userdata parameters")
        group = self.parameters[5] & 0x0F
        subfunction = self.parameters[6]
        self.decoded.update(group=group, subfunction=subfunction)
        handlers = {
            (0x03, 0x01): self.list_blocks,
            (0x03, 0x02): self.list_blocks_of_type,
            (0x03, 0x03): self.block_info,
            (0x04, 0x01): self.request_diagnostics,
            (0x05, 0x01): self.set_password,
            (0x05, 0x02): self.clear_password,
        }
        function = (group, subfunction)
        if function not in handlers:
            return self.request_not_implemented()
        # Method 0x12: the client asks for the next fragment of a reply
        if self.parameters[4] == 0x12:
            return self._next_fragment(function)
        params, data = handlers[function]()
        body_size = self._connection.pdu_size - _USERDATA_OVERHEAD
        if len(data) - 4 <= body_size:
            return params, data
        self._connection.start_fragments(function, data[4:])
        return self._next_fragment(function)

    def _next_fragment(self, function):
        fragment = self._connection.next_fragment(
            function, self._connection.pdu_size - _USERDATA_OVERHEAD
        )
        if fragment is None:
            raise S7RequestError(ERROR_SEQUENCE, "no reply to continue")
        unit_reference, body, more = fragment
        params = _userdata_response_params(
            *function, unit_reference=unit_reference, more=more
        )
        return params, pack("!BBH", S7_ITEM_OK, 0x09, len(body)) + body

    def _userdata_response(self, body):
        params = _userdata_response_params(
            self.decoded["group"], self.decoded["subfunction"]
        )
        return params, pack("!BBH", S7_ITEM_OK, 0x09, len(body)) + body

    def _userdata_acknowledgement(self):
        params = _userdata_response_params(
            self.decoded["group"], self.decoded["subfunction"]
        )
        return params, _USERDATA_NO_DATA

    def set_password(self):
        """Log the password of a legitimization request and check it."""
        encoded = self.data[4:]
        if self.data[2:4] != b"\x00\x08" or len(encoded) != 8:
            raise S7RequestError(ERROR_PASSWORD_SYNTAX, "malformed password")
        password = _decode_password(encoded).decode("latin-1").rstrip(" ")
        has_password = bool(self._connection.cpu.password)
        success = has_password and self._connection.unlock(password)
        if self._session is not None:
            self._session.log_event(
                event_type="S7_PASSWORD", password=password, success=success
            )
        if not has_password:
            raise S7RequestError(ERROR_NO_PASSWORD, "no password configured")
        if not success:
            raise S7RequestError(ERROR_WRONG_PASSWORD, "wrong password")
        return self._userdata_acknowledgement()

    def clear_password(self):
        self._connection.lock()
        return self._userdata_acknowledgement()

    def list_blocks(self):
        """Number of blocks of each type."""
        store = self._connection.cpu.blocks
        return self._userdata_response(
            b"".join(
                pack("!BcH", 0x30, char.encode(), len(store.numbers(char)))
                for char in BLOCK_TYPES
            )
        )

    def list_blocks_of_type(self):
        """Number, flags and language of every block of one type."""
        wanted = self.data[4:].decode("latin-1")
        if len(wanted) != 2 or wanted[0] != "0" or wanted[1] not in BLOCK_TYPES:
            raise S7RequestError(ERROR_BLOCK_NAME, "unknown block type")
        self.decoded["block_type"] = BLOCK_TYPES[wanted[1]]
        blocks = self._connection.cpu.blocks.numbers(wanted[1])
        if not blocks:
            raise S7RequestError(ERROR_NO_BLOCKS, "no blocks of this type")
        # 0x22: flags of user blocks in the captures
        return self._userdata_response(
            b"".join(pack("!HBB", number, 0x22, lang) for number, lang in blocks)
        )

    def _find_block(self, name):
        """Return (type, number, data) of a block named by the client."""
        block_type, number = self._parse_block_name(name)
        data = self._connection.cpu.blocks.get(block_type, number)
        if data is None:
            is_upload_of_ob = block_type == "8" and self.param == 0x1D
            raise S7RequestError(
                ERROR_OB_NOT_FOUND if is_upload_of_ob else ERROR_BLOCK_NOT_FOUND,
                "block not found",
            )
        return block_type, number, data

    def _parse_block_name(self, name):
        parsed = parse_block_name(name)
        if parsed is None:
            raise S7RequestError(ERROR_BLOCK_NAME, "malformed block name")
        self.decoded["block"] = block_label(*parsed)
        return parsed

    def block_info(self):
        """Header and footer of a block, after 6 bytes the captured CPU sends."""
        _, _, data = self._find_block(self.data[4:])
        header = data[:HEADER_SIZE].ljust(HEADER_SIZE, b"\x00")
        footer = data[HEADER_SIZE:][-FOOTER_SIZE:].rjust(FOOTER_SIZE, b"\x00")
        return self._userdata_response(bytes.fromhex("0100004a2200") + header + footer)

    def start_upload(self):
        """Parameters: function, 7 bytes, name length, name."""
        _, _, data = self._find_block(self.parameters[9:])
        self._connection.upload = BlockUpload(data)
        length = b"%07d" % len(data)
        return b"\x1d\x00\x01\x00" + _UPLOAD_ID + b"\x07" + length, b""

    def _running_upload(self):
        if self._connection.upload is None or self.parameters[4:8] != _UPLOAD_ID:
            raise S7RequestError(ERROR_SEQUENCE, "no such upload")
        return self._connection.upload

    def upload_block(self):
        size = self._connection.pdu_size - _UPLOAD_OVERHEAD
        piece, more = self._running_upload().read(size)
        if not piece:
            raise S7RequestError(ERROR_SEQUENCE, "upload is already complete")
        return bytes([0x1E, more]), pack("!HH", len(piece), 0x00FB) + piece

    def end_upload(self):
        self._running_upload()
        self._connection.upload = None
        return b"\x1f", b""

    def request_download(self):
        """Check the announced block and make the connection ready for it.

        Parameters: function, 7 bytes, name length, name, size length, '1',
        load size and MC7 size in 6 digits each.
        """
        params = self.parameters
        name = params[9:18]
        self._parse_block_name(name)
        sizes = params[18:]
        if len(sizes) != 14 or sizes[:2] != b"\r1" or not sizes[2:].isdigit():
            raise S7RequestError(ERROR_WRONG_FRAME, "malformed block sizes")
        size = int(sizes[2:8])
        self.decoded["size"] = size
        store = self._connection.cpu.blocks
        if size == 0:
            raise S7RequestError(ERROR_BLOCK_LENGTH, "empty block")
        if size > store.quota.max_upload_size:
            raise S7RequestError(ERROR_BLOCK_TOO_LARGE, "block too large")
        if size > store.allowance(self._session.source_ip):
            raise S7RequestError(ERROR_NO_MEMORY, "upload quota reached")
        self._connection.download = BlockDownload(name, size)
        return b"\x1a", b""

    def _download_job(self, function):
        """Job the CPU sends to the client during a download."""
        download = self._connection.download
        download.request_id = self._connection.next_request_id()
        download.function = function
        params = bytes([function]) + bytes(7) + b"\x09" + download.name
        return S7(PDU_JOB, 0, download.request_id, 0, params, b"")

    def _continue_download(self):
        """Handle the client's reply to a job of the CPU."""
        self.decoded["function"] = self.param
        download = self._connection.download
        if download is None or self.request_id != download.request_id:
            return [], S7RequestError(0, "reply without a pending request")
        if (
            self.result_info
            or self.truncated
            or self.param != download.function
            or (self.param == 0x1B and not download.add(self.parameters, self.data))
        ):
            self._connection.download = None
            return [], S7RequestError(0, "download aborted")
        if self.param == 0x1B:
            more = self.parameters[1] & 1
            return [self._download_job(0x1B if more else 0x1C)], None
        self._connection.download = None
        self._finish_download(download)
        return [], None

    def _finish_download(self, download):
        store = self._connection.cpu.blocks
        block_type, number = parse_block_name(download.name)
        digest, stored = store.capture(self._session.source_ip, download.data)
        if stored:
            store.put(block_type, number, download.data)
        self._session.log_event(
            event_type="S7_BLOCK_DOWNLOAD",
            block=block_label(block_type, number),
            size=len(download.data),
            sha256=digest,
            stored=stored,
        )

    def request_not_implemented(self):
        raise S7RequestError(
            ERROR_NOT_IMPLEMENTED, "request not implemented in honeypot yet."
        )

    def _parse_request_items(self):
        """Parse any-type (0x10) request items from the parameter section."""
        params = self.parameters
        if not isinstance(params, bytes):
            params = str_to_bytes(params)
        if len(params) < 2:
            raise S7RequestError(ERROR_WRONG_FRAME, "truncated read/write parameters")
        item_count = params[1]
        offset = 2
        items = []
        for _ in range(item_count):
            if offset + 2 > len(params):
                raise S7RequestError(ERROR_WRONG_FRAME, "truncated request item")
            spec = params[offset]
            rest_len = params[offset + 1]
            item_end = offset + 2 + rest_len
            if spec != 0x12 or item_end > len(params):
                raise S7RequestError(ERROR_WRONG_FRAME, "malformed request item")
            body = params[offset + 2 : item_end]
            if len(body) < 10 or body[0] != 0x10:
                raise S7RequestError(
                    ERROR_WRONG_FRAME, "unsupported or malformed addressing mode"
                )
            word_len = body[1]
            count = unpack("!H", body[2:4])[0]
            db_number = unpack("!H", body[4:6])[0]
            area = body[6]
            bit_addr = (body[7] << 16) | (body[8] << 8) | body[9]
            items.append(
                {
                    "word_len": word_len,
                    "count": count,
                    "db_number": db_number,
                    "area": area,
                    "bit_addr": bit_addr,
                    "byte_offset": bit_addr >> 3,
                }
            )
            offset = item_end
        return items

    def _parse_write_data_items(self, item_count):
        """Parse write request data items; lengths are even-padded between items."""
        raw = self.data
        if not isinstance(raw, bytes):
            raw = str_to_bytes(raw)
        offset = 0
        payloads = []
        for i in range(item_count):
            if offset + 4 > len(raw):
                raise S7RequestError(ERROR_WRONG_FRAME, "truncated write data item")
            # return_code (ignored on request), transport_size, length
            transport = raw[offset + 1]
            length_field = unpack("!H", raw[offset + 2 : offset + 4])[0]
            if transport in _BIT_LENGTH_TRANSPORTS:
                byte_len = (length_field + 7) // 8
            else:
                byte_len = length_field
            data_start = offset + 4
            data_end = data_start + byte_len
            if data_end > len(raw):
                raise S7RequestError(ERROR_WRONG_FRAME, "truncated write data payload")
            payloads.append(raw[data_start:data_end])
            offset = data_end
            # Pad to even boundary when another item follows
            if i < item_count - 1 and (byte_len % 2) == 1:
                offset += 1
        return payloads

    def _log_var_event(self, event_type, item, length, success):
        if self._session is None:
            return
        self._session.log_event(
            event_type=event_type,
            area=item["area"],
            db=item["db_number"],
            offset=item["byte_offset"],
            length=length,
            success=success,
        )

    def _read_item(self, item):
        """Return the reply chunk of one Read VAR item."""
        offset, byte_len, transport = _item_layout(item)
        try:
            raw = S7.memory_map.read(item["area"], item["db_number"], offset, byte_len)
        except S7AreaError:
            raise _ItemError(S7_ITEM_NOT_AVAILABLE)
        except S7AddressError:
            raise _ItemError(S7_ITEM_ADDRESS_ERROR)
        length = byte_len
        if transport == _TRANSPORT_BIT:
            raw = bytes([raw[0] >> (item["bit_addr"] & 7) & 1])
        elif transport in _BIT_LENGTH_TRANSPORTS:
            length = byte_len * 8
        return pack("!BBH", S7_ITEM_OK, transport, length) + raw

    def request_read_var(self):
        """Handle Read VAR (0x04); returns Ack-Data parameters and data."""
        items = self._parse_request_items()
        response_data = b""
        for item in items:
            # Even padding between data items
            response_data += bytes(len(response_data) % 2)
            try:
                chunk = self._read_item(item)
                self._log_var_event("READ_VAR", item, len(chunk) - 4, True)
            except _ItemError as error:
                chunk = pack("!BBH", error.return_code, 0, 0)
                self._log_var_event("READ_VAR", item, item["count"], False)
            response_data += chunk
            # 12 byte header, 2 byte parameters. UNVERIFIED: the error code a
            # real CPU sends; Snap7 expects this one.
            if 14 + len(response_data) > self._connection.pdu_size:
                raise S7RequestError(ERROR_WRONG_FRAME, "reply exceeds the PDU size")
        return pack("!BB", 0x04, len(items)), response_data

    def _write_item(self, item, payload):
        offset, byte_len, transport = _item_layout(item)
        if item["area"] in (AREA_C, AREA_T):
            raise _ItemError(S7_ITEM_ACCESS_DENIED)
        if len(payload) != byte_len:
            raise _ItemError(S7_ITEM_SIZE_ERROR)
        address = (item["area"], item["db_number"], offset)
        try:
            if transport == _TRANSPORT_BIT:
                S7.memory_map.write_bit(*address, item["bit_addr"] & 7, payload[0] & 1)
            else:
                S7.memory_map.write(*address, payload)
        except S7AreaError:
            raise _ItemError(S7_ITEM_NOT_AVAILABLE)
        except S7AddressError:
            raise _ItemError(S7_ITEM_ADDRESS_ERROR)

    def request_write_var(self):
        """Handle Write VAR (0x05); returns Ack-Data parameters and per-item status."""
        items = self._parse_request_items()
        payloads = self._parse_write_data_items(len(items))
        status = b""
        for item, payload in zip(items, payloads):
            return_code = S7_ITEM_OK
            try:
                self._write_item(item, payload)
            except _ItemError as error:
                return_code = error.return_code
            status += bytes([return_code])
            self._log_var_event(
                "WRITE_VAR", item, len(payload), return_code == S7_ITEM_OK
            )
        return pack("!BB", 0x05, len(items)), status

    def pack(self):
        if self.pdu_type not in self.pdu_mapping:
            raise AssembleException("s7comm", "invalid or unsupported pdu type")
        elif self.pdu_type in (2, 3):
            # type 2 and 3 feature an additional RESULT INFORMATION header
            return (
                pack(
                    "!BBHHHHH",
                    self.magic,
                    self.pdu_type,
                    self.reserved,
                    self.request_id,
                    self.param_length,
                    self.data_length,
                    self.result_info,
                )
                + str_to_bytes(self.parameters)
                + str_to_bytes(self.data)
            )
        else:
            return (
                pack(
                    "!BBHHHH",
                    self.magic,
                    self.pdu_type,
                    self.reserved,
                    self.request_id,
                    self.param_length,
                    self.data_length,
                )
                + str_to_bytes(self.parameters)
                + str_to_bytes(self.data)
            )

    def parse(self, packet):
        # dissect fixed header
        try:
            fixed_header = unpack("!BBHHHH", packet[:10])
        except struct.error:
            raise ParseException("s7comm", "malformed fixed packet header structure")

        self.magic = int(fixed_header[0])

        if self.magic != 0x32:
            raise ParseException(
                "s7comm",
                "bad magic number, expected 0x32 but got {0}.".format(self.magic),
            )

        self.pdu_type = fixed_header[1]
        self.reserved = fixed_header[2]
        self.request_id = fixed_header[3]
        self.param_length = fixed_header[4]
        self.data_length = fixed_header[5]

        # dissect variable header

        if self.pdu_type in (2, 3):
            # type 2 and 3 feature an additional RESULT INFORMATION header
            if len(packet) < 12:
                raise ParseException(
                    "s7comm", "malformed fixed packet header structure"
                )
            self.result_info = unpack("!H", packet[10:12])[0]
            header_offset = 2
        else:
            header_offset = 0

        self.parameters = packet[
            10 + header_offset : 10 + header_offset + self.param_length
        ]
        self.data = packet[
            10
            + header_offset
            + self.param_length : 10
            + header_offset
            + self.param_length
            + self.data_length
        ]

        self.truncated = (
            len(packet) < 10 + header_offset + self.param_length + self.data_length
        )
        self.param = self.parameters[0] if self.parameters else None

        return self

    # SSL/SZL System Status List/Systemzustandsliste
    def plc_stop_signal(self, current_client):
        logger.info("Stop signal received from %s", current_client)
        # Only the emulated CPU stops; a stop probe must not take the
        # honeypot down.
        self._connection.cpu.stop()
        if self._session is not None:
            self._session.log_event(event_type="PLC_STOP")
        return b"\x29", b""

    def plc_control(self):
        """PI-Service (0x28): CPU start, memory and block services."""
        service, argument = self._parse_pi_service()
        self.decoded.update(
            pi_service=service.decode("ascii", "replace"),
            pi_argument=argument.decode("ascii", "replace"),
        )
        if service == _CPU_CONTROL_OBJECT:
            self._connection.cpu.start()
            if self._session is not None:
                self._session.log_event(event_type="PLC_START")
            return b"\x28", b""
        if service in _BLOCK_PI_SERVICES:
            self._block_pi_service(service, argument)
            return b"\x28", b""
        if service in _ACKNOWLEDGED_PI_SERVICES:
            return b"\x28", b""
        return self.request_not_implemented()

    def _block_pi_service(self, service, argument):
        """Argument: number of blocks, a zero byte, the 8-byte block names."""
        names = [argument[i : i + 8] for i in range(2, len(argument), 8)]
        if argument[:2] != bytes([len(names) & 0xFF, 0]) or not names:
            raise S7RequestError(ERROR_WRONG_FRAME, "malformed block list")
        for name in names:
            block_type, number, _ = self._find_block(name)
            if service == b"_DELE":
                self._connection.cpu.blocks.delete(block_type, number)

    def _parse_pi_service(self):
        """Return (service name, argument) of a PI-Service request.

        Layout: function code, 7 bytes, argument length (WORD), argument,
        name length (BYTE), name.
        """
        params = self.parameters
        if len(params) >= 10:
            name_at = 10 + unpack("!H", params[8:10])[0]
            name = params[name_at + 1 :]
            if name and len(name) == params[name_at]:
                return name, params[10:name_at]
        # Start with the mode as a string in the data section
        if _CPU_CONTROL_OBJECT in _length_prefixed_strings(params):
            for mode in _length_prefixed_strings(self.data):
                if mode in _CPU_START_MODES:
                    return _CPU_CONTROL_OBJECT, mode
        raise S7RequestError(ERROR_WRONG_FRAME, "malformed PI-Service request")

    def request_diagnostics(self):
        """Read SZL: dispatch on the SZL-ID, or refuse it."""
        # Return code, transport size, length; then SZL-ID and index. A missing
        # index reads as 0.
        if len(self.data) < 4:
            raise S7RequestError(ERROR_WRONG_FRAME, "malformed SSL/SZL data structure")
        item = self.data[4 : 4 + unpack("!H", self.data[2:4])[0]]
        if len(item) < 2:
            raise S7RequestError(ERROR_WRONG_FRAME, "SSL/SZL request without an ID")
        data_ssl_id = unpack("!H", item[:2])[0]
        data_ssl_index = unpack("!H", item[2:4])[0] if len(item) >= 4 else 0
        self.decoded.update(szl_id=data_ssl_id, szl_index=data_ssl_index)

        handler = getattr(self, "request_ssl_{0}".format(data_ssl_id), None)
        if handler is None:
            raise S7RequestError(ERROR_SZL_ID, "unknown SSL/SZL ID")
        _, params, data = handler(data_ssl_index)
        return params, data

    # W#16#xy11 - module identification
    def _module_identification_record(self, data_ssl_index):
        """Build one 28-byte SZL 0xxy11 record, or None for unsupported indexes.

        Record layout: Index (WORD), MLFB (20 chars, blank padded),
        BGTyp (WORD), Ausbg1 (WORD), Ausbg2 (WORD). Records 1 and 6 carry
        an order number and two hardware version words; records 7 (firmware)
        and 0x81 (boot loader) carry a letter plus binary major/minor/patch.
        Layout and values follow a capture of a CPU 315-2 PN/DP.
        """
        current_ssl = S7.ssl_lists.get("W#16#xy11", {})
        versions = S7.ssl_versions.get("W#16#xy11", {})
        item_id = "W#16#{0:04X}".format(data_ssl_index)

        if data_ssl_index in (1, 6):
            # 1: module identification, 6: basic hardware identification
            mlfb = self._databus_text(current_ssl.get(item_id))
            hw_major, hw_minor = _parse_hardware_version(
                self._databus_text(versions.get(item_id))
            )
            return pack(
                "!H20sHHH",
                data_ssl_index,
                _blank_padded(mlfb, 20),
                _CPU_MODULE_TYPE_CLASS,  # BGTyp
                hw_major,  # Ausbg1
                hw_minor,  # Ausbg2
            )
        if data_ssl_index == 7 or (data_ssl_index == 0x81 and item_id in current_ssl):
            # 7: basic firmware, 0x81: boot loader; version in Ausbg1/2
            if data_ssl_index == 7:
                name, module_class, default_prefix = b"", _CPU_MODULE_TYPE_CLASS, "V"
            else:
                name, module_class, default_prefix = b"Boot Loader", 0x0000, "A"
            prefix, major, minor, patch = _parse_firmware_version(
                self._databus_text(current_ssl.get(item_id)), default_prefix
            )
            return pack(
                "!H20sHBBBB",
                data_ssl_index,
                _blank_padded(name, 20),
                module_class,  # BGTyp
                prefix,
                major,
                minor,
                patch,
            )
        return None

    def _databus_text(self, key):
        """Databus value as ASCII bytes, b"" when the key is missing.

        Non-ASCII characters are replaced with "?" rather than raising, so a
        template value can never drop the connection. DataBus.get_value
        signals a missing key with an assert, which ``python -O`` strips, so
        KeyError is caught as well.
        """
        if not key:
            return b""
        try:
            value = self.data_bus.get_value(key)
        except AssertionError, KeyError:
            logger.warning("S7 SZL databus key %r is missing", key)
            return b""
        if isinstance(value, bytes):
            return value
        return str(value).encode("ascii", "replace")

    def _module_identification_response(self, szl_id, data_ssl_index, indexes):
        records = b""
        for index in indexes:
            record = self._module_identification_record(index)
            if record is not None:
                records += record
        if not records:
            raise S7RequestError(ERROR_SZL_INDEX, "unknown SSL/SZL index")
        ssl_resp_data = (
            pack(
                "!HHHH",
                szl_id,  # SZL-ID as requested
                data_ssl_index,  # Index as requested
                28,  # LENTHDR: bytes per record
                len(records) // 28,  # N_DR: number of records
            )
            + records
        )
        ssl_resp_head = pack(
            "!BBH",
            0xFF,  # Data Error Code. 0xFF = OK
            0x09,  # Transport size. 0x09 = octet string
            len(ssl_resp_data),
        )
        return ssl_resp_head + ssl_resp_data

    # W#16#0011 - all module identification records (index is ignored)
    def request_ssl_17(self, data_ssl_index):
        data = self._module_identification_response(
            0x0011, data_ssl_index, _MODULE_IDENTIFICATION_INDEXES
        )
        return "Module identification", _szl_response_params(), data

    # W#16#0111 - a single module identification record selected by index
    def request_ssl_273(self, data_ssl_index):
        data = self._module_identification_response(
            0x0111, data_ssl_index, (data_ssl_index,)
        )
        return "Module identification", _szl_response_params(), data

    @staticmethod
    def _szl_records_response(szl_id, data_ssl_index, records):
        """Read SZL reply from equally long records."""
        body = pack("!HHHH", szl_id, data_ssl_index, len(records[0]), len(records))
        body += b"".join(records)
        head = pack("!BBH", S7_ITEM_OK, 0x09, len(body))
        return "", _szl_response_params(), head + body

    def _protection_response(self, szl_id, data_ssl_index):
        if data_ssl_index != 4:
            raise S7RequestError(ERROR_SZL_INDEX, "unknown SSL/SZL index")
        record = self._connection.cpu.protection_record()
        return self._szl_records_response(szl_id, data_ssl_index, [record])

    # W#16#0132 - communication status; only the protection record
    def request_ssl_306(self, data_ssl_index):
        return self._protection_response(0x0132, data_ssl_index)

    # W#16#0232 - CPU protection level
    def request_ssl_562(self, data_ssl_index):
        return self._protection_response(0x0232, data_ssl_index)

    # W#16#0424 - current operating mode
    def request_ssl_1060(self, data_ssl_index):
        return self._szl_records_response(
            0x0424, data_ssl_index, [self._connection.cpu.mode_record()]
        )

    # W#16#0019 - status of all LEDs
    def request_ssl_25(self, data_ssl_index):
        return self._szl_records_response(
            0x0019, data_ssl_index, self._connection.cpu.led_records()
        )

    # W#16#0074 - status of all LEDs
    def request_ssl_116(self, data_ssl_index):
        return self._szl_records_response(
            0x0074, data_ssl_index, self._connection.cpu.led_records()
        )

    # W#16#00A0 - diagnostic buffer
    def request_ssl_160(self, data_ssl_index):
        return self._szl_records_response(
            0x00A0, data_ssl_index, self._connection.cpu.diagnostic_records()
        )

    # W#16#011C
    def request_ssl_28(self, data_ssl_index):
        # just for convenience
        current_ssl = S7.ssl_lists.get("W#16#xy1C", {})
        # initiate header for mass component block
        ssl_resp_data = pack(
            "!HHHH",
            28,  # 1  WORD   ( ID )
            data_ssl_index,  # 1  WORD   ( Index )
            34,  # 1  WORD   ( Length of payload after element count )
            0x08,
        )  # 1  WORD   ( 2 elements follow )

        # craft module data 0x0001 - automation system name
        ssl_resp_data += pack(
            "!H24s8s",
            0x01,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#0001")),  # TODO: PADDING
            # 'System Name             ', # 12 WORDS  ( Name of automation system, padded with (0x00) )
            str_to_bytes(""),
        )  # 4  WORDS  ( RESERVED )

        # craft module data 0x0002 - component name
        ssl_resp_data += pack(
            "!H24s8s",
            0x02,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#0002")),
            # 12 WORDS  ( Name of component, padded with (0x00) )
            str_to_bytes(""),
        )  # 4  WORDS  ( RESERVED )

        # craft module data 0x0003 - plant identification
        ssl_resp_data += pack(
            "!H32s",
            0x03,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#0003")),
        )
        # 16 WORDS  ( Name of plant, padded with (0x00) )

        # craft module data 0x0004 - copyright
        ssl_resp_data += pack(
            "!H26s6s",
            0x04,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#0004")),  # 13 WORDS  ( CONSTANT )
            str_to_bytes(""),
        )  # 3  WORDS  ( RESERVED )

        # craft module data 0x0005 - module serial number
        ssl_resp_data += pack(
            "!H24s8s",
            0x05,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#0005")),
            # 12 WORDS  ( Unique Serial Number )
            str_to_bytes(""),
        )  # 4  WORDS  ( RESERVED )

        # craft module data 0x0007 - module type name
        ssl_resp_data += pack(
            "!H32s",
            0x07,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#0007")),
        )
        # 16 WORDS  ( CPU type name, padded wit (0x00) )

        # craft module data 0x000a - OEM ID of module
        ssl_resp_data += pack(
            "!H20s6s2s4s",
            0x0A,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#000A")),
            # 10 WORDS  ( OEM-Copyright Text, padded with (0x00) )
            str_to_bytes(
                ""
            ),  # 3  WORDS  ( OEM Copyright Text padding to 26 characters )
            str_to_bytes(""),  # 1  WORD   ( OEM ID provided by Siemens )
            str_to_bytes(""),
        )  # 2  WORDS  ( OEM user defined ID )

        # craft module data 0x000b - location
        ssl_resp_data += pack(
            "!H32s",
            0x0B,  # 1  WORD   ( Data Index )
            self._databus_text(current_ssl.get("W#16#000B")),
        )
        # 16 WORDS  ( Location String, padded with (0x00) )

        # craft leading response header
        ssl_resp_head = pack(
            "!BBH",
            0xFF,  # 1  BYTE   ( Data Error Code. 0xFF = OK )
            0x09,  # 1  BYTE   ( Data Type. 0x09 = Char/String )
            len(ssl_resp_data),
        )  # 1  WORD   ( Length of following data )

        ssl_resp_packet = ssl_resp_head + ssl_resp_data
        ssl_resp_params = _szl_response_params()

        return "", ssl_resp_params, ssl_resp_packet
