S7comm
======

The default template listens for S7comm on TCP **10201**.

CPU stop and start
------------------

Conpot answers S7comm job ``0x29`` (stop) and ``0x28`` (start) with a
protocol-correct Ack-Data reply and logs ``PLC_STOP`` / ``PLC_START``. The
listening process itself is **never** stopped; only the emulated CPU flag
flips. It belongs to the server instance, so all clients of that server see it,
and it returns to RUN when Conpot restarts.

The state shows in the status SZLs: ``0x0424`` (operating mode), ``0x0019`` and
``0x0074`` (RUN and STOP LEDs) and ``0x00A0`` (the last 10 diagnostic buffer
entries). Their layout follows a capture of a CPU 315-2 PN/DP. **Unverified**:
event ID ``0x5144`` in ``0x0424`` while in STOP, and the buffer entries of a cold
start, which is recorded like a warm restart.

The other PI services sent with job ``0x28`` (``_GARB`` compress, ``_MODU`` copy
RAM to ROM, ``_INSE`` activate block, ``_DELE`` delete block) are acknowledged
and logged as ``pi_service`` and ``pi_argument``. ``_DELE`` removes the block;
both block services refuse blocks that do not exist.

Automated tests::

    uv run pytest \
      conpot/tests/test_s7_server.py::TestS7Server::test_plc_stop_is_ack_data \
      conpot/tests/test_s7_server.py::TestS7Server::test_plc_start_is_ack_data \
      -q

Manual test: start the default profile::

    uv run conpot --template default -f

In another terminal, use the in-tree helper (same client as the tests)::

    uv run python

.. code-block:: python

    from conpot.tests.helpers import s7comm_client

    host, port = "127.0.0.1", 10201
    con = s7comm_client.s7(host, port, src_tsap=0x100, dst_tsap=0x102)
    con.Connect()

    stop = con.plc_stop_function()
    print("stop pdu_type", stop.type, "error", stop.error, "params", stop.parameters.hex())
    # expect pdu_type 3 (Ack-Data), error 0, params 29

    start = con.plc_start_function(b"WARM_START")
    print("start pdu_type", start.type, "error", start.error, "params", start.parameters.hex())
    # expect pdu_type 3, error 0, params 28

    con.s.close()

Logs should show ``PLC_STOP`` then ``PLC_START``.

Module identification (SZL)
---------------------------

Conpot answers the Read SZL requests that scanners such as nmap's
``s7-info`` and plcscan use for device identification:

* ``0x0011`` returns all module identification records (module, basic
  hardware, basic firmware, boot loader), whatever index is requested.
* ``0x0111`` returns the single record selected by the index (1, 6, 7 or
  0x81).
* ``0x001C`` returns the component identification records.

The values come from the databus keys named in ``s7comm.toml`` under
``W#16#xy11`` and ``W#16#xy1C``. For ``W#16#xy11``:

* ``W#16#0001`` and ``W#16#0006`` hold an order number (MLFB, up to 20
  characters, e.g. ``6ES7 315-2EH14-0AB0``). An optional ``version`` key
  names a databus value with the two hardware version words, e.g. ``3.1``.
* ``W#16#0007`` holds the firmware version, e.g. ``V3.2.8``.
* ``W#16#0081`` holds the boot loader version, e.g. ``A32.9.9``. Leave the
  item out to omit the record.

Versions are sent as the letter followed by binary major, minor and patch
numbers. With a real CPU's values, the reply matches a CPU 315-2 PN/DP
byte for byte (see ``test_szl_0011_matches_real_cpu_315_2_pn_dp``).

Check a running instance with::

    nmap -Pn -p 102 --script s7-info <host>

Protection level and password
-----------------------------

An optional table in ``s7comm.toml`` protects the emulated CPU::

    [s7comm.protection]
    level = 3
    password = "secret"

Level 1 (the default) allows everything. Level 2 refuses writes, downloads, PI
services and CPU stop, level 3 also refuses reads and uploads, all with error
``0xD241`` until the connection sends the password. That variable access is
refused like block access and CPU control is **unverified**. The password has at
most 8 ASCII characters; use a made-up one.

Every password a client sends is decoded and logged as ``S7_PASSWORD`` with
``password`` and ``success``. A wrong one gets ``0xD602``, and ``0xD605`` if no
password is configured (codes by their Siemens text, **unverified**). The level
shows in SZL ``0x0132`` and ``0x0232``, index 4.

Program blocks
--------------

Clients can list blocks, read block info, and upload, download and delete
blocks. ``[[s7comm.blocks]]`` entries in ``s7comm.toml`` seed the CPU; ``data``
is the MC7 code or DB content in hex, ``size`` makes that many zero bytes::

    [[s7comm.blocks]]
    type = "OB"
    number = 1
    data = "6500"
    name = "MAIN"

A downloaded block is kept as opaque bytes. It is never executed or parsed, and
its announced name and length are the only things checked. Each one is logged as
``S7_BLOCK_DOWNLOAD`` with ``block``, ``size``, ``sha256`` and ``stored``, and
written to ``data_fs`` under its SHA-256. The same content is stored once. Later
uploads return it until Conpot restarts; the last 64 downloaded blocks are kept
in memory.

These keys limit what clients can store. A download over a limit is refused
before any block data is sent:

* ``data_fs_subdir``: directory in ``data_fs`` (``s7comm``)
* ``max_upload_size``: largest block in bytes (131072)
* ``max_total_upload_size``, ``max_upload_files``: total, including earlier runs
* ``max_source_upload_size``: bytes per source address in one run (4194304)

The message layouts follow captures of S7-300 CPUs, as do the codes ``0xD209``
(block info of a missing DB) and ``0xD20C`` (upload of a missing OB).
**Unverified**: the other error codes, and the empty interface section and zero
checksum of template blocks. Uploading a DB returns its block contents, not the
memory area that variable reads use.

Refused requests
----------------

A request Conpot does not support is answered with an S7 error and the session
stays open. Jobs get an Ack (PDU type 2) with the code in the header; userdata
requests get it in the response parameters.

* ``0x8104``: function, function group or subfunction not implemented
* ``0x8500``: malformed request
* ``0xD401`` / ``0xD402``: unknown SZL ID / unknown SZL index

``0xD402`` is taken from a capture of a CPU 315-2 PN/DP. The other codes carry
the matching Siemens text, but which code a real CPU picks is **unverified**.

Each request is logged once with its raw bytes (hex, first 1024 bytes of the
frame) and decoded fields: ``pdu_type`` and ``function``, or ``group``,
``subfunction``, ``szl_id`` and ``szl_index``. Refused requests add ``error``
and ``error_code``.

Connection
----------

``tsaps`` in ``s7comm.toml`` lists the called TSAPs that answer. The high byte is
the connection type (1 PG, 2 OP, 3 S7 basic), the low byte is rack * 32 + slot.
The default template answers for rack 0, slot 2. Any other TSAP gets a COTP
Disconnect Request and the connection closes (**unverified** against a real
CPU). Leave ``tsaps`` out to accept every TSAP.

The Connection Confirm names a source reference of its own for each connection
and confirms the TPDU size the client offered, at most 1024 bytes. Offers below
128 bytes, or that are not one byte long, are confirmed without a size. The
layout follows captures of S7-300 and S7-1500 CPUs. **Unverified** against a
real CPU: the handling of offers above 1024 or below 128 bytes.

The PDU size is capped at ``max_pdu_size`` (240 to 960, default 240 as granted by
S7-300 CPUs). Variable reads that do not fit are refused with ``0x8500``. Longer
userdata replies, such as SZL ``0x001C``, are sent in fragments that the client
asks for one by one, split at the same length as on a CPU 315-2 PN/DP.
A PDU also has to fit the confirmed TPDU size less its 3 byte header, so a
client offering 512 bytes is granted at most 509.

S7 packets split over COTP fragments are reassembled, up to 8192 bytes. A frame
must arrive completely within 5 seconds of its first byte.

Memory areas
------------

Besides ``DB``, ``M``, ``I`` and ``Q``, the area types ``P`` (peripherals), ``L``
(local data), ``V`` (S7-200 variable memory), ``T`` (timers) and ``C`` (counters)
can be declared. Timers and counters take 2 bytes each. Reads of instance DBs
(area 0x85) use the ``DB`` areas. Writes to timers and counters are refused with
item code ``0x03``, as a CPU 315-2 PN/DP does.

S7 memory areas are declared under ``<memory_areas>`` in ``s7comm.xml`` and
backed by the databus (:doc:`../concepts/databus`). Related stop/restart
probes on Modbus and EtherNet/IP: :doc:`../usage/stop_restart`.
