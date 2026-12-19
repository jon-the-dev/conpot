Modbus
======

The default and ``plc_modbus`` templates listen on TCP **5020**. Configuration
lives in ``modbus.toml``; process values live on the databus (see
:doc:`../concepts/databus`).

Template configuration
----------------------

The ``[modbus.device_info]`` table defines the device info returned to a
Modbus 43 function call.

Each ``[[modbus.slaves]]`` table defines an **internal** Modbus slave. Each
slave is a databus-backed memory map addressed by its ``id`` (Modbus unit id).
Conpot never forwards requests to an external PLC; every unit id you configure
is served from the template.

``mode`` selects addressing semantics:

* ``tcp`` — any configured unit id (including ``255``, the usual Modbus/TCP
  “this device” address) is served from the matching internal slave.
* ``serial`` — unit id ``0`` is treated as a serial-line broadcast (no
  response); ids ``1``–``247`` address internal slaves.

In both modes a request for a unit id that isn't configured gets exception
``0x0B`` (gateway target device failed to respond).

A binary output block has the type ``COILS``, binary input blocks
``DISCRETE_INPUTS``. ``ANALOG_INPUTS`` and ``HOLDING_REGISTERS`` hold 16-bit
register values. You define the starting address and size.

The block ``name`` field is the **databus key**. Payload lives in
``template.toml``, not inline in ``modbus.toml``.
``content`` is documentation only; the Python handler never reads it.

.. code-block:: toml

    [[modbus.slaves]]
    id = 1
    blocks = [
      { name = "memoryModbusSlave1BlockA", type = "COILS", starting_address = 1, size = 8, content = "memoryModbusSlave1BlockA" },
    ]

Initialize that key as a list on the databus (evaluated once at startup):

.. code-block:: toml

    [core.databus.key_value_mappings]
    memoryModbusSlave1BlockA = { value = "[0 for b in range(0,8)]" }

The ``plc_modbus`` profile wires those lists to a scan cycle so coil writes
produce changing discrete inputs, holding registers, and analog inputs.
See :doc:`../usage/plc_emulator` for how the emulator works, how to configure
it, and how to test it. The default template still uses static
(randomized-once) lists and is unchanged.

``HOLDING_REGISTERS`` are writable working registers. In ``plc_modbus``,
holding register 0 is incremented by the native engine while the plant is
running.

Example with several internal slaves (each ``id`` is a distinct unit id):

.. code-block:: toml

    [modbus]
    mode = "tcp"

    [[modbus.slaves]]
    id = 1
    blocks = [] # coils / registers for unit id 1

    [[modbus.slaves]]
    id = 2
    blocks = [] # independent memory map for unit id 2

    [[modbus.slaves]]
    id = 255
    blocks = [] # conventional Modbus/TCP "this device" unit id

Function codes
--------------

Conpot answers functions 1 to 6, 8, 15, 16, 17, 22, 23 and 43. UMAS (90) is
optional, see below. Everything else gets an illegal-function exception.

Report Server ID (17) returns the server id, the run status and any additional
data. The id defaults to the unit id and the additional data to nothing. Set
both as hexadecimal strings, under ``[modbus.device_info]`` for all units or in a
``[[modbus.slaves]]`` table for one:

.. code-block:: toml

    [modbus.device_info]
    ReportSlaveId = "09"
    ReportSlaveIdAdditionalData = "4d333430"

Mask Write Register (22) and Read/Write Multiple Registers (23) work on
``HOLDING_REGISTERS`` blocks. Function 23 writes before it reads, and writes
nothing if either address range is invalid.

Diagnostics (8) supports these sub-functions:

* ``0`` echoes the query data.
* ``1`` (restart communications) clears the unit's counters. Nothing is
  restarted and the connection stays open.
* ``4`` (force listen only) silences the unit, but only on the connection that
  asked for it. The unit ignores everything on that connection, without a reply,
  until sub-function ``1`` arrives. Other connections are not affected. A real
  device would stay silent for every client.
* ``10`` clears the counters and ``20`` clears the overrun counter.
* ``11`` to ``18`` return the counters. They are kept per unit, shared by all
  clients, and include the request that reads them. The CRC error, NAK, busy and
  overrun counters are always zero.

Sub-functions ``2`` and ``3`` return an illegal-function exception. The Modbus
specification defines function 8 for serial lines only; Conpot answers it in
both modes.

Log events for functions 8, 22 and 23 carry the decoded fields, for example
``sub_function`` or ``write_values``. ``listen_only`` is set on requests that got
no reply because of sub-function ``4``.

SunSpec inverter
----------------

The ``sunspec_inverter`` template is a three-phase PV inverter that SunSpec clients discover on unit id 1 at wire
address 40000 (register 40001): the ``SunS`` marker, common model 1, inverter model 103 and the end model, laid out as
in the `published model definitions <https://github.com/sunspec/models>`_.

``conpot.emulators.sunspec.ThreePhaseInverter`` computes the registers on each read. Power follows a half sine from
6:00 to 18:00 in the host's time zone, current, voltage and DC values agree with it, and lifetime energy counts from
the commissioning date, so it survives a restart. At night the state is ``SLEEPING``.

The identity is an obvious example. Set your own manufacturer, model, version and serial number in ``template.toml``,
and the matching ``[modbus.device_info]`` in ``modbus.toml``.

Writes are acknowledged and logged but change nothing, because every point served is a measurement. How a given real
inverter answers a write to these read-only registers is unverified.

Schneider UMAS (function 90)
----------------------------

Optional Schneider UMAS is controlled by ``umas_enabled`` in ``modbus.toml``:

.. code-block:: toml

    [modbus]
    umas_enabled = true
    umas_cpu_state_key = "plc_cpu_running"

When enabled, UMAS start (``0x40``) and stop (``0x41``) return status ``0xFE``
and log ``UMAS_START`` / ``UMAS_STOP``. Other UMAS codes return ``0xFD``.
Leave it off on Siemens-flavored profiles. ``plc_modbus`` turns it on and sets
``device_info`` to a Modicon identity.

``umas_cpu_state_key`` is optional. When set, it must name an existing databus
value backed directly by a non-empty list; callable and emulator-backed values
are rejected because replacing them would detach their lifecycle. Element zero
is ``1`` for RUN and ``0`` for STOP. Set it to the same key as
``PlcScanCycle.cpu_state_key`` to couple UMAS to the process scan. A missing or
malformed configured value fails protocol startup rather than serving a
fingerprintable half-configured device.

The default Modbus profile stays Siemens-flavored and rejects function 90 with
an illegal-function exception. The listening process itself is **never**
stopped.

Automated tests::

    uv run pytest \
      conpot/tests/test_modbus_server.py::TestModbusUmas \
      conpot/tests/test_modbus_server.py::TestModbusServer::test_umas_disabled_is_illegal_function \
      -q

Manual test: start the Schneider-flavored profile (unit ID **1**)::

    uv run conpot --template plc_modbus -f

In another terminal::

    uv run python

.. code-block:: python

    import socket
    import struct

    def exchange(pdu, host="127.0.0.1", port=5020, unit=1):
        header = struct.pack(">HHHB", 0, 0, len(pdu) + 1, unit)
        with socket.create_connection((host, port), timeout=2) as s:
            s.sendall(header + pdu)
            return s.recv(1024)

    # stop: function 0x5A, session 0x01, UMAS 0x41
    print(exchange(b"\x5a\x01\x41\xff\x00").hex())
    # expect ... 5a01fe  (status 0xFE)

    # start: UMAS 0x40
    print(exchange(b"\x5a\x00\x40").hex())
    # expect ... 5a00fe

    # other UMAS code → status 0xFD
    print(exchange(b"\x5a\x00\x02").hex())
    # expect ... 5a00fd

Conpot logs should include ``UMAS_STOP`` / ``UMAS_START``. Against the
``default`` template the same stop frame returns exception ``DA 01``
(illegal function).

To enable UMAS on a custom Modbus template, set a Schneider-style
``device_info`` and add:

.. code-block:: toml

    [modbus]
    umas_enabled = true

Add ``umas_cpu_state_key`` as shown above when UMAS should also control a PLC
scan cycle.

Related probes on S7comm and EtherNet/IP: :doc:`../usage/stop_restart`.
