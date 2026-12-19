DNP3
====

The ``dnp3`` template listens for DNP3/TCP (IEEE 1815) on port **20000**.
Conpot acts as an outstation: it accepts connections, answers link-layer
frames, and serves application requests from a shared point database via
`dnp3py <https://pypi.org/project/dnp3py/>`_. Configuration lives in
``conpot/templates/dnp3/dnp3.toml``.

Start the server
----------------

DNP3-only profile (recommended for manual probes)::

    uv run conpot --template dnp3 -f

You should see DNP3 started on ``0.0.0.0:20000``. Port 20000 does not
require root.

Template configuration
----------------------

``dnp3.toml`` is validated by the ``dnp3`` schema in
``conpot/protocols/schemas.py``. Important keys:

.. list-table::
   :header-rows: 1
   :widths: 28 12 60

   * - Key
     - Default
     - Meaning
   * - ``enabled`` / ``host`` / ``port``
     - —
     - Bind address (shipped: ``0.0.0.0:20000``)
   * - ``timeout``
     - ``5``
     - Idle read timeout in seconds (scanners that RST or hang)
   * - ``outstation_address``
     - ``1``
     - Link-layer destination address this outstation answers
   * - ``master_address``
     - ``0``
     - Expected master address; ``0`` means learn from the first frame
   * - ``unsolicited_enabled``
     - ``false``
     - Whether unsolicited responses are enabled in the outstation config
   * - ``binary_inputs`` / ``analog_inputs``
     - —
     - Static point table (``index`` + initial ``value``)
   * - ``binary_outputs`` / ``analog_outputs``
     - —
     - Points a master can control (``index`` + initial ``value``)
   * - ``device_info``
     - —
     - ``vendor_name`` and ``product_code``, served as device attributes

If neither point list is present, the server seeds binary input ``0`` and
analog input ``0`` so integrity polls still return data. Concurrent TCP
clients share one outstation and database (same as a typical RTU).

Shipped point table (``dnp3`` template)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 20 12 16

   * - Type
     - Index
     - Initial value
   * - Binary input
     - 0
     - ``false``
   * - Binary input
     - 1
     - ``true``
   * - Analog input
     - 0
     - ``25``
   * - Analog input
     - 1
     - ``100``
   * - Binary output
     - 0
     - ``false``
   * - Binary output
     - 1
     - ``true``
   * - Analog output
     - 0
     - ``50``

Example excerpt::

    [dnp3]
    enabled = true
    host = "0.0.0.0"
    port = 20000
    timeout = 5
    outstation_address = 1
    master_address = 0
    unsolicited_enabled = false

    [[dnp3.binary_inputs]]
    index = 0
    value = false

    [[dnp3.analog_inputs]]
    index = 0
    value = 25

Control commands
----------------

``SELECT``, ``OPERATE``, ``DIRECT_OPERATE`` and ``DIRECT_OPERATE_NO_ACK`` work
on the configured outputs, with control relay output blocks (g12v1) and analog
output commands (g41v1 to g41v4).

* Output values are kept in the databus as ``dnp3_binary_output_<index>`` and
  ``dnp3_analog_output_<index>``. All clients see a change in the next poll
  (g10v2 and g40). It lasts until Conpot restarts.
* ``LATCH_ON`` and close pulses turn an output on. ``LATCH_OFF``, trip pulses
  and plain pulses leave it off. A count of 0 succeeds and changes nothing.
  Other control codes get status 4 (not supported), as do points that aren't
  configured.
* An analog value that isn't finite or doesn't fit a 32-bit float gets status
  12 (out of range).
* At most 16 commands in one request run. The rest get status 8.
* Each client has its own selection. ``OPERATE`` must come from the same
  connection, carry the next sequence number and repeat the selected objects
  byte for byte within 10 seconds. Otherwise it gets status 2 (no select) or
  1 (timeout). opendnp3 applies the same sequence, object and timeout checks.

``COLD_RESTART`` and ``WARM_RESTART`` return a delay of 5000 and 1000 ms and
set the device restart indication. The delays are plausible values, not taken
from a device. Connections stay open and outputs keep their values.

Device attributes
-----------------

Group 0 reads return ``product_code`` as variation 250 and ``vendor_name`` as
variation 252. Variation 254 returns both and 255 lists them. Only attribute
set 0 exists; other attributes get "object unknown".

Session events
--------------

Each TCP client gets an attack session. Typical ``event_type`` values:

* ``NEW_CONNECTION`` / ``CONNECTION_LOST`` — connect and cleanup
* ``LINK`` — reset link, link status, test link (request/response names in the event)
* ``REQUEST`` / ``RESPONSE`` — application function (for example ``READ``) and object groups
* ``COMMAND`` — decoded control commands: point, index, operation, trip/close
  code, count, timing or analog value, and the returned status
* ``MALFORMED`` — bytes that failed link-layer framing

Idle sockets time out after ``timeout`` seconds so banner scans do not leave
sessions hung open.

Automated tests
---------------

::

    uv run pytest conpot/tests/test_dnp3_server.py -q

The suite covers connection logging, an integrity poll against the template
points, control commands, restarts, device attributes, concurrent clients on the
same outstation, and peer RST cleanup.

Manual test: integrity poll
---------------------------

With the ``dnp3`` template running, in another terminal::

    uv run python

.. code-block:: python

    import asyncio
    from dnp3.datalink.builder import build_reset_link_state, build_unconfirmed_user_data
    from dnp3.datalink.parser import FrameParser
    from dnp3.master import Master
    from dnp3.master.handler import ResponseInfo, SOEHandler
    from dnp3.transport.segment import TransportSegment

    MASTER, OUTSTATION = 3, 1


    class Handler(SOEHandler):
        def __init__(self):
            self.binary_inputs = {}
            self.analog_inputs = {}

        def on_binary_input(self, values, info: ResponseInfo) -> None:
            self.binary_inputs.update({v.index: v.value for v in values})

        def on_analog_input(self, values, info: ResponseInfo) -> None:
            self.analog_inputs.update({v.index: v.value for v in values})


    async def poll(host="127.0.0.1", port=20000):
        handler = Handler()
        master = Master(handler=handler)
        reader, writer = await asyncio.open_connection(host, port)
        parser = FrameParser()
        try:
            writer.write(
                build_reset_link_state(
                    destination=OUTSTATION,
                    source=MASTER,
                    dir_from_master=True,
                ).to_bytes()
            )
            await writer.drain()
            assert list(parser.feed(await reader.read(4096)))

            segment = TransportSegment.build(
                fir=True, fin=True, seq=0,
                payload=master.build_integrity_poll().to_bytes(),
            )
            writer.write(
                build_unconfirmed_user_data(
                    destination=OUTSTATION,
                    source=MASTER,
                    dir_from_master=True,
                    user_data=segment.to_bytes(),
                ).to_bytes()
            )
            await writer.drain()
            for frame in parser.feed(await reader.read(4096)):
                if frame.user_data:
                    seg = TransportSegment.from_bytes(frame.user_data)
                    master.process_response(seg.payload)
        finally:
            writer.close()
            await writer.wait_closed()
        return handler


    h = asyncio.run(poll())
    print(h.binary_inputs)   # {0: False, 1: True}
    print(h.analog_inputs)   # {0: 25.0, 1: 100.0}

Logs should include ``NEW_CONNECTION``, ``LINK`` / ``REQUEST``, and
``CONNECTION_LOST`` when the client disconnects.
