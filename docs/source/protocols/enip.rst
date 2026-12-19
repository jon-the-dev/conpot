EtherNet/IP (ENIP)
==================

The default and ``enip`` templates listen for EtherNet/IP encapsulation on TCP
**44818** (UDP when ``mode = "udp"`` in ``enip.toml``). Device identity
and tags come from ``conpot/templates/enip/enip.toml`` (or ``default/enip.toml``).

Start the server
----------------

Dedicated EtherNet/IP profile::

    uv run conpot --template enip -f

Full honeypot (multi-protocol)::

    uv run conpot --template default -f

You should see ENIP started on ``0.0.0.0:44818``. Port 44818 does not
require root.

ENIP only (dev helper; binds **60002** by default)::

    uv run python tools/start_protocol.py enip

Tags and connections
--------------------

Clients reach a template tag through its CIP address (``addr``) or, as on a Logix
controller, through its ``name``. Both use the same stored value, which lasts until
Conpot restarts. ``size`` is the number of elements, not bytes, so a single value
has ``size = 1`` whatever its type, and a larger number makes an array. For a string
it is the capacity in characters. A write never changes the size of a tag.

Supported on top of Get/Set Attribute:

* Forward Open, Large Forward Open and Forward Close for explicit messages
  (transport class 3), with 16 open connections per client
* Read Tag and Write Tag, plain and fragmented, by name or Symbol instance
* the tag list (Get Instance Attribute List on class ``0x6B``)
* Multiple Service Packet with up to 100 services, and Unconnected Send

A Multiple Service Packet inside another one, or an Unconnected Send inside either,
is refused. Not supported: structures, program-scoped tags, Read Modify Write and
cyclic I/O connections. CIP connections don't time out on their own; they end with
the TCP connection.

These replies have not been compared with a real controller:

* the controller name (class ``0x64``) is the template's ``ProductName``; a real
  controller has the project name there
* the symbol address attributes (3 and 5) are zero
* strings are listed as atomic ``SHORT_STRING`` or ``STRING`` tags, while Logix
  strings are structures
* a Multiple Service Packet with a failed service returns status ``0x1E``
* data for an unknown connection gets encapsulation status ``0x0003``

Automated tests
---------------

::

    uv run pytest conpot/tests/ -k enip -q

The suite covers List Services / Identity / Interfaces (TCP and UDP),
Get/Set Attribute Single on tag ``22/1/1``, NOP keepalive, and a
malformed TCP frame.

Logged events
-------------

Each TCP connection (or UDP datagram) starts with ``NEW_CONNECTION`` and ends
with one ``CONNECTION_CLOSED``. Every encapsulation message in between is one
``REQUEST`` event:

* ``request``: ``command``, ``session_handle``, ``length`` and the ``raw`` frame
  as hex. SendRRData and SendUnitData add ``cip`` with the ``service`` code, the
  parsed path (``tag``, ``class``, ``instance``, ``attribute``, ``element``), the
  ``raw_path`` and the request ``data``. Tag writes also have ``data_type``,
  ``elements`` and ``value``. Requests inside an Unconnected Send (``embedded``)
  or a Multiple Service Packet (``services``) are decoded the same way.
* ``response``: ``encapsulation_status``, the ``raw`` reply and, for CIP
  requests, ``cip`` with ``status``, ``extended_status`` and ``data``. Messages
  that get no reply have no ``response``.

Hex fields hold at most the first 1024 bytes. A NOP adds an ``ENIP_NOP`` event.
Bytes that never formed a complete frame are logged with an ``error``.

Manual test: in-tree client
---------------------------

``conpot.tests.helpers.enip_client.EnipClient`` is the same blocking
client the pytest suite uses. With Conpot running on the default port,
in another terminal::

    uv run python

.. code-block:: python

    import struct
    from conpot.tests.helpers.enip_client import EnipClient

    host, port = "127.0.0.1", 44818

    with EnipClient(host, port, timeout=4.0) as client:
        print(client.list_services())
        # Communications

        print(client.list_identity())
        # product_name 1756-L61/B LOGIX5561, vendor_id 1, ...

        data = client.get_attribute_single(22, 1, 1)
        print("SCADA tag", struct.unpack_from("<b", data)[0])
        # 100

        client.set_attribute_single(22, 1, 1, struct.pack("<b", 50))
        data = client.get_attribute_single(22, 1, 1)
        print("after write", struct.unpack_from("<b", data)[0])
        # 50

One-shot List Identity from the shell::

    uv run python -c "
    from conpot.tests.helpers.enip_client import EnipClient
    with EnipClient('127.0.0.1', 44818, timeout=4.0) as c:
        print(c.list_identity())
    "

Against ``tools/start_protocol.py enip``, use port **60002** instead of
44818. For UDP mode, pass ``udp=True`` to ``EnipClient`` (and set the
template ``<mode>`` to ``udp``).

Default tags (``addr`` is class/instance/attribute)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 16 16 16 24

   * - Name
     - Type
     - Addr
     - Initial value
   * - SCADA
     - SINT
     - 22/1/1
     - 100
   * - TEXT
     - SSTRING
     - 22/1/2
     - A
   * - FLOAT
     - REAL
     - 22/1/3
     - 0.1

Manual test: pycomm3
--------------------

With `pycomm3 <https://pypi.org/project/pycomm3/>`_ installed in an environment of
its own:

.. code-block:: python

    from pycomm3 import LogixDriver

    with LogixDriver("127.0.0.1") as plc:
        print(list(plc.tags))       # ['SCADA', 'TEXT', 'FLOAT']
        print(plc.read("SCADA"))    # 100
        plc.write("SCADA", 50)
        print(plc.read("SCADA"))    # 50

Manual test: nmap ``enip-info``
-------------------------------

nmap's ``enip-info`` script sends List Identity and prints vendor,
product name, serial, and revision. Against the default **TCP** listener::

    nmap -Pn -p 44818 --script enip-info 127.0.0.1

Expect something like ``productName: 1756-L61/B LOGIX5561`` and
``vendor: Rockwell Automation/Allen-Bradley (1)``.

If you switch the template to UDP, probe with::

    nmap -Pn -sU -p 44818 --script enip-info 127.0.0.1

Manual test: encapsulation NOP
------------------------------

NOP (encapsulation command ``0x0000``) must produce **no** reply; a later
List Identity on the same TCP socket must still work. Session event:
``ENIP_NOP``. The listening process is never stopped.

Start the default profile, then::

    uv run python

.. code-block:: python

    import socket
    import struct

    host, port = "127.0.0.1", 44818
    nop = struct.pack("<HHII8sI", 0, 0, 0, 0, b"\x00" * 8, 0)
    identity = struct.pack("<HHII8sI", 0x0063, 0, 0, 0, b"\x00" * 8, 0)

    with socket.create_connection((host, port), timeout=2) as s:
        s.sendall(nop)
        s.settimeout(0.5)
        try:
            print("unexpected reply", s.recv(1024).hex())
        except TimeoutError:
            print("NOP: no reply (ok)")
        s.settimeout(2)
        s.sendall(identity)
        reply = s.recv(1024)
        print("list_identity cmd", hex(struct.unpack_from("<H", reply)[0]), "len", len(reply))

Logs should include ``ENIP_NOP``. The same check works over UDP on the
same port when the template's ENIP mode is UDP (the default template
uses TCP). Related stop/restart probes on other protocols:
:doc:`../usage/stop_restart`.
