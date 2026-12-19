ICCP / TASE.2
=============

The ``iccp`` template emulates a **called** Inter-Control Center Communications
Protocol endpoint (IEC 60870-6 TASE.2) over ISO-on-TCP. Conpot accepts inbound
TCP associations on port **102**, completes a minimal MMS Initiate, and answers
Identify / GetNameList / Read against a small template VCC domain.

This is a honeypot subset for scanners and peer probes — not a full bilateral
TASE.2 stack. Block 2 RBE, Blocks 4/5, TLS (3782), and proxying to a live ICCP
peer are out of scope; see GitHub issue `#70`.

Start the server
----------------

ICCP-only profile::

    uv run conpot --template iccp -f

You should see ICCPServer listening on ``0.0.0.0:102``. Do not enable ``iccp``
alongside ``s7comm`` on the same host address if both claim port 102.

Template configuration
----------------------

``iccp.toml`` is validated by the ``iccp`` schema in
``conpot/protocols/schemas.py``. Important keys:

.. list-table::
   :header-rows: 1
   :widths: 28 14 58

   * - Key
     - Default
     - Meaning
   * - ``enabled`` / ``host`` / ``port``
     - —
     - Bind address (shipped: ``0.0.0.0:102``)
   * - ``timeout``
     - ``5``
     - Socket read timeout (seconds); ends idle scanner sessions
   * - ``vendor`` / ``model`` / ``revision``
     - Conpot / ICCP-TASE2 / 1.0
     - MMS Identify-Response strings
   * - ``domain``
     - ``VCC``
     - MMS domain name advertised for GetNameList
   * - ``[[iccp.points]]``
     - sample points
     - Named variables (``name``, ``type``, ``value``)

Point ``type`` may be ``boolean``, ``integer``, ``float``, ``string``,
``bitstring`` (a string of 0s and 1s) or ``timestamp`` (UTC seconds; the start time
of the server when ``value`` is left out).

A ``$`` in a point name builds a structure: ``XCBR1$ST$Pos$stVal`` also creates
``XCBR1``, ``XCBR1$ST`` and ``XCBR1$ST$Pos``, which are listed and can be read.
Members keep the order of the template.

IEC 61850 template
------------------

The ``iec61850`` template uses the same server to show one IED::

    uv run conpot --template iec61850 -f

Its logical device ``BAY1LD0`` has ``LLN0``, ``LPHD1``, a circuit breaker ``XCBR1``
and measurements ``MMXU1``. The identity strings and values are placeholders. Set
the MMS Identify strings, the ``NamPlt`` and ``PhyNam`` attributes and the domain to
match the device you want to show.

The breaker is status-only (``ctlModel`` 0) and has no ``CO`` branch. Writing
``XCBR1$CO$Pos$Oper`` is logged with its values and answered with the access error
object-non-existent. Writing an attribute that exists gets object-access-denied.

Events carry the protocol name ``iccp``; the ``template`` field tells the two apart.

How to probe
------------

Use a stdlib TCP client or any ISO-on-TCP MMS Identify probe against the listen
port (for example ``nmap -p 102 --script iec61850-mms 127.0.0.1``; the script in
nmap 7.95 fails after Identify against any server, because of a bug in its
``iec61850mms`` library that is fixed in later sources). Association is
COTP Connection Request → MMS Initiate → MMS Identify. Session events are
logged as ``NEW_CONNECTION``, ``REQUEST``, and ``CONNECTION_LOST``.

Scope
-----

Implemented:

* ISO-on-TCP (TPKT + COTP CR/CC/DT)
* MMS Initiate / Conclude
* MMS Identify, GetNameList, Read for template domain points
* MMS Write, always refused with an access error
* Reject for unsupported services and malformed PDUs

Deferred:

* GetVariableAccessAttributes, data sets, reports, files and controls that operate
  (IEC 61850), and requests split over several COTP TPDUs
* Bilateral tables and access control
* Data Set Transfer Sets / report-by-exception (Block 2)
* Information messages and device control (Blocks 4/5)
* IEC 62351 / TLS on port 3782
