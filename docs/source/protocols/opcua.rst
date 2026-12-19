OPC UA
======

The ``opcua`` template emulates an **OPC UA** (IEC 62541) server over
``opc.tcp`` on port **4840**. Conpot owns TCP accept, idle timeouts, and
attack-session logging; protocol PDUs and the address space are handled by
`asyncua <https://pypi.org/project/asyncua/>`_ (``UaProcessor`` /
``InternalServer``). ``BinaryServer`` is not used.

This is a honeypot subset for scanners and clients. SecurityPolicy **None** is
always offered, and **Basic256Sha256** can be added (see below). FileType
transfer capture and proxying to a live PLC are out of scope; see GitHub issue
`#82`.

``asyncua`` is licensed LGPL-3+. That is an explicit maintainer tradeoff with
Conpot's GPL-2.0-only license.

Start the server
----------------

OPC UA-only profile::

    uv run conpot --template opcua -f

You should see OPCUAServer listening on ``0.0.0.0:4840``. Port 4840 does not
require root.

Template configuration
----------------------

``opcua.toml`` is validated by the ``opcua`` schema in
``conpot/protocols/schemas.py``. Important keys:

.. list-table::
   :header-rows: 1
   :widths: 28 14 58

   * - Key
     - Default
     - Meaning
   * - ``enabled`` / ``host`` / ``port``
     - —
     - Bind address (shipped: ``0.0.0.0:4840``)
   * - ``timeout``
     - ``5``
     - Idle read timeout in seconds (scanners that RST or hang). A client with
       a subscription has until its session times out
   * - ``endpoint_path``
     - ``/conpot/server/``
     - Path component of the ``opc.tcp`` endpoint URL
   * - ``server_name``
     - ``Conpot OPC UA Server``
     - Application name advertised to clients
   * - ``namespace_uri``
     - ``http://conpot.org/OPCUA/``
     - Custom namespace for Plant variables
   * - ``application_uri``
     - ``urn:conpot:opcua``
     - Application URI
   * - ``security_policies``
     - ``[]``
     - Secure endpoints to offer beside None: ``Basic256Sha256_Sign``,
       ``Basic256Sha256_SignAndEncrypt``
   * - ``certificate_dir``
     - —
     - Directory for the server key and certificate. Required with
       ``security_policies``
   * - ``users``
     - ``[]``
     - Username logins to accept (``name``, ``password``)
   * - ``variables``
     - —
     - Address-space variables (``name``, ``type``, ``value``)

If ``variables`` is empty, the server seeds ``Temperature = 25.0``. Concurrent
TCP clients share one ``InternalServer`` address space.

Security policies and the server certificate
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

To offer signed and encrypted endpoints as well as None::

    [opcua]
    security_policies = ["Basic256Sha256_Sign", "Basic256Sha256_SignAndEncrypt"]
    certificate_dir = "/var/lib/conpot/opcua"

On the first start Conpot creates ``opcua_key.pem`` (mode 0600) and the
self-signed ``opcua_cert.der`` in ``certificate_dir``, and it uses the same pair
from then on. Every installation gets its own key. Conpot ships none, because a
shared certificate would let anyone recognise the sensors.

Pick a directory that survives restarts, that the Conpot user can write to, and
that isn't part of a template or of the ``data_fs`` that holds uploads. In Docker
that means a volume. A relative path is resolved against the working directory.
To use your own certificate, put both files there before the first start (PEM key
without a password, DER certificate).

The certificate carries ``server_name`` as its common name and
``application_uri`` as its URI, so set both before the first start. It does not
name the host, since that would identify the sensor; some clients warn about it.
Any client certificate is accepted. Conpot logs it, and the policy the client
asked for, with the ``OpenSecureChannel`` request.

Logins
~~~~~~

Anonymous clients are always accepted. A username login is accepted only if the
template lists it::

    [[opcua.users]]
    name = "operator"
    password = "operator1"

Any other login gets ``BadUserAccessDenied``. Without ``users``, that is every
username login. A listed user can do what an anonymous client can; nobody gets
the administrator role, which could delete nodes other clients see. Logins with
a user certificate are refused.

Each attempt is logged as a ``REQUEST`` event with ``request`` set to ``Login``.
Its data has ``username``, ``password``, ``password_encryption`` (the algorithm
the client used, or null) and ``accepted``. Conpot decrypts the password first;
if it can't, ``password`` is null and ``password_raw`` holds the bytes as hex.

Limits
~~~~~~

The values are constants in ``conpot/protocols/opcua/limits.py``.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Limit
     - Over the limit
   * - 500 connections, 100 per source address
     - The oldest one without a session is closed with
       ``BadTcpNotEnoughResources``. The new one is, if there's no such
   * - 30 seconds to activate a session
     - Connection closed
   * - 16 chunks of 65535 bytes per request
     - ``BadRequestTooLarge``
   * - 100000 decoded fields per request
     - ``BadEncodingLimitsExceeded``
   * - 200 sessions, 25 per source address
     - ``BadTooManySessions``
   * - 5 subscriptions per session
     - ``BadTooManySubscriptions``
   * - 5000 monitored items, 100 per session
     - ``BadTooManyMonitoredItems`` for the items that don't fit
   * - Nodes per request: 1000 for Read and TranslateBrowsePaths, 100 for
       Write, Browse, Call and CreateMonitoredItems
     - ``BadTooManyOperations``
   * - 4096 characters in a written string
     - ``BadOutOfRange``

The server revises the session timeout to at most 60 seconds, the publishing
interval to between 0.1 and 60 seconds, and the queue of a monitored item to at
most 20 values. A session with subscriptions survives a lost connection until it
times out, as the specification asks.

A write must match the type of the variable and may not set a bad status code.
NaN and infinity are valid doubles, so they are stored.

Shipped variables (``opcua`` template)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 20 12 16

   * - Name
     - Type
     - Initial value
   * - Temperature
     - float
     - ``25.0``
   * - Pressure
     - float
     - ``101.3``
   * - PumpRunning
     - boolean
     - ``true``
   * - BatchId
     - integer
     - ``42``

Example excerpt::

    [opcua]
    enabled = true
    host = "0.0.0.0"
    port = 4840
    timeout = 5
    endpoint_path = "/conpot/server/"
    server_name = "Conpot OPC UA Server"

    [[opcua.variables]]
    name = "Temperature"
    type = "float"
    value = 25.0

Session events
--------------

Each TCP client gets an attack session. Typical ``event_type`` values:

* ``NEW_CONNECTION`` / ``CONNECTION_LOST`` — connect and cleanup
* ``REQUEST`` — Hello, OpenSecureChannel, CreateSession, Read, Browse, …
* ``MALFORMED`` — a message that could not be decoded or that ended the
  connection, as hex, with the status code sent to the client

Idle sockets time out after ``timeout`` seconds so banner scans do not leave
sessions hung open.

Automated tests
---------------

::

    uv run pytest conpot/tests/test_opcua_server.py -q

The suite covers connection logging, reading template variables with an
asyncua client, concurrent clients, and peer RST cleanup.
``conpot/tests/test_opcua_security.py`` covers security policies, logins and
limits.

Manual test: read a variable
----------------------------

With the ``opcua`` template running, in another terminal::

    uv run python

.. code-block:: python

    import asyncio
    from asyncua import Client

    async def main():
        url = "opc.tcp://127.0.0.1:4840/conpot/server/"
        async with Client(url=url) as client:
            idx = await client.get_namespace_index("http://conpot.org/OPCUA/")
            plant = await client.nodes.objects.get_child([f"{idx}:Plant"])
            temp = await plant.get_child([f"{idx}:Temperature"])
            print(await temp.read_value())  # 25.0

    asyncio.run(main())

Logs should include ``NEW_CONNECTION``, ``REQUEST``, and ``CONNECTION_LOST``
when the client disconnects.
