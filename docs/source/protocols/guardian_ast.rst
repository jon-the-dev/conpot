Guardian AST
============

The ``guardian_ast`` template emulates a tank gauge on TCP port **10001**. It
answers in-tank reports and accepts product label changes. Commands start with
SOH (``0x01``) or the two characters ``^A``.

Start the server
----------------

::

    uv run conpot --template guardian_ast -f

Template configuration
----------------------

``guardian_ast.toml`` is validated by the ``guardian_ast`` schema in
``conpot/protocols/schemas.py``.

.. list-table::
   :header-rows: 1
   :widths: 28 22 50

   * - Key
     - Default
     - Meaning
   * - ``enabled`` / ``host`` / ``port``
     - —
     - Bind address (shipped: ``0.0.0.0:10001``)
   * - ``time_format``
     - ``%m/%d/%Y %H:%M``
     - ``strftime`` format of every date and time in the reports

The databus mappings in ``template.toml`` hold the station and tanks:
``station_name`` is the header of each report, ``product1`` to ``product4`` are
the initial labels, and ``vol``, ``ullage``, ``height``, ``h2o`` and ``temp``
with the same numbers are the readings.

Supported commands
------------------

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Command
     - Effect
   * - ``I20100``
     - In-tank inventory
   * - ``I20200``
     - Delivery report, tank 1 only
   * - ``I20300``
     - Leak detection report
   * - ``I20400``
     - Shift report, tank 1 only
   * - ``I20500``
     - In-tank status
   * - ``S60200`` + label
     - Rename all four tanks
   * - ``S60201`` to ``S60204`` + label
     - Rename one tank

Anything else gets ``9999FF1B``.

Renamed tanks
-------------

A rename is stored in the databus and **shared by all clients**, as on a real
gauge with one set of labels. Everyone sees it until Conpot restarts, so one
visitor can change what the next one finds. Restart Conpot to restore the
labels from the template.

Only printable ASCII up to the first line end is kept. A label longer than 22
characters is cut to 20. The raw command is logged as ``request`` and the
stored label as ``label``.

A rename gets no reply. Whether a Veeder-Root TLS-350 answers one is
unverified, as are the length limit and how it treats an empty label (Conpot
clears the name).
