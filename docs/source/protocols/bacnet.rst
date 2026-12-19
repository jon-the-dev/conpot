BACnet/IP
=========

The ``bacnet`` handler listens on UDP port **47808** and emulates one BACnet
device with the objects listed in the template. The ``default`` template ships a
small VAV controller.

Template configuration
----------------------

``bacnet.toml`` has a ``device_info`` table and an optional ``object_list``.

``device_info.device_name`` is a databus key, as in the IPMI template. The shipped
template uses ``SystemName``, so the device is named after the databus value. If no
such key exists, the text itself is used as the name.

Each object in ``object_list`` that has a ``present_value`` gets a databus key named
``bacnet_<objectType>_<instance>_presentValue``, for example
``bacnet_analogInput_14_presentValue``. Reads return the databus value and writes
replace it, so every visitor sees the last written value until Conpot restarts.

Supported services
------------------

* Who-Is and Who-Has (by object identifier).
* ReadProperty.
* ReadPropertyMultiple, with the ``all``, ``required`` and ``optional`` selectors.
  The selectors return the properties the template sets. Required properties missing
  from the template are left out.
* WriteProperty, for ``present-value`` only. Any other property of the object is
  answered with ``write-access-denied``. Writing Null to a commandable object restores
  the template value.

Every other confirmed service is logged and answered with a Reject
(``unrecognized-service``). Malformed requests get a Reject, segmented or oversized
ones an Abort. Other unconfirmed services are logged and ignored.

The device is not a BBMD. Register-Foreign-Device and the other BBMD functions get the
matching negative BVLC-Result.

Known differences from a real device:

* ``present-value`` of an input object is writable even if ``out_of_service`` is not
  set.
* There is no priority array. The priority is checked and logged, but the last write
  wins.
* Responses are never segmented, whatever ``segmentation_supported`` announces.

Response size
-------------

BACnet/IP runs over UDP, so a request can carry a spoofed source address. A response
never exceeds the smaller of the client's maximum APDU size and the template's
``max_apdu_length_accepted``; if it would, the client gets an Abort
(``segmentation-not-supported``). A ReadPropertyMultiple that names the same property
twice gets an Abort (``out-of-resources``), because repeats would otherwise multiply
the response at two bytes each.

With the shipped template, the worst case is a 19 byte request for all device
properties and its 203 byte response: 10.7 times the UDP payload, or 4.9 times
counting IP and UDP headers. Longer strings and more objects in a template raise this,
up to one response of ``max_apdu_length_accepted`` plus 6 bytes per request.

Session events
--------------

Each datagram logs ``NEW_CONNECTION``, the request and ``CONNECTION_LOST``. The request
event has the raw request and response in hex, and these decoded fields under ``data``:

* ``service``: the service name, or the BVLC function name for BBMD functions
* ``object``, ``property``, ``array_index``: ReadProperty and WriteProperty
* ``value``, ``priority``: WriteProperty, including refused writes
* ``properties``, ``property_count``: ReadPropertyMultiple. The list holds at most 32
  entries.
* ``parameters``: the decoded parameters of other services, if they can be decoded.
  This includes passwords sent with DeviceCommunicationControl and ReinitializeDevice.
* ``ttl``: Register-Foreign-Device

The raw request is cut off after 1500 bytes.
