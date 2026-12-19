# Copyright (C) 2015  Peter Sooky <xsooky00@stud.fit.vubtr.cz>
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

# Author: Peter Sooky <xsooky00@stud.fit.vubtr.cz>
# Brno University of Technology, Faculty of Information Technology

import logging
import re
import sys

import bacpypes3.object
from bacpypes3.apdu import (
    AbortPDU,
    APCISequence,
    ConfirmedRequestPDU,
    ConfirmedServiceChoice,
    Error,
    ErrorPDU,
    IAmRequest,
    IHaveRequest,
    ReadPropertyACK,
    ReadPropertyMultipleACK,
    RejectPDU,
    SimpleAckPDU,
    UnconfirmedRequestPDU,
    UnconfirmedServiceChoice,
    decode_max_apdu_length_accepted,
)
from bacpypes3.basetypes import (
    ErrorType,
    PropertyIdentifier,
    ReadAccessResult,
    ReadAccessResultElement,
    ReadAccessResultElementChoice,
)
from bacpypes3.constructeddata import Any, Array
from bacpypes3.errors import (
    AbortBufferOverflow,
    AbortException,
    ExecutionError,
    MissingRequiredParameter,
    ObjectError,
    OutOfResources,
    ParameterOutOfRange,
    PropertyError,
    RejectException,
    RejectOther,
    SegmentationNotSupported,
    UnrecognizedService,
)
from bacpypes3.json import sequence_to_json
from bacpypes3.pdu import Address
from bacpypes3.primitivedata import (
    Enumerated,
    Null,
    ObjectIdentifier,
    TagClass,
    Unsigned,
)

import conpot.core as conpot_core
from conpot.protocols.bacnet.bacnet_ip import (
    apdu_length,
    encode_bacnet_ip,
    peer_address,
)

logger = logging.getLogger(__name__)

# BACnet "any device" / wild-card instance used by scanners such as nmap
WILDCARD_DEVICE = ObjectIdentifier(("device", 4194303))
# Smallest APDU size a client can announce, used for reserved encodings
MIN_APDU_LENGTH = 50
# Property references of one ReadPropertyMultiple that are logged decoded
MAX_LOGGED_PROPERTIES = 32
# Characters of a decoded value or parameter list that are logged
MAX_LOGGED_CHARS = 1024


def _databus_key(obj):
    object_type, instance = obj.objectIdentifier
    return "bacnet_{0}_{1}_presentValue".format(object_type.attr, int(instance))


def _has_property(obj, name):
    return getattr(obj, name, None) is not None


def _select_properties(obj, selector):
    """Expand 'all', 'required' or 'optional' to the properties the object has.

    propertyList is never part of the result, as in bacpypes3.
    """
    required = set()
    for cls in type(obj).__mro__:
        required.update(getattr(cls, "_required", ()))
    return [
        PropertyIdentifier(name)
        for name in obj._elements
        if name != "propertyList"
        and _has_property(obj, name)
        and (selector == "all" or (name in required) == (selector == "required"))
    ]


def _max_response_length(apdu, device):
    try:
        accepted = decode_max_apdu_length_accepted(apdu.apduMaxResp)
    except ValueError:
        accepted = MIN_APDU_LENGTH
    return min(accepted, int(device.maxApduLengthAccepted))


def _describe_value(any_value):
    """Readable form of a written value, whatever its datatype is."""
    parts = []
    for tag in any_value.tagList or []:
        if tag.tag_class == TagClass.application:
            try:
                parts.append(str(tag.app_to_object()))
            except Exception:
                parts.append(bytes(tag.tag_data).hex())
        elif tag.tag_class == TagClass.context:
            parts.append(bytes(tag.tag_data).hex())
    return " ".join(parts)[:MAX_LOGGED_CHARS]


def _describe_parameters(request):
    try:
        return str(sequence_to_json(request))[:MAX_LOGGED_CHARS]
    except Exception:
        # bacpypes3 cannot convert every datatype; the raw request is logged
        return None


class BACnetApp(object):
    """
    BACnet device emulation class. BACnet properties are populated from the template file. Services are defined.
    Conpot implements a smart sensor and hence
    - DM-RP-B (execute ReadProperty)
    - DS-RPM-B (execute ReadPropertyMultiple)
    - DS-WP-B (execute WriteProperty, for present-value only)
    - DM-DDB-B (execute Who-Is, initiate I-Am)
    - DM-DOB-B (execute Who-Has, initiate I-Have)
    services are supported. Other confirmed services are rejected, other unconfirmed
    services are ignored.
    """

    def __init__(self, device, datagram_server):
        self._request = None
        self._response = None
        self._response_service = None
        # Fields of the current request for the attack log
        self.decoded = {}
        self.localDevice = device
        self.objectName = {str(device.objectName): device}
        self.objectIdentifier = {device.objectIdentifier: device}
        self.datagram_server = datagram_server
        self.deviceIdentifier = device.objectIdentifier

    def get_objects_and_properties(self, template):
        """
        parse the bacnet template for objects and their properties
        """
        for prop_tag, prop_text in template.get("device_info", {}).items():
            prop_key = self._property_key(prop_tag)
            if prop_key in ["deviceIdentifier", "deviceName"]:
                continue
            self.add_property(prop_key, str(prop_text))

        for obj in template.get("object_list", []):
            properties = obj.get("properties", {})
            object_type = None
            for prop_tag, prop_text in properties.items():
                if prop_tag == "object_type":
                    object_type = re.sub("-", " ", str(prop_text)).lower().title()
                    object_type = re.sub(" ", "", object_type) + "Object"
            try:
                object_class = getattr(bacpypes3.object, object_type)
            except AttributeError, TypeError:
                logger.critical("Non-existent BACnet object type")
                sys.exit(3)
            try:
                device_object = object_class()
            except Exception:
                logger.critical("Non-existent BACnet object type")
                sys.exit(3)
            for prop_tag, prop_val in properties.items():
                prop_key = self._property_key(prop_tag)
                prop_val = str(prop_val)
                if prop_key == "objectType":
                    prop_val = prop_val.lower().title()
                    prop_val = re.sub(" ", "", prop_val)
                    prop_val = prop_val[0].lower() + prop_val[1:]
                try:
                    if prop_key == "objectIdentifier":
                        device_object.objectIdentifier = (
                            device_object.objectType,
                            int(prop_val),
                        )
                    else:
                        setattr(device_object, prop_key, prop_val)
                except AttributeError, PropertyError, ValueError:
                    logger.critical("Non-existent BACnet property type: %s", prop_key)
                    sys.exit(3)
            self.add_object(device_object)
        self.deviceIdentifier = self.localDevice.objectIdentifier

    @staticmethod
    def _property_key(tag):
        prop_key = tag.lower().title()
        prop_key = re.sub("['_','-']", "", prop_key)
        return prop_key[0].lower() + prop_key[1:]

    def add_object(self, obj):
        object_name = obj.objectName
        if not object_name:
            raise RuntimeError("object name required")
        object_identifier = obj.objectIdentifier
        if not object_identifier:
            raise RuntimeError("object identifier required")
        object_name = str(object_name)
        if object_name in self.objectName:
            raise RuntimeError("object already added with the same name")
        if object_identifier in self.objectIdentifier:
            raise RuntimeError("object already added with the same identifier")

        self.objectName[object_name] = obj
        self.objectIdentifier[object_identifier] = obj
        if _has_property(obj, "presentValue"):
            conpot_core.get_databus().set_value(_databus_key(obj), obj.presentValue)

    def add_property(self, prop_name, prop_value):
        if not prop_name:
            raise RuntimeError("property name required")
        if not prop_value:
            raise RuntimeError("property value required")

        try:
            setattr(self.localDevice, prop_name, prop_value)
        except AttributeError, PropertyError, ValueError:
            logger.critical("Non-existent BACnet property type: %s", prop_name)
            sys.exit(3)

    def _in_instance_range(self, low, high):
        # Limits are optional (but if used, must be paired). The comparison is
        # inverted on purpose: it matches the historical Who-Is/Who-Has filter.
        if low is None or high is None:
            return True
        instance = int(self.deviceIdentifier[1])
        if low > instance > high:
            return False
        return True

    def whoIs(self, request, address, invoke_key, device):
        low = getattr(request, "deviceInstanceRangeLowLimit", None)
        high = getattr(request, "deviceInstanceRangeHighLimit", None)
        if not self._in_instance_range(low, high):
            logger.info("Bacnet WhoIsRequest out of range")
            self._response = None
            return

        self._response_service = "IAmRequest"
        self._response = IAmRequest(
            iAmDeviceIdentifier=self.deviceIdentifier,
            maxAPDULengthAccepted=int(self.localDevice.maxApduLengthAccepted),
            segmentationSupported=self.localDevice.segmentationSupported,
            vendorID=int(self.localDevice.vendorIdentifier),
        )
        self._response.pduDestination = peer_address(address)

    def whoHas(self, request, address, invoke_key, device):
        limits = getattr(request, "limits", None)
        if limits is not None:
            low = limits.deviceInstanceRangeLowLimit
            high = limits.deviceInstanceRangeHighLimit
        else:
            low = getattr(request, "deviceInstanceRangeLowLimit", None)
            high = getattr(request, "deviceInstanceRangeHighLimit", None)
        if not self._in_instance_range(low, high):
            logger.info("Bacnet WhoHasRequest out of range")
            self._response = None
            return

        wanted = getattr(request.object, "objectIdentifier", None)
        if wanted is None:
            logger.info("Bacnet WhoHasRequest: no object found")
            self._response = None
            return
        wanted = ObjectIdentifier(wanted)

        for obj, target in self.objectIdentifier.items():
            if obj != wanted:
                continue
            self._response_service = "IHaveRequest"
            self._response = IHaveRequest(
                deviceIdentifier=self.deviceIdentifier,
                objectIdentifier=obj,
                objectName=str(target.objectName),
            )
            self._response.pduDestination = peer_address(address)
            return

        logger.info("Bacnet WhoHasRequest: no object found")
        self._response = None

    def _find_object(self, identifier, wildcard=False):
        """Return the object with this identifier, or None.

        Reads may use the device wild-card instance (4194303), as nmap does.
        """
        identifier = ObjectIdentifier(identifier)
        if wildcard and identifier == WILDCARD_DEVICE:
            return self.localDevice
        return self.objectIdentifier.get(identifier)

    def _read_property_value(self, obj, property_identifier, array_index=None):
        prop = PropertyIdentifier(property_identifier)
        datatype = obj.get_property_type(prop)
        # bacpypes3 rejects encoding an unset property as a typed null. Reply
        # with unknownProperty instead of a ComplexACK that cannot be encoded.
        if datatype is None or not _has_property(obj, prop.attr):
            raise PropertyError("unknownProperty")
        if prop.attr == "presentValue":
            value = datatype(conpot_core.get_databus().get_value(_databus_key(obj)))
        else:
            value = getattr(obj, prop.attr)
        if array_index is None:
            return value
        if not issubclass(datatype, Array):
            raise PropertyError("propertyIsNotAnArray")
        if array_index == 0:
            return Unsigned(len(value))
        if array_index > len(value):
            raise PropertyError("invalidArrayIndex")
        return value[array_index - 1]

    def readProperty(self, request, address, invoke_key, device):
        self._log_property(request)
        obj = self._find_object(request.objectIdentifier, wildcard=True)
        if obj is None:
            raise ObjectError("unknownObject")
        self._response_service = "ComplexAckPDU"
        self._response = ReadPropertyACK(
            objectIdentifier=obj.objectIdentifier,
            propertyIdentifier=request.propertyIdentifier,
            propertyArrayIndex=request.propertyArrayIndex,
            propertyValue=self._read_property_value(
                obj, request.propertyIdentifier, request.propertyArrayIndex
            ),
            context=request,
        )

    def _read_access_element(self, obj, prop, array_index):
        try:
            if obj is None:
                raise ObjectError("unknownObject")
            result = ReadAccessResultElementChoice(
                propertyValue=Any(self._read_property_value(obj, prop, array_index))
            )
        except ExecutionError as error:
            result = ReadAccessResultElementChoice(
                propertyAccessError=ErrorType(
                    errorClass=error.errorClass, errorCode=error.errorCode
                )
            )
        return ReadAccessResultElement(
            propertyIdentifier=prop, propertyArrayIndex=array_index, readResult=result
        )

    def readPropertyMultiple(self, request, address, invoke_key, device):
        specs = request.listOfReadAccessSpecs
        self._log_property_references(specs)
        if not specs or not all(spec.listOfPropertyReferences for spec in specs):
            raise MissingRequiredParameter("property reference expected")
        objects = [self._find_object(s.objectIdentifier, wildcard=True) for s in specs]
        if not any(objects):
            raise ObjectError("unknownObject")

        # UDP sources can be spoofed, and naming 'all' a few times over turns a
        # request of 30 bytes into a reply of 1000. Refuse repeated properties,
        # and stop as soon as the elements alone no longer fit.
        seen = set()
        remaining = _max_response_length(request, device)
        results = []
        for spec, obj in zip(specs, objects):
            identifier = spec.objectIdentifier if obj is None else obj.objectIdentifier
            elements = []
            for reference in spec.listOfPropertyReferences:
                prop = PropertyIdentifier(reference.propertyIdentifier)
                array_index = reference.propertyArrayIndex
                properties = [prop]
                if obj is not None and prop.attr in ("all", "required", "optional"):
                    properties = _select_properties(obj, prop.attr)
                    array_index = None
                for name in properties:
                    key = (identifier, name, array_index)
                    if key in seen:
                        raise OutOfResources("repeated property")
                    seen.add(key)
                    element = self._read_access_element(obj, name, array_index)
                    remaining -= len(element.encode().encode().pduData)
                    if remaining < 0:
                        raise SegmentationNotSupported("response too long")
                    elements.append(element)
            results.append(
                ReadAccessResult(objectIdentifier=identifier, listOfResults=elements)
            )
        self._response_service = "ComplexAckPDU"
        self._response = ReadPropertyMultipleACK(
            listOfReadAccessResults=results, context=request
        )

    def writeProperty(self, request, address, invoke_key, device):
        self._log_property(request)
        self.decoded["value"] = _describe_value(request.propertyValue)
        if request.priority is not None:
            self.decoded["priority"] = int(request.priority)
            if not 1 <= request.priority <= 16:
                raise ParameterOutOfRange("priority")

        obj = self._find_object(request.objectIdentifier)
        if obj is None:
            raise ObjectError("unknownObject")
        prop = PropertyIdentifier(request.propertyIdentifier)
        datatype = obj.get_property_type(prop)
        if datatype is None or not _has_property(obj, prop.attr):
            raise PropertyError("unknownProperty")
        if prop.attr != "presentValue":
            raise PropertyError("writeAccessDenied")
        if request.propertyArrayIndex is not None:
            raise PropertyError("propertyIsNotAnArray")

        # Only commandable objects can be relinquished by writing a Null
        commandable = "priorityArray" in obj._elements
        try:
            value = request.propertyValue.cast_out(datatype, null=commandable)
            # An oversized integer decodes, but could never be read back
            value.encode()
        except Exception:
            raise PropertyError("invalidDataType")
        if isinstance(value, Enumerated) and value not in value._attr_map:
            raise PropertyError("valueOutOfRange")
        if isinstance(value, Null):
            value = obj.presentValue  # still the value from the template
        conpot_core.get_databus().set_value(_databus_key(obj), value)
        self._response_service = "SimpleAckPDU"
        self._response = SimpleAckPDU(context=request)

    def _log_property(self, request):
        self.decoded["object"] = str(request.objectIdentifier)
        self.decoded["property"] = str(request.propertyIdentifier)
        if request.propertyArrayIndex is not None:
            self.decoded["array_index"] = int(request.propertyArrayIndex)

    def _log_property_references(self, specs):
        references = [
            (spec.objectIdentifier, reference)
            for spec in specs
            for reference in spec.listOfPropertyReferences
        ]
        self.decoded["property_count"] = len(references)
        self.decoded["properties"] = properties = []
        for identifier, reference in references[:MAX_LOGGED_PROPERTIES]:
            item = {
                "object": str(identifier),
                "property": str(reference.propertyIdentifier),
            }
            if reference.propertyArrayIndex is not None:
                item["array_index"] = int(reference.propertyArrayIndex)
            properties.append(item)

    def _handle_confirmed(self, apdu, address, device):
        """Run a confirmed service. It always ends in an answer."""
        name = ConfirmedServiceChoice._attr_map.get(apdu.apduService)
        self.decoded["service"] = name or "unknown ({0})".format(apdu.apduService)
        handler = getattr(self, name, None) if name else None
        try:
            if apdu.apduSeg:
                raise SegmentationNotSupported("segmented request")
            if len(apdu.pduData) > int(device.maxApduLengthAccepted):
                raise AbortBufferOverflow("request too long")
            try:
                request = APCISequence.decode(apdu)
            except Exception as error:
                if handler is None:
                    raise UnrecognizedService(name)
                if isinstance(error, RejectException):
                    raise
                # bacpypes3 reports a missing element as an AttributeError
                if isinstance(error, AttributeError):
                    raise MissingRequiredParameter(str(error))
                raise RejectOther(str(error))
            if handler is None:
                self._log_parameters(request)
                raise UnrecognizedService(name)
            handler(request, address, apdu.apduInvokeID, device)
            if apdu_length(self._response) > _max_response_length(apdu, device):
                raise SegmentationNotSupported("response too long")
        except ExecutionError as error:
            self._response_service = "Error"
            self._response = Error(
                errorClass=error.errorClass,
                errorCode=error.errorCode,
                context=apdu,
                service_choice=apdu.apduService,
            )
        except RejectException as error:
            self._response_service = "RejectPDU"
            self._response = RejectPDU(reason=error.rejectReason, context=apdu)
        except AbortException as error:
            self._response_service = "AbortPDU"
            self._response = AbortPDU(srv=1, reason=error.abortReason, context=apdu)
        except Exception:
            logger.exception("Bacnet service %s failed", self.decoded["service"])
            self._response_service = "AbortPDU"
            self._response = AbortPDU(srv=1, reason="other", context=apdu)
        self._response.pduDestination = peer_address(address)

    def _handle_unconfirmed(self, apdu, address, device):
        """Run an unconfirmed service. Anything but Who-Is and Who-Has is ignored."""
        name = UnconfirmedServiceChoice._attr_map.get(apdu.apduService)
        self.decoded["service"] = name or "unknown ({0})".format(apdu.apduService)
        if len(apdu.pduData) > int(device.maxApduLengthAccepted):
            logger.info("Bacnet indication: oversized request ignored")
            return
        try:
            request = APCISequence.decode(apdu)
        except Exception as error:
            logger.info("Bacnet indication: Invalid service. (%r)", error)
            return
        self._log_parameters(request)
        if name in ("whoIs", "whoHas"):
            getattr(self, name)(request, address, None, device)

    def _log_parameters(self, request):
        parameters = _describe_parameters(request)
        if parameters is not None:
            self.decoded["parameters"] = parameters

    def indication(self, apdu, address, device):
        """logging the received PDU type and Service request"""
        self._response = None
        self._response_service = None
        self.decoded = {}
        logger.info(
            "Bacnet PDU received from %s:%d. (%s)",
            address[0],
            address[1],
            type(apdu).__name__,
        )
        # simple ack, complex ack, segment ack, error, reject, abort: no answer
        if apdu.apduType == ConfirmedRequestPDU.pduType:
            self._handle_confirmed(apdu, address, device)
        elif apdu.apduType == UnconfirmedRequestPDU.pduType:
            self._handle_unconfirmed(apdu, address, device)
        if "service" in self.decoded:
            logger.info(
                "Bacnet indication from %s:%d. (%s)",
                address[0],
                address[1],
                self.decoded["service"],
            )

    def response(self, response_apdu, address):
        if response_apdu is None:
            return None
        if response_apdu.pduDestination is None:
            response_apdu.pduDestination = peer_address(address)
        payload = encode_bacnet_ip(response_apdu)
        destination = response_apdu.pduDestination
        if isinstance(response_apdu, (RejectPDU, ErrorPDU)):
            self.datagram_server.sendto(payload, address)
        elif destination.addrType in (
            Address.localBroadcastAddr,
            Address.globalBroadcastAddr,
        ):
            self.datagram_server.sendto(payload, ("", address[1]))
        else:
            self.datagram_server.sendto(payload, address)
        logger.info(
            "Bacnet response sent to %s (%s:%s)",
            destination,
            type(response_apdu).__name__,
            self._response_service,
        )
        return payload
