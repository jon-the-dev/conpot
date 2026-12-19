# Copyright (C) 2015  Peter Sooky <xsooky00@stud.fit.vutbr.cz>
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

import os
import socket
import struct
import unittest

import conpot
from bacpypes3.apdu import (
    APCISequence,
    AbortPDU,
    ErrorPDU,
    IAmRequest,
    IHaveRequest,
    Error,
    ReadPropertyACK,
    ReadPropertyMultipleACK,
    ReadPropertyMultipleRequest,
    ReadPropertyRequest,
    RejectPDU,
    SimpleAckPDU,
    WhoHasObject,
    WhoHasRequest,
    WhoIsRequest,
    WritePropertyRequest,
)
from bacpypes3.basetypes import (
    DoorValue,
    PropertyReference,
    ReadAccessSpecification,
)
from bacpypes3.constructeddata import Any
from bacpypes3.object import DeviceObject, PositiveIntegerValueObject
from bacpypes3.primitivedata import (
    ApplicationTag,
    CharacterString,
    Null,
    ObjectIdentifier,
    ObjectType,
    Real,
    TagList,
    TagNumber,
    Unsigned,
)

from conpot.protocols.bacnet import bacnet_server
from conpot.protocols.bacnet.bacnet_app import BACnetApp
from conpot.protocols.bacnet.bacnet_ip import decode_bacnet_ip, encode_bacnet_ip
from conpot.core import get_databus
from conpot.templates.parse import parse_toml_config
from conpot.utils.server_tasks import (
    drain_log_queue,
    spawn_test_server,
    teardown_test_server,
)


def nmap_read_property_query(property_id):
    """Build the BACnet/IP ReadProperty query used by nmap bacnet-info.nse."""
    return struct.pack(
        ">BBH7BIBB",
        0x81,  # BACnet/IP
        0x0A,  # Original-Unicast-NPDU
        0x0011,  # BVLC length
        0x01,  # NPDU version
        0x04,  # expecting reply
        0x00,  # Confirmed-REQ
        0x05,  # max APDU
        0x01,  # invoke id
        0x0C,  # readProperty
        0x0C,  # context tag 0, LVT 4
        0x023FFFFF,  # device, instance 4194303
        0x19,  # context tag 1, LVT 1
        property_id,
    )


class TestBACnetServer(unittest.TestCase):
    """
    All tests are executed in a similar way. We initiate a service request to the BACnet server and wait for response.
    Responses are decoded with bacpypes3 and checked field by field.
    """

    def setUp(self):
        self.bacnet_server, self.handle = spawn_test_server(
            bacnet_server.BacnetServer, "default", "bacnet"
        )
        self.assertTrue(self.bacnet_server.ready.is_set())
        self.address = (self.bacnet_server.host, self.bacnet_server.port)

    def tearDown(self):
        teardown_test_server(self.bacnet_server, self.handle)

    def _exchange(self, request):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(encode_bacnet_ip(request), self.address)
        data = s.recvfrom(1024)[0]
        s.close()
        return data

    def _decode_service(self, data):
        return APCISequence.decode(decode_bacnet_ip(data, self.address))

    def test_whoIs(self):
        request = WhoIsRequest(
            deviceInstanceRangeLowLimit=500, deviceInstanceRangeHighLimit=50000
        )
        iam = self._decode_service(self._exchange(request))

        self.assertIsInstance(iam, IAmRequest)
        self.assertEqual(iam.iAmDeviceIdentifier[0], ObjectType("device"))
        self.assertEqual(int(iam.iAmDeviceIdentifier[1]), 36113)
        self.assertEqual(int(iam.maxAPDULengthAccepted), 1024)
        self.assertEqual(iam.segmentationSupported.attr, "segmentedBoth")
        self.assertEqual(int(iam.vendorID), 15)

    def test_whoHas(self):
        request = WhoHasRequest(
            object=WhoHasObject(objectIdentifier=("binary-input", 12))
        )
        ihave = self._decode_service(self._exchange(request))

        self.assertIsInstance(ihave, IHaveRequest)
        self.assertEqual(int(ihave.deviceIdentifier[1]), 36113)
        self.assertEqual(ihave.objectIdentifier[0], ObjectType("binary-input"))
        self.assertEqual(int(ihave.objectIdentifier[1]), 12)
        self.assertEqual(str(ihave.objectName), "BI 01")

    def test_readProperty(self):
        request = ReadPropertyRequest(
            objectIdentifier=("analog-input", 14), propertyIdentifier=85
        )
        request.apduInvokeID = 101
        ack = self._decode_service(self._exchange(request))

        self.assertIsInstance(ack, ReadPropertyACK)
        self.assertEqual(ack.apduInvokeID, 101)
        self.assertEqual(ack.objectIdentifier[0], ObjectType("analog-input"))
        self.assertEqual(int(ack.objectIdentifier[1]), 14)
        self.assertEqual(int(ack.propertyIdentifier), 85)
        self.assertEqual(float(ack.propertyValue.cast_out(Real)), 68.0)

    def test_nmap_vendor_id_query(self):
        """nmap bacnet-info ReadProperty(vendorIdentifier) against device/*."""
        query = nmap_read_property_query(0x78)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(query, self.address)
        response = s.recvfrom(1024)[0]
        s.close()

        self.assertEqual(response[0], 0x81)
        # APDU type Complex-ACK at BVLC(4) + NPDU(2) offset
        self.assertEqual(response[6] & 0xF0, 0x30)
        # vendorIdentifier is unsigned; tag 0x21 (1-byte) or 0x22 (2-byte)
        self.assertIn(response[17], (0x21, 0x22))
        if response[17] == 0x21:
            self.assertEqual(response[18], 15)
        else:
            self.assertEqual(struct.unpack(">H", response[18:20])[0], 15)

    def test_exclusive_bind_rejects_reuse(self):
        """BACnet must not share UDP port (nmap bacnet-info binds 47808)."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with self.assertRaises(OSError):
            s.bind(self.address)
        s.close()

    def test_no_response_requests(self):
        """When the request has apduType not 0x01, no reply should be returned from Conpot"""
        payloads = [
            encode_bacnet_ip(SimpleAckPDU(service_choice=8, invoke_id=101)),
            encode_bacnet_ip(ErrorPDU(service_choice=8, invoke_id=101)),
            encode_bacnet_ip(RejectPDU(invoke_id=101, reason=9)),
            encode_bacnet_ip(AbortPDU(invoke_id=101, reason=9)),
        ]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)

        buf_size = 1024
        for payload in payloads:
            s.sendto(payload, self.address)
        results = None
        try:
            results = [s.recvfrom(buf_size) for _ in payloads]
        except socket.timeout:
            results = None
        self.assertIsNone(results)
        s.close()

    def _send_raw(self, data):
        """Send one datagram and return the reply, or None on silence."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.sendto(data, self.address)
            try:
                return s.recvfrom(2048)[0]
            except socket.timeout:
                return None

    def _send_apdu(self, apdu):
        npdu = b"\x01\x04" + apdu
        return self._send_raw(struct.pack(">BBH", 0x81, 0x0A, len(npdu) + 4) + npdu)

    def _read_multiple(self, *specs, max_resp=5):
        request = ReadPropertyMultipleRequest(
            listOfReadAccessSpecs=[
                ReadAccessSpecification(
                    objectIdentifier=obj,
                    listOfPropertyReferences=[
                        PropertyReference(propertyIdentifier=prop) for prop in props
                    ],
                )
                for obj, props in specs
            ]
        )
        request.apduInvokeID = 7
        request.apduMaxResp = max_resp
        return self._exchange(request)

    def _write(self, obj, prop, value, **kwargs):
        request = WritePropertyRequest(
            objectIdentifier=obj,
            propertyIdentifier=prop,
            propertyValue=value,
            **kwargs,
        )
        request.apduInvokeID = 9
        return decode_bacnet_ip(self._exchange(request), self.address)

    def _read_present_value(self, obj, datatype):
        request = ReadPropertyRequest(objectIdentifier=obj, propertyIdentifier=85)
        request.apduInvokeID = 1
        ack = self._decode_service(self._exchange(request))
        return ack.propertyValue.cast_out(datatype)

    def _assert_error(self, apdu, error_class, error_code):
        error = APCISequence.decode(apdu)
        self.assertIsInstance(error, Error)
        self.assertEqual(error.apduInvokeID, 9)
        self.assertEqual(str(error.errorClass), error_class)
        self.assertEqual(str(error.errorCode), error_code)

    def _request_event(self):
        events = drain_log_queue(self.handle)
        return [event for event in events if "request" in event][-1]

    def test_device_name_comes_from_databus(self):
        request = ReadPropertyRequest(
            objectIdentifier=("device", 36113), propertyIdentifier="object-name"
        )
        request.apduInvokeID = 1
        ack = self._decode_service(self._exchange(request))
        self.assertEqual(ack.propertyValue.cast_out(CharacterString), "Technodrome")

    def test_read_property_array_index_on_scalar(self):
        for index in (0, 1):
            request = ReadPropertyRequest(
                objectIdentifier=("device", 36113),
                propertyIdentifier="object-name",
                propertyArrayIndex=index,
            )
            request.apduInvokeID = 9
            self._assert_error(
                decode_bacnet_ip(self._exchange(request), self.address),
                "property",
                "property-is-not-an-array",
            )

    def test_read_property_multiple(self):
        ack = self._decode_service(
            self._read_multiple(
                (("analog-input", 14), ["object-name", "present-value", "units"]),
                (("device", 4194303), ["vendor-identifier"]),
                (("analog-input", 99), ["present-value"]),
            )
        )
        self.assertIsInstance(ack, ReadPropertyMultipleACK)
        self.assertEqual(ack.apduInvokeID, 7)
        analog, device, missing = ack.listOfReadAccessResults
        name, value, units = analog.listOfResults
        self.assertEqual(
            name.readResult.propertyValue.cast_out(CharacterString), "AI 01"
        )
        self.assertEqual(value.readResult.propertyValue.cast_out(Real), 68.0)
        self.assertEqual(
            str(units.readResult.propertyAccessError.errorCode), "unknown-property"
        )
        # the wild-card instance is answered with the real one
        self.assertEqual(int(device.objectIdentifier[1]), 36113)
        self.assertEqual(
            str(missing.listOfResults[0].readResult.propertyAccessError.errorCode),
            "unknown-object",
        )

    def test_read_property_multiple_selectors(self):
        expected = {
            "all": [
                "object-identifier",
                "object-name",
                "object-type",
                "present-value",
                "out-of-service",
                "maintenance-required",
            ],
            "required": [
                "object-identifier",
                "object-name",
                "object-type",
                "present-value",
                "out-of-service",
            ],
            "optional": ["maintenance-required"],
        }
        for selector, names in expected.items():
            with self.subTest(selector=selector):
                ack = self._decode_service(
                    self._read_multiple((("access-door", 16), [selector]))
                )
                results = ack.listOfReadAccessResults[0].listOfResults
                self.assertEqual([str(r.propertyIdentifier) for r in results], names)

    def test_read_property_multiple_only_unknown_objects(self):
        error = self._decode_service(
            self._read_multiple((("analog-input", 99), ["all"]))
        )
        self.assertIsInstance(error, Error)
        self.assertEqual(str(error.errorCode), "unknown-object")

    def test_response_never_exceeds_client_max_apdu(self):
        sizes = {0: 50, 1: 128, 2: 206, 3: 480, 4: 1024, 5: 1024, 15: 50}
        for max_resp, limit in sizes.items():
            for count in (0, 10, 30, 90, 300):
                with self.subTest(max_resp=max_resp, count=count):
                    data = self._read_multiple(
                        (("device", 36113), ["all", *range(512, 512 + count)]),
                        max_resp=max_resp,
                    )
                    self.assertLessEqual(len(data) - 6, limit)
                    apdu = decode_bacnet_ip(data, self.address)
                    if isinstance(apdu, AbortPDU):
                        self.assertEqual(int(apdu.apduAbortRejectReason), 4)
                        self.assertEqual(apdu.apduInvokeID, 7)
                        self.assertTrue(apdu.apduSrv)
        # too small for the device's properties, so this one must be an abort
        data = self._read_multiple((("device", 36113), ["all"]), max_resp=0)
        self.assertIsInstance(decode_bacnet_ip(data, self.address), AbortPDU)

    def test_repeated_properties_are_refused(self):
        """Repeats are only useful to amplify traffic to a spoofed source."""
        device = ("device", 36113)
        for specs in (
            [(device, ["all", "all"])],
            [(device, ["all"]), (("device", 4194303), ["required"])],
            [(device, ["vendor-name", "vendor-name"])],
        ):
            with self.subTest(specs=specs):
                abort = decode_bacnet_ip(self._read_multiple(*specs), self.address)
                self.assertIsInstance(abort, AbortPDU)
                self.assertEqual(int(abort.apduAbortRejectReason), 9)

    def test_write_present_value(self):
        ack = self._write(("analog-input", 14), "present-value", Real(12.5))
        self.assertIsInstance(ack, SimpleAckPDU)
        self.assertEqual(ack.apduInvokeID, 9)
        self.assertEqual(ack.apduService, 15)
        self.assertEqual(self._read_present_value(("analog-input", 14), Real), 12.5)
        self.assertEqual(
            get_databus().get_value("bacnet_analogInput_14_presentValue"), 12.5
        )

    def test_relinquish_restores_template_value(self):
        door = ("access-door", 16)
        self.assertIsInstance(
            self._write(door, "present-value", DoorValue("unlock"), priority=8),
            SimpleAckPDU,
        )
        self.assertEqual(self._read_present_value(door, DoorValue), 1)
        self.assertIsInstance(
            self._write(door, "present-value", Null(()), priority=8), SimpleAckPDU
        )
        self.assertEqual(self._read_present_value(door, DoorValue), 0)

    def test_refused_writes(self):
        analog = ("analog-input", 14)
        cases = [
            (("analog-input", 99), 85, Real(1), {}, "object", "unknown-object"),
            (analog, 9999, Real(1), {}, "property", "unknown-property"),
            (analog, 85, CharacterString("x"), {}, "property", "invalid-data-type"),
            (analog, 85, Null(()), {}, "property", "invalid-data-type"),
            (analog, 77, CharacterString("x"), {}, "property", "write-access-denied"),
            (
                ("access-door", 16),
                85,
                DoorValue(77),
                {},
                "property",
                "value-out-of-range",
            ),
            (
                analog,
                85,
                Real(1),
                {"propertyArrayIndex": 1},
                "property",
                "property-is-not-an-array",
            ),
        ]
        for obj, prop, value, kwargs, error_class, error_code in cases:
            with self.subTest(obj=obj, prop=prop, value=value):
                self._assert_error(
                    self._write(obj, prop, value, **kwargs), error_class, error_code
                )
        reject = self._write(analog, 85, Real(1), priority=17)
        self.assertIsInstance(reject, RejectPDU)
        self.assertEqual(int(reject.apduAbortRejectReason), 6)
        self.assertEqual(self._read_present_value(analog, Real), 68.0)

    def test_other_confirmed_services_are_rejected(self):
        """Every service choice, known or not, gets a Reject with the invoke ID."""
        for service in range(256):
            if service in (12, 14, 15):
                continue
            reply = self._send_apdu(bytes([0x00, 0x05, 0x2A, service]))
            self.assertIsNotNone(reply, service)
            apdu = decode_bacnet_ip(reply, self.address)
            self.assertIsInstance(apdu, RejectPDU)
            self.assertEqual(apdu.apduInvokeID, 0x2A)
            self.assertEqual(int(apdu.apduAbortRejectReason), 9)

    def test_malformed_confirmed_requests_are_answered(self):
        cases = {
            "no parameters": (b"\x00\x05\x01\x0c", RejectPDU, 5),
            "truncated tag": (b"\x00\x05\x01\x0c\x0c\x02", RejectPDU, 4),
            "wrong tag": (b"\x00\x05\x01\x0c\x0e\x0f", RejectPDU, 4),
            "empty read list": (b"\x00\x05\x01\x0e", RejectPDU, 5),
            "no property references": (
                bytes.fromhex("0005010e0c023fffff1e1f"),
                RejectPDU,
                5,
            ),
            "segmented": (b"\x08\x05\x01\x00\x01\x0c\x0c", AbortPDU, 4),
            "oversized": (b"\x00\x05\x01\x0c" + b"\x0e" * 1100, AbortPDU, 1),
        }
        for name, (data, reply_class, reason) in cases.items():
            with self.subTest(name):
                reply = self._send_apdu(data)
                self.assertIsNotNone(reply)
                apdu = decode_bacnet_ip(reply, self.address)
                self.assertIsInstance(apdu, reply_class)
                self.assertEqual(apdu.apduInvokeID, 1)
                self.assertEqual(int(apdu.apduAbortRejectReason), reason)

    def test_unconfirmed_services_stay_silent(self):
        for service in [s for s in range(256) if s not in (7, 8)][::16]:
            self.assertIsNone(self._send_apdu(bytes([0x10, service])), service)
        # malformed Who-Is, and a Who-Is-Router-To-Network network message
        self.assertIsNone(self._send_apdu(b"\x10\x08\x0e\x0f"))
        self.assertIsNone(self._send_raw(bytes.fromhex("8104000a018000000005")))
        self.assertIsNone(self._send_raw(bytes.fromhex("810a0009018000000c")))

    def test_bbmd_functions_get_a_nak(self):
        naks = {
            "81050006003c": 0x0030,
            "81010004": 0x0010,
            "81020004": 0x0020,
            "81060004": 0x0040,
            "8108000a7f000001bac0": 0x0050,
            "8109000801001008": 0x0060,
        }
        for request, code in naks.items():
            with self.subTest(request):
                self.assertEqual(
                    self._send_raw(bytes.fromhex(request)),
                    struct.pack(">BBHH", 0x81, 0x00, 6, code),
                )
        # a BVLC-Result is never answered, so two hosts cannot loop
        self.assertIsNone(self._send_raw(bytes.fromhex("810000060030")))

    def test_requests_are_logged_decoded(self):
        self._write(("analog-input", 14), "present-value", Real(12.5), priority=8)
        event = self._request_event()
        self.assertTrue(event["request"].startswith("810a"))
        self.assertTrue(event["response"].startswith("810a"))
        self.assertEqual(
            event["data"],
            {
                "service": "writeProperty",
                "object": "analog-input,14",
                "property": "present-value",
                "value": "12.5",
                "priority": 8,
            },
        )

        # a refused write is logged with its value too
        self._write(("analog-input", 99), "description", CharacterString("pwned"))
        event = self._request_event()
        self.assertEqual(event["data"]["object"], "analog-input,99")
        self.assertEqual(event["data"]["value"], "pwned")

        self._read_multiple((("analog-input", 14), ["all"] * 40))
        data = self._request_event()["data"]
        self.assertEqual(data["service"], "readPropertyMultiple")
        self.assertEqual(
            data["properties"][0], {"object": "analog-input,14", "property": "all"}
        )
        self.assertEqual(data["property_count"], 40)
        self.assertEqual(len(data["properties"]), 32)

        # DeviceCommunicationControl: disable, with a password
        self._send_apdu(bytes.fromhex("000504111901") + b"\x2d\x05\x00hunt")
        data = self._request_event()["data"]
        self.assertEqual(data["service"], "deviceCommunicationControl")
        self.assertIn("hunt", data["parameters"])

        self._send_raw(bytes.fromhex("81050006003c"))
        data = self._request_event()["data"]
        self.assertEqual(data, {"service": "RegisterForeignDevice", "ttl": 60})

        # undecodable and oversized datagrams are still recorded, capped
        self._send_raw(b"\x81\xff" + b"A" * 5000)
        event = self._request_event()
        self.assertEqual(event["error"], "DecodingError")
        self.assertEqual(len(event["request"]), 3000)


class TestBACnetTemplate(unittest.TestCase):
    def test_objects_load_without_binding(self):
        conpot_dir = os.path.dirname(conpot.__file__)
        template_dir = os.path.join(conpot_dir, "templates", "default")
        get_databus().initialize(
            parse_toml_config(os.path.join(template_dir, "template.toml"))
        )
        protocol_cfg = parse_toml_config(os.path.join(template_dir, "bacnet.toml"))[
            "bacnet"
        ]
        server = bacnet_server.BacnetServer(protocol_cfg, template_dir, None)
        app = BACnetApp(server.thisDevice, None)
        app.get_objects_and_properties(server.template)

        self.assertEqual(str(server.thisDevice.objectName), "Technodrome")
        self.assertEqual(int(server.thisDevice.objectIdentifier[1]), 36113)
        self.assertEqual(int(server.thisDevice.vendorIdentifier), 15)

        analog = app.objectIdentifier[ObjectIdentifier(("analog-input", 14))]
        self.assertEqual(float(analog.presentValue), 68.0)
        binary = app.objectIdentifier[ObjectIdentifier(("binary-input", 12))]
        self.assertEqual(str(binary.objectName), "BI 01")
        door = app.objectIdentifier[ObjectIdentifier(("access-door", 16))]
        self.assertEqual(str(door.objectName), "Door 01")

    @staticmethod
    def _build_app():
        get_databus().reset()
        device = DeviceObject(
            objectName="d",
            objectIdentifier=("device", 1),
            maxApduLengthAccepted=1024,
            segmentationSupported="noSegmentation",
        )
        app = BACnetApp(device, None)
        app.add_object(
            PositiveIntegerValueObject(
                objectName="p",
                objectIdentifier=("positive-integer-value", 1),
                presentValue=5,
            )
        )
        return app

    def _indicate(self, app, request):
        request.apduInvokeID = 1
        address = ("127.0.0.1", 47808)
        apdu = decode_bacnet_ip(encode_bacnet_ip(request), address)
        app.indication(apdu, address, app.localDevice)
        return app._response

    def test_array_properties(self):
        app = self._build_app()
        app.localDevice.objectList = list(app.objectIdentifier)

        def read(index):
            return self._indicate(
                app,
                ReadPropertyRequest(
                    objectIdentifier=("device", 1),
                    propertyIdentifier="object-list",
                    propertyArrayIndex=index,
                ),
            )

        self.assertEqual(read(0).propertyValue.cast_out(Unsigned), 2)
        self.assertEqual(
            read(1).propertyValue.cast_out(ObjectIdentifier),
            ObjectIdentifier(("device", 1)),
        )
        self.assertEqual(
            read(2).propertyValue.cast_out(ObjectIdentifier),
            ObjectIdentifier(("positive-integer-value", 1)),
        )
        self.assertEqual(str(read(3).errorCode), "invalid-array-index")

    def test_unreadable_integer_is_not_stored(self):
        app = self._build_app()
        oversized = TagList([ApplicationTag(TagNumber.unsigned, b"\xff" * 100)])
        error = self._indicate(
            app,
            WritePropertyRequest(
                objectIdentifier=("positive-integer-value", 1),
                propertyIdentifier="present-value",
                propertyValue=Any(oversized),
            ),
        )
        self.assertIsInstance(error, Error)
        self.assertEqual(
            get_databus().get_value("bacnet_positiveIntegerValue_1_presentValue"), 5
        )

    def test_literal_device_name_is_kept(self):
        template = {
            "device_info": {
                "device_name": "AHU-7",
                "device_identifier": 1,
                "vendor_name": "v",
                "vendor_identifier": 15,
                "max_apdu_length_accepted": 1024,
                "segmentation_supported": "segmentedBoth",
            }
        }
        device = bacnet_server.build_device_object(template)
        self.assertEqual(str(device.objectName), "AHU-7")
