# Copyright (C) 2015 MushMush Foundation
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

"""
Service support based on gaspot.py [https://github.com/sjhilt/GasPot]
Original authors: Kyle Wilhoit and Stephen Hilt
"""

import datetime
import asyncio
import logging
import random
import socket
import conpot.core as conpot_core
from conpot.core.protocol_wrapper import conpot_protocol
from conpot.utils.asyncio_serve import serve_tcp_sync_handler
from conpot.utils.networking import str_to_bytes

logger = logging.getLogger(__name__)

# 9999 indicates that the command was not understood and
# FF1B is the checksum for the 9999
AST_ERROR = "9999FF1B\n"

# Width of the product column in the reports
LABEL_WIDTH = 22


def clean_label(data):
    """Return a product label from a rename command, printable and bounded."""
    line = data.split(b"\n")[0].split(b"\r")[0]
    label = "".join(chr(byte) for byte in line if 0x20 <= byte < 0x7F)
    # A longer label is cut to 20 characters to keep a gap before the next column
    return label if len(label) <= LABEL_WIDTH else label[:20]


@conpot_protocol
class GuardianASTServer(object):
    def __init__(self, template, template_directory, args):
        # template is a dict from guardian_ast.toml (listen/device_info/time_format
        # only; tank state comes from the databus).
        self.time_format = template.get("time_format", "%m/%d/%Y %H:%M")
        self.timeout = 5
        self.server = None
        self.databus = conpot_core.get_databus()
        self.fill_offset_time = datetime.datetime.utcnow()
        logger.info("Conpot GuardianAST initialized")

    def handle(self, sock, addr):
        # Idle scanners (e.g. nmap -A) often leave a TCP connection open with no
        # further data. Without a recv timeout the handler blocks forever and
        # the session never finishes (GitHub issue #441).
        sock.settimeout(self.timeout)
        session = conpot_core.get_session(
            "guardian_ast",
            addr[0],
            addr[1],
            sock.getsockname()[0],
            sock.getsockname()[1],
        )
        logger.info(
            "New GuardianAST connection from %s:%d. (%s)", addr[0], addr[1], session.id
        )
        session.log_event(event_type="NEW_CONNECTION")
        current_time = datetime.datetime.utcnow()
        fill_start = self.fill_offset_time - datetime.timedelta(minutes=313)
        fill_stop = self.fill_offset_time - datetime.timedelta(minutes=303)

        # Read on every report, so a rename shows up in sessions already open
        def product(tank):
            return self.databus.get_value(f"product{tank}").ljust(LABEL_WIDTH)

        # Create random Numbers for the volumes
        #
        # this will crate an initial Volume and then the second value based
        # off the orig value.
        vol1 = self.databus.get_value("vol1")
        vol1tc = random.randint(vol1, vol1 + 200)
        vol2 = self.databus.get_value("vol2")
        vol2tc = random.randint(vol2, vol2 + 200)
        vol3 = self.databus.get_value("vol3")
        vol3tc = random.randint(vol3, vol3 + 200)
        vol4 = self.databus.get_value("vol4")
        vol4tc = random.randint(vol4, vol4 + 200)

        # unfilled space ULLAGE
        ullage1 = str(self.databus.get_value("ullage1"))
        ullage2 = str(self.databus.get_value("ullage2"))
        ullage3 = str(self.databus.get_value("ullage3"))
        ullage4 = str(self.databus.get_value("ullage3"))

        # Height of tank
        height1 = str(self.databus.get_value("height1")).ljust(5, "0")
        height2 = str(self.databus.get_value("height2")).ljust(5, "0")
        height3 = str(self.databus.get_value("height3")).ljust(5, "0")
        height4 = str(self.databus.get_value("height4")).ljust(5, "0")

        # Water in tank, this is a variable that needs to be low
        h2o1 = str(self.databus.get_value("h2o1")).ljust(4, "0")
        h2o2 = str(self.databus.get_value("h2o2")).ljust(4, "0")
        h2o3 = str(self.databus.get_value("h2o3")).ljust(4, "0")
        h2o4 = str(self.databus.get_value("h2o4")).ljust(4, "0")

        # Temperature of the tank, this will need to be between 50 - 60
        temp1 = str(self.databus.get_value("temp1")).ljust(5, "0")
        temp2 = str(self.databus.get_value("temp2")).ljust(5, "0")
        temp3 = str(self.databus.get_value("temp3")).ljust(5, "0")
        temp4 = str(self.databus.get_value("temp4")).ljust(5, "0")

        station = self.databus.get_value("station_name")

        # This function is to set-up up the message to be sent upon a successful I20100 command being sent
        # The final message is sent with a current date/time stamp inside of the main loop.
        def I20100():
            ret = "\nI20100\n" + str(current_time.strftime(self.time_format))
            ret += "\n\n" + station + "\n\n\n\nIN-TANK INVENTORY\n\n"
            ret += "TANK PRODUCT             VOLUME TC VOLUME   ULLAGE   HEIGHT    WATER     TEMP"
            ret += (
                "\n  1  "
                + product(1)
                + str(vol1)
                + "      "
                + str(vol1tc)
                + "     "
                + ullage1
                + "    "
                + height1
                + "     "
                + h2o1
                + "    "
                + temp1
            )
            ret += (
                "\n  2  "
                + product(2)
                + str(vol2)
                + "      "
                + str(vol2tc)
                + "     "
                + ullage2
                + "    "
                + height2
                + "     "
                + h2o2
                + "    "
                + temp2
            )
            ret += (
                "\n  3  "
                + product(3)
                + str(vol3)
                + "      "
                + str(vol3tc)
                + "     "
                + ullage3
                + "    "
                + height3
                + "     "
                + h2o3
                + "    "
                + temp3
            )
            ret += (
                "\n  4  "
                + product(4)
                + str(vol4)
                + "      "
                + str(vol4tc)
                + "     "
                + ullage4
                + "    "
                + height4
                + "     "
                + h2o4
                + "    "
                + temp4
            )
            ret += "\n"
            return ret

        ###########################################################################
        #
        # Only one Tank is listed currently in the I20200 command
        #
        ###########################################################################
        def I20200():
            ret = "\nI20200\n" + str(current_time.strftime(self.time_format))
            ret += "\n\n" + station + "\n\n\n\nDELIVERY REPORT\n\n"
            ret += (
                "T 1:"
                + product(1)
                + "\nINCREASE   DATE / TIME             GALLONS TC GALLONS WATER  TEMP DEG F  HEIGHT\n\n"
            )

            ret += (
                "      END: "
                + str(fill_stop.strftime(self.time_format))
                + "         "
                + str(vol1 + 300)
                + "       "
                + str(vol1tc + 300)
                + "   "
                + h2o1
                + "      "
                + temp1
                + "    "
                + height1
                + "\n"
            )
            ret += (
                "    START: "
                + str(fill_start.strftime(self.time_format))
                + "         "
                + str(vol1 - 300)
                + "       "
                + str(vol1tc - 300)
                + "   "
                + h2o1
                + "      "
                + temp1
                + "    "
                + str(float(height1) - 23)
                + "\n"
            )
            ret += (
                "   AMOUNT:                          "
                + str(vol1)
                + "       "
                + str(vol1tc)
                + "\n\n"
            )
            return ret

        ###########################################################################
        #
        # I20300 In-Tank Leak Detect Report
        #
        ###########################################################################
        def I20300():
            ret = "\nI20300\n" + str(current_time.strftime(self.time_format))
            ret += "\n\n" + station + "\n\n\n"
            ret += (
                "TANK 1    "
                + product(1)
                + "\n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\n"
            )
            ret += (
                "TANK 2    "
                + product(2)
                + "\n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\n"
            )
            ret += (
                "TANK 3    "
                + product(3)
                + "\n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\n"
            )
            ret += (
                "TANK 4    "
                + product(4)
                + "\n    TEST STATUS: OFF\nLEAK DATA NOT AVAILABLE ON THIS TANK\n\n"
            )
            return ret

        ###########################################################################
        # Shift report command I20400 only one item in report at this time,
        # but can always add more if needed
        ###########################################################################
        def I20400():
            ret = "\nI20400\n" + str(current_time.strftime(self.time_format))
            ret += "\n\n" + station + "\n\n\n\nSHIFT REPORT\n\n"
            ret += "SHIFT 1 TIME: 12:00 AM\n\nTANK PRODUCT\n\n"
            ret += (
                "  1  "
                + product(1)
                + " VOLUME TC VOLUME  ULLAGE  HEIGHT  WATER   TEMP\n"
            )
            ret += (
                "SHIFT  1 STARTING VALUES      "
                + str(vol1)
                + "     "
                + str(vol1tc)
                + "    "
                + ullage1
                + "   "
                + height1
                + "   "
                + h2o1
                + "    "
                + temp1
                + "\n"
            )
            ret += (
                "         ENDING VALUES        "
                + str(vol1 + 940)
                + "     "
                + str(vol1tc + 886)
                + "    "
                + str(int(ullage1) + 345)
                + "   "
                + str(float(height1) + 53)
                + "  "
                + h2o1
                + "    "
                + temp1
                + "\n"
            )
            ret += "         DELIVERY VALUE          0\n"
            ret += "         TOTALS                940\n\n"
            return ret

        ###########################################################################
        # I20500 In-Tank Status Report
        ###########################################################################
        def I20500():
            ret = "\nI20500\n" + str(current_time.strftime(self.time_format))
            ret += "\n\n\n" + station + "\n\n\n"
            ret += "TANK   PRODUCT                 STATUS\n\n"
            ret += "  1    " + product(1) + "  NORMAL\n\n"
            ret += "  2    " + product(2) + "  HIGH WATER ALARM\n"
            ret += "                               HIGH WATER WARNING\n\n"
            ret += "  3    " + product(3) + "  NORMAL\n\n"
            ret += "  4    " + product(4) + "  NORMAL\n\n"
            return ret

        try:
            while True:
                try:
                    # Get the initial data
                    request = sock.recv(4096)
                    # The connection has been closed
                    if not request:
                        break
                    while not (b"\n" in request or b"00" in request):
                        chunk = sock.recv(4096)
                        # b"" means the peer closed, the cap stops unterminated floods
                        if not chunk or len(request) > 65536:
                            request = b""
                            break
                        request += chunk
                    if not request:
                        break
                    # Accept real SOH (\x01) or the literal "^A" typed in telnet/ncat
                    # thanks John(achillean) for the help
                    if request[:1] == b"\x01":
                        cmd = request[1:7].decode()  # strip ^A and \n out
                    elif request[:2] == b"^A":
                        cmd = request[2:8].decode()
                    else:
                        logger.info(
                            "Non ^A command attempt %s:%d. (%s)",
                            addr[0],
                            addr[1],
                            session.id,
                        )
                        break
                    # if request is less than 6, than do nothing
                    if len(request) < 6:
                        logger.info(
                            "Invalid command attempt %s:%d. (%s)",
                            addr[0],
                            addr[1],
                            session.id,
                        )
                        break

                    cmds = {
                        "I20100": I20100,
                        "I20200": I20200,
                        "I20300": I20300,
                        "I20400": I20400,
                        "I20500": I20500,
                    }
                    response = None
                    decoded = {}
                    if cmd in cmds:
                        logger.info(
                            "%s command attempt %s:%d. (%s)",
                            cmd,
                            addr[0],
                            addr[1],
                            session.id,
                        )
                        response = cmds[cmd]()
                    elif cmd.startswith("S6020"):
                        if cmd in ("S60200", "S60201", "S60202", "S60203", "S60204"):
                            name = request.partition(cmd.encode())[2]
                            label = clean_label(name)
                            decoded["label"] = label
                            # Tank 0 renames every tank
                            tanks = range(1, 5) if cmd[5] == "0" else cmd[5]
                            for tank in tanks:
                                self.databus.set_value(f"product{tank}", label)
                            logger.info(
                                "%s: %s command attempt %s:%d. (%s)",
                                cmd,
                                label,
                                addr[0],
                                addr[1],
                                session.id,
                            )
                        else:
                            response = AST_ERROR
                    else:
                        response = AST_ERROR
                        # log what was entered
                        logger.info(
                            "%s command attempt %s:%d. (%s)",
                            request,
                            addr[0],
                            addr[1],
                            session.id,
                        )
                    if response:
                        sock.send(str_to_bytes(response))
                    session.log_event(
                        event_type="AST {0}".format(cmd),
                        request=request,
                        response=response,
                        **decoded,
                    )
                except socket.timeout:
                    logger.debug(
                        "Socket timeout, remote: %s:%d. (%s)",
                        addr[0],
                        addr[1],
                        session.id,
                    )
                    break
                except Exception as e:
                    logger.exception("Unknown Error: {}".format(str(e)))
                    break
        finally:
            logger.info(
                "GuardianAST client disconnected %s:%d. (%s)",
                addr[0],
                addr[1],
                session.id,
            )
            session.log_event(event_type="CONNECTION_LOST")
            sock.close()

    async def start(self, host, port):
        self.host = host
        self.port = port
        self._stop = asyncio.Event()
        self._ready = asyncio.Event()
        logger.info("GuardianAST server started on: {0}".format((host, port)))
        await serve_tcp_sync_handler(
            host,
            port,
            self,
            stop_event=self._stop,
            ready_event=self._ready,
            name="GuardianASTServer",
        )

    def stop(self):
        if hasattr(self, "_stop"):
            self._stop.set()
