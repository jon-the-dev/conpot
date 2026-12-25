#!/usr/bin/env python3
"""Build the Docker image, boot it, and check that S7 and Modbus answer.

The image is run twice with the default template: as it comes, and with a
read-only root filesystem and only the writable paths the documentation names.
Ports are published on random ports of 127.0.0.1. The image, containers and
their volumes are removed afterwards.
"""

import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

S7_PORT, MODBUS_PORT = 10201, 5020
# COTP connection request for TSAP 0x0102
S7_REQUEST = bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102")
# Read one coil from unit 1, transaction 1
MODBUS_REQUEST = bytes.fromhex("000100000006010100010001")
READ_ONLY = (
    "--read-only",
    *("--tmpfs", "/tmp"),
    *("--volume", "/var/lib/conpot"),
    *("--volume", "/var/log/conpot"),
)
START_TIMEOUT = 90


def docker(*args, check=True):
    result = subprocess.run(
        ["docker", *args], check=check, capture_output=True, text=True
    )
    return (result.stdout + result.stderr).strip()


def exchange(port, request):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        sock.sendall(request)
        return sock.recv(1024)


def answers(s7_port, modbus_port):
    """Whether both protocols reply; Docker alone accepts the connection."""
    try:
        confirm = exchange(s7_port, S7_REQUEST)
        coils = exchange(modbus_port, MODBUS_REQUEST)
    except OSError:
        return False
    # COTP Connection Confirm, and a Modbus reply to our transaction
    return confirm[5:6] == b"\xd0" and coils[:2] == b"\x00\x01"


def host_port(container, port):
    return int(docker("port", container, f"{port}/tcp").rsplit(":", 1)[1])


def boot(image, options):
    """Run the image once. Raise RuntimeError if it does not serve."""
    name = f"{image}-{uuid.uuid4().hex[:6]}"
    publish = [arg for p in (S7_PORT, MODBUS_PORT) for arg in ("-p", f"127.0.0.1::{p}")]
    docker("run", "--detach", "--name", name, *publish, *options, image)
    try:
        if docker("exec", name, "id", "-u", check=False) == "0":
            raise RuntimeError("the container runs as root")
        deadline = time.monotonic() + START_TIMEOUT
        while time.monotonic() < deadline:
            running = docker("inspect", "-f", "{{.State.Running}}", name) == "true"
            if not running:
                break
            if answers(host_port(name, S7_PORT), host_port(name, MODBUS_PORT)):
                return
            time.sleep(1)
        logs = docker("logs", "--tail", "25", name, check=False)
        raise RuntimeError(f"S7 and Modbus did not both answer:\n{logs}")
    finally:
        docker("rm", "--force", "--volumes", name)


def main():
    image = f"conpot-smoke-{uuid.uuid4().hex[:8]}"
    root = Path(__file__).resolve().parent.parent
    subprocess.run(["docker", "build", "--quiet", "-t", image, str(root)], check=True)
    failed = False
    try:
        for label, options in (("default", ()), ("read-only", READ_ONLY)):
            try:
                boot(image, options)
                print(f"PASS {label}: S7 and Modbus answer")
            except RuntimeError as error:
                print(f"FAIL {label}: {error}")
                failed = True
    finally:
        docker("rmi", "--force", image)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
