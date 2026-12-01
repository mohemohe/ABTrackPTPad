#!/usr/bin/env python3
"""Forward a registered TK053's Bluetooth digitizer reports and battery level to ABTrackPTPad."""
import argparse
import configparser
from concurrent.futures import ThreadPoolExecutor
import hmac
import logging
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import time

CONFIG = Path("/etc/abtrackptpad/proxy.conf")
KEY = Path("/etc/abtrackptpad/proxy.key")
DEVICE = Path("/var/lib/abtrackptpad/device")
HID_ID = "0005:0000248A:00008208"
ADDRESS = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")
MAGIC = b"ATP1"
BATTERY_UNAVAILABLE = 0xff


def clock():
    # CLOCK_BOOTTIME includes suspended time, including Pi suspend across a gesture.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def load_config(config_file, key_file):
    config = configparser.ConfigParser(interpolation=None)
    with config_file.open() as stream:
        config.read_file(stream)
    host = config["proxy"]["host"].strip()
    port = config["proxy"].getint("port", 41953)
    key = key_file.read_text().strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]+", host) or not 0 < port < 65536:
        raise ValueError("invalid proxy host or port")
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", key):
        raise ValueError("proxy key must contain 64 hexadecimal digits")
    return host, port, bytes.fromhex(key)


def selected_device(path):
    try:
        address = path.read_text().strip().upper()
    except FileNotFoundError:
        return None
    return address if ADDRESS.fullmatch(address) else None


def hid_matches(node, address):
    try:
        props = dict(line.split("=", 1) for line in
                     (node / "device/uevent").read_text().splitlines() if "=" in line)
    except OSError:
        return False
    return props.get("HID_ID", "").upper() == HID_ID and props.get("HID_UNIQ", "").upper() == address


def open_pad(address):
    for node in Path("/sys/class/hidraw").glob("hidraw*"):
        if not hid_matches(node, address):
            continue
        try:
            fd = os.open("/dev/" + node.name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        # Recheck the opened device's major/minor in case the node was replaced.
        dev = os.fstat(fd).st_rdev
        if hid_matches(Path(f"/sys/dev/char/{os.major(dev)}:{os.minor(dev)}"), address):
            return fd
        os.close(fd)
    return None


def bus(*args):
    try:
        result = subprocess.run(["busctl", "--system", "--timeout=2s", *args],
                                capture_output=True, text=True, timeout=3, check=False)
        return result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def bluez_device_path(address):
    return f"/org/bluez/hci0/dev_{address.replace(':', '_')}"


def bluez_battery(address):
    value = bus("get-property", "org.bluez", bluez_device_path(address), "org.bluez.Battery1", "Percentage")
    match = re.fullmatch(r"y ([0-9]{1,3})", value or "")
    if match:
        percentage = int(match[1])
        if percentage <= 100:
            return percentage
    return BATTERY_UNAVAILABLE


def bluez_connected(address, reconnect):
    """Some BlueZ configurations retain a UHID node after link loss."""
    props = ("org.bluez", bluez_device_path(address), "org.bluez.Device1")
    state = bus("get-property", *props, "Connected")
    if state == "b true":
        return True
    if reconnect and state == "b false":
        # Older BlueZ releases expose only Paired. Never create or alter a bond.
        bonded = bus("get-property", *props, "Bonded")
        if bonded is None:
            bonded = bus("get-property", *props, "Paired")
        if bonded == "b true" and bus("get-property", *props, "Trusted") == "b true":
            bus("--expect-reply=no", "call", *props, "Connect")
    return False


def resolve(host, port):
    try:
        rows = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_DGRAM)
    except OSError:
        return []
    return list(dict.fromkeys((family, addr) for family, _, _, _, addr in rows))


class Session:
    def __init__(self, key):
        self.key = key
        self.sender = secrets.token_bytes(16)
        self.nonce = None
        self.sequence = 0
        self.battery_sequence = 0
        self.old_nonces = set()

    def signed(self, kind, body):
        data = MAGIC + kind + body
        return data + hmac.digest(self.key, data, "sha256")

    def hello(self):
        return self.signed(b"H", self.sender)

    def accept(self, packet):
        if len(packet) != 69 or packet[:21] != MAGIC + b"C" + self.sender:
            return False
        if not hmac.compare_digest(packet[-32:], hmac.digest(self.key, packet[:-32], "sha256")):
            return False
        nonce = packet[21:37]
        if nonce in self.old_nonces:
            return False
        if nonce != self.nonce:
            if self.nonce is not None:
                self.old_nonces.add(self.nonce)
            self.nonce = nonce
            self.sequence = 0
            self.battery_sequence = 0
        return True

    def frame(self, kind, payload=b""):
        if self.nonce is None:
            return None
        # A lost or unsupported battery frame must not appear as a missing HID report.
        if kind == b"B":
            self.battery_sequence += 1
            sequence = self.battery_sequence
        else:
            self.sequence += 1
            sequence = self.sequence
        return self.signed(kind, self.sender + self.nonce + sequence.to_bytes(8, "big") + payload)


def stream(pad, address, destination, key, path, pool):
    """Drop input until challenged. A new socket and sender ID bound each attachment."""
    sock = None
    endpoints = []
    endpoint = None
    candidate = 0
    session = None
    reported = False
    last_loop = clock()
    next_link = next_dns = next_hello = next_keepalive = last_challenge = 0
    connection = resolution = None
    battery_read = None
    battery = None
    next_battery_read = next_battery_send = 0
    try:
        while True:
            now = clock()
            if now - last_loop > 3:
                return
            last_loop = now
            if connection and connection.done():
                if not connection.result():
                    return
                connection = None
                next_link = now + 1
            if now >= next_link and connection is None:
                if selected_device(path) != address:
                    return
                connection = pool.submit(bluez_connected, address, False)

            if battery_read and battery_read.done():
                value = battery_read.result()
                if value != battery:
                    battery = value
                    next_battery_send = 0
                battery_read = None
                next_battery_read = now + 30
            if battery_read is None and now >= next_battery_read:
                battery_read = pool.submit(bluez_battery, address)

            if resolution and resolution.done():
                new = resolution.result()
                if new:
                    endpoints[:] = new
                resolution = None
                next_dns = now + (20 if new else 3)
            if now >= next_dns and resolution is None:
                resolution = pool.submit(resolve, *destination)

            if sock and (now - last_challenge > 4 or endpoint not in endpoints):
                sock.close()
                sock = None
            if sock is None and endpoints:
                endpoint = endpoints[candidate % len(endpoints)]
                candidate += 1
                family, peer = endpoint
                sock = socket.socket(family, socket.SOCK_DGRAM)
                try:
                    sock.connect(peer)
                    sock.setblocking(False)
                except OSError:
                    sock.close()
                    sock = None
                session = Session(key)
                reported = False
                next_hello = next_keepalive = last_challenge = now

            readers = [pad, sock] if sock else [pad]
            readable, _, _ = select.select(readers, [], [], 0.12)
            try:
                if pad in readable:
                    # Bound each batch so hot input cannot starve keepalive or link checks.
                    for _ in range(64):
                        try:
                            report = os.read(pad, 256)
                        except BlockingIOError:
                            break
                        except OSError:
                            return
                        if not report:
                            return
                        if sock and session.nonce and len(report) == 21 and report[0] == 2:
                            sock.send(session.frame(b"R", report[1:]))
                            if not reported:
                                logging.info("Forwarded first TK053 digitizer report")
                                reported = True
                if sock and sock in readable:
                    previous_nonce = session.nonce
                    if session.accept(sock.recv(512)):
                        last_challenge = clock()
                        if session.nonce != previous_nonce:
                            logging.info("Authenticated Mac receiver")
                            reported = False
                            next_keepalive = next_battery_send = now
                if sock and now >= next_hello:
                    sock.send(session.hello())
                    next_hello = now + 0.5
                if sock and session.nonce and now >= next_keepalive:
                    sock.send(session.frame(b"K"))
                    next_keepalive = now + 0.4
                if sock and session.nonce and battery is not None and now >= next_battery_send:
                    next_battery_send = now + 5
                    try:
                        sock.send(session.frame(b"B", bytes([battery])))
                    except BlockingIOError:
                        pass  # Retransmit the latest sample at the next interval.
            except OSError:
                # Includes asynchronous ICMP errors when the Mac app is stopped.
                if sock:
                    sock.close()
                    sock = None
                time.sleep(0.1)
    finally:
        if battery_read:
            battery_read.cancel()
        if sock:
            sock.close()


def run(host, port, key, path):
    destination = (host, port)
    next_reconnect = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        while True:
            address = selected_device(path)
            now = clock()
            if address and bluez_connected(address, now >= next_reconnect):
                fd = open_pad(address)
                if fd is not None:
                    logging.info("Attached to registered TK053")
                    try:
                        stream(fd, address, destination, key, path, pool)
                    finally:
                        os.close(fd)
                    logging.info("Closed TK053 stream")
            if address and now >= next_reconnect:
                next_reconnect = now + 30
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--key-file", type=Path, default=KEY)
    parser.add_argument("--device-file", type=Path, default=DEVICE)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        host, port, key = load_config(args.config, args.key_file)
        run(host, port, key, args.device_file)
    except (KeyError, OSError, ValueError, configparser.Error) as error:
        # ConfigParser exceptions may include raw lines. Never log configuration text.
        raise SystemExit("Proxy configuration or device access failed: " + type(error).__name__) from None


if __name__ == "__main__":
    main()
