import errno
import hmac
import logging
import logging.handlers
import os
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import select
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import sender


ADDRESS = "AA:BB:CC:DD:EE:FF"
NODE = "hidraw0"


def wait_for(condition, timeout=2.0, message="condition"):
    deadline = time.perf_counter() + timeout
    while True:
        value = condition()
        if value:
            return value
        if time.perf_counter() >= deadline:
            raise AssertionError("timed out waiting for " + message)
        time.sleep(0.001)


def challenge(session, nonce, key):
    data = b"ATP1C" + session.sender + nonce
    return data + hmac.digest(key, data, "sha256")


def make_payload(scan, count=1, tip=True, button=False):
    payload = bytearray(20)
    if count:
        payload[0] = 2 if tip else 0
    payload[16:18] = scan.to_bytes(2, "big")
    payload[18] = count
    payload[19] = 1 if button else 0
    return bytes(payload)


def neutral_payload(payload):
    return bytes(16) + payload[16:18] + bytes(2)


def wait_for_report(mac, payload, timeout=2.0):
    def find_report():
        for stamp, report in mac.reports():
            if report == payload:
                return stamp
        return None

    return wait_for(find_report, timeout, "report " + payload.hex())


def report_count(mac, payload):
    return sum(1 for _stamp, report in mac.reports() if report == payload)


class FakeMacSession:
    def __init__(self, peer, sender_id, now):
        self.peer = peer
        self.sender = sender_id
        self.nonce = os.urandom(16)
        self.last_activity = now
        self.sequence = None
        self.battery_sequence = None
        self.await_release = False

    def matches(self, peer, sender_id):
        return self.peer == peer and self.sender == sender_id


class FakeMac:
    """Threaded localhost UDP receiver mirroring Sources/Engine/ProxyReceiver.swift."""

    def __init__(self, key, timeout=2.0):
        self.key = key
        self.timeout = timeout
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.setblocking(False)
        self.port = self._socket.getsockname()[1]

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.session = None
        self._connected = []
        self._disconnected = []
        self._reports = []
        self._report_details = []
        self._keepalives = []
        self._hellos = []
        self._hello_details = []
        self._batteries = []
        self._challenges = []
        self._frames = []
        self._resets = []
        self._errors = []
        self._expire_before_input = False
        self._expire_before_input_session = None
        self._challenges_held = False
        self._held_challenges = []

        self.thread = threading.Thread(target=self._run, name="FakeMac", daemon=True)
        self.thread.start()

    def stop(self):
        self._stop.set()
        self.thread.join(2)
        if self.thread.is_alive():
            try:
                self._socket.close()
            except OSError:
                pass
            self.thread.join(1)
        if self.thread.is_alive():
            raise RuntimeError("FakeMac thread did not stop")

    def expire_before_next_input(self):
        with self._lock:
            self._expire_before_input = True
            self._expire_before_input_session = self.session

    def hold_challenges(self):
        with self._lock:
            self._challenges_held = True

    def release_challenges(self):
        with self._lock:
            self._challenges_held = False
            held = self._held_challenges
            self._held_challenges = []
            for peer, sender_id in held:
                self._challenge_locked(peer, sender_id, time.perf_counter())

    def _run(self):
        try:
            while not self._stop.is_set():
                try:
                    readable, _writable, _error = select.select([self._socket], [], [], 0.005)
                except (OSError, ValueError):
                    if self._stop.is_set():
                        break
                    raise
                self._expire(time.perf_counter())
                if not readable:
                    continue
                for _ in range(32):
                    try:
                        packet, peer = self._socket.recvfrom(98)
                    except BlockingIOError:
                        break
                    self._handle(packet, peer)
        except Exception as error:
            if not self._stop.is_set():
                with self._lock:
                    self._errors.append(error)
        finally:
            try:
                self._socket.close()
            except OSError:
                pass

    def _expire(self, now):
        with self._lock:
            self._expire_locked(now)

    def _expire_locked(self, now):
        session = self.session
        if session is not None and now - session.last_activity >= self.timeout:
            was_connected = session.sequence is not None
            self.session = None
            if was_connected:
                self._resets.append(now)
                self._disconnected.append(now)

    def _handle(self, packet, peer):
        if len(packet) not in (53, 77, 78, 97):
            return
        body = packet[:-32]
        if not body.startswith(b"ATP1"):
            return
        signature = hmac.digest(self.key, body, "sha256")
        if not hmac.compare_digest(packet[-32:], signature):
            return

        now = time.perf_counter()
        kind = body[4]
        sender_id = body[5:21]
        with self._lock:
            self._expire_locked(now)
            if kind == 0x48 and len(packet) == 53:  # H
                self._hellos.append((now, sender_id))
                self._hello_details.append((now, sender_id, peer))
                self._challenge_locked(peer, sender_id, now)
            elif kind in (0x4b, 0x52, 0x42):  # K, R, B
                expected_length = {0x4b: 77, 0x52: 97, 0x42: 78}[kind]
                if len(packet) != expected_length:
                    return
                if self._expire_before_input and kind != 0x42:
                    self._expire_before_input = False
                    expiring = self.session
                    target = self._expire_before_input_session
                    self._expire_before_input_session = None
                    if expiring is not None and expiring is target:
                        expiring.last_activity = now - self.timeout - 0.001
                        self._expire_locked(now)
                self._frames.append((now, bytes([kind])))
                session = self.session
                if (session is None or not session.matches(peer, sender_id) or
                        body[21:37] != session.nonce):
                    return
                sequence = int.from_bytes(body[37:45], "big")
                if kind == 0x42:
                    self._accept_battery_locked(session, sequence, body[45], now)
                else:
                    report = body[45:65] if kind == 0x52 else None
                    if report is not None and report[18] > 4:
                        return
                    self._accept_input_locked(session, sequence, report, now)

    def _challenge_locked(self, peer, sender_id, now):
        if self._challenges_held:
            held = (peer, sender_id)
            if held not in self._held_challenges:
                self._held_challenges.append(held)
            return
        session = self.session
        if session is None or not session.matches(peer, sender_id):
            if session is not None and session.sequence is not None:
                return
            session = FakeMacSession(peer, sender_id, now)
            self.session = session
        response = b"ATP1C" + sender_id + session.nonce
        response += hmac.digest(self.key, response, "sha256")
        try:
            self._socket.sendto(response, peer)
        except OSError:
            return
        self._challenges.append((now, session.nonce))

    def _accept_battery_locked(self, session, sequence, value, now):
        if session.sequence is None or not (value <= 100 or value == 255):
            return
        if session.battery_sequence is not None and sequence <= session.battery_sequence:
            return
        session.battery_sequence = sequence
        self._batteries.append((now, value))

    def _accept_input_locked(self, session, sequence, report, now):
        previous = session.sequence
        if previous is not None and sequence <= previous:
            return
        session.sequence = sequence
        session.last_activity = now
        if previous is not None and sequence - previous > 1:
            session.await_release = True
            self._resets.append(now)
        elif previous is None:
            self._connected.append(now)
        if report is None:
            self._keepalives.append(now)
            return
        if session.await_release:
            count = report[18]
            touching = any(report[index * 4] & 2 for index in range(count))
            if not touching and not (report[19] & 1):
                session.await_release = False
            return
        accepted = bytes(report)
        self._reports.append((now, accepted))
        self._report_details.append((now, sequence, accepted))

    def reports(self):
        with self._lock:
            return list(self._reports)

    def report_details(self):
        with self._lock:
            return list(self._report_details)

    def keepalives(self):
        with self._lock:
            return list(self._keepalives)

    def hellos(self):
        with self._lock:
            return list(self._hellos)

    def hello_details(self):
        with self._lock:
            return list(self._hello_details)

    def batteries(self):
        with self._lock:
            return list(self._batteries)

    def connected_events(self):
        with self._lock:
            return list(self._connected)

    def disconnected_events(self):
        with self._lock:
            return list(self._disconnected)

    def challenge_nonces(self):
        with self._lock:
            return [nonce for _stamp, nonce in self._challenges]

    def challenge_events(self):
        with self._lock:
            return list(self._challenges)

    def frames(self):
        with self._lock:
            return list(self._frames)

    def resets(self):
        with self._lock:
            return list(self._resets)

    def errors(self):
        with self._lock:
            return list(self._errors)


class FakeWatcher:
    def __init__(self):
        self._read_fd, self._write_fd = os.pipe()
        os.set_blocking(self._read_fd, False)
        self._lock = threading.Lock()
        self._names = []
        self._masks = {}
        self.event_masks = {}
        self._closed = False

    def fileno(self):
        return None if self._closed else self._read_fd

    def notify(self, names, masks=None):
        if isinstance(names, str):
            names = [names]
        with self._lock:
            if self._closed:
                raise ValueError("watcher is closed")
            for name in names:
                if isinstance(masks, dict):
                    mask = masks.get(name, sender.IN_CREATE)
                elif masks is None:
                    mask = sender.IN_CREATE | sender.IN_ATTRIB
                else:
                    mask = masks
                self._names.append(name)
                self._masks[name] = self._masks.get(name, 0) | mask
            stamp = time.perf_counter()
            os.write(self._write_fd, b"x")
            return stamp

    def drain(self):
        while True:
            try:
                if not os.read(self._read_fd, 4096):
                    break
            except BlockingIOError:
                break
        with self._lock:
            names = set(self._names)
            masks = dict(self._masks)
            self._names.clear()
            self._masks.clear()
            self.event_masks = masks
        return names

    def close(self):
        if self._closed:
            return
        self._closed = True
        for fd in (self._read_fd, self._write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class FakePad:
    """Datagram-backed hidraw model preserving report boundaries for each open reader."""

    def __init__(self):
        self._lock = threading.Lock()
        self._open_condition = threading.Condition(self._lock)
        self._reader_fd = None
        self._writer = None
        self._open_count = 0
        self._dropped_count = 0

    @property
    def open_count(self):
        with self._lock:
            return self._open_count

    @property
    def dropped_count(self):
        with self._lock:
            return self._dropped_count

    def wait_for_open(self, open_count, timeout=1.5):
        deadline = time.perf_counter() + timeout
        with self._open_condition:
            while self._open_count <= open_count:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    return False
                self._open_condition.wait(remaining)
            return True

    def open(self):
        reader = None
        writer = None
        try:
            reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            reader.setblocking(False)
            writer.setblocking(False)
            read_fd = reader.detach()
        except Exception:
            if reader is not None:
                reader.close()
            if writer is not None:
                writer.close()
            raise
        with self._open_condition:
            old_writer = self._writer
            self._reader_fd = read_fd
            self._writer = writer
            self._open_count += 1
            self._open_condition.notify_all()
        if old_writer is not None:
            self._close_writer(old_writer)
        return read_fd

    @staticmethod
    def _close_writer(writer):
        try:
            writer.close()
        except OSError:
            pass

    def write(self, report):
        stamp = time.perf_counter()
        with self._lock:
            writer = self._writer
            if writer is None:
                self._dropped_count += 1
                return stamp
            try:
                writer.send(report)
            except BlockingIOError:
                self._dropped_count += 1
            except OSError:
                self._dropped_count += 1
                self._close_writer(writer)
                if self._writer is writer:
                    self._writer = None
                    self._reader_fd = None
        return stamp

    def close(self):
        with self._lock:
            writer = self._writer
            self._reader_fd = None
            self._writer = None
            if writer is not None:
                self._close_writer(writer)


class SlowSubmitPool:
    def __init__(self, delay=0.015, max_workers=4):
        self.delay = delay
        self._executor = ThreadPoolExecutor(max_workers=max_workers)

    def submit(self, fn, *args, **kwargs):
        time.sleep(self.delay)
        return self._executor.submit(fn, *args, **kwargs)

    def shutdown(self, wait=True, **kwargs):
        return self._executor.shutdown(wait=wait, **kwargs)


class SendBlocker:
    def __init__(self):
        self._lock = threading.Lock()
        self._armed = []
        self._blocked = []
        self._sends = []
        self.on_blocked = None

    def arm_once(self, kind):
        with self._lock:
            self._armed.append(kind)

    def note_send(self, frame):
        if not frame.startswith(sender.MAGIC):
            return
        with self._lock:
            self._sends.append((frame[4:5], time.perf_counter()))

    def should_block(self, frame):
        if not frame.startswith(sender.MAGIC):
            return False
        kind = frame[4:5]
        with self._lock:
            if kind not in self._armed:
                return False
            self._armed.remove(kind)
            self._blocked.append((kind, time.perf_counter()))
        callback = self.on_blocked
        if callback is not None:
            callback(kind, frame)
        return True

    def blocked_count(self, kind):
        with self._lock:
            return sum(1 for blocked, _stamp in self._blocked if blocked == kind)

    def blocked_times(self, kind):
        with self._lock:
            return [stamp for blocked, stamp in self._blocked if blocked == kind]

    def send_times(self, kind):
        with self._lock:
            return [stamp for sent, stamp in self._sends if sent == kind]


class BlockableSocket(socket.socket):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.send_blocker = None

    def send(self, data, *args):
        blocker = self.send_blocker
        if blocker is not None:
            blocker.note_send(data)
            if blocker.should_block(data):
                raise BlockingIOError("injected blocked send")
        return super().send(data, *args)


class ProxyHarness:
    def __init__(self, link_state=True, battery=80, mac_timeout=2.0, device_error_once=False,
                 pool=None, resolve_gate=None):
        self.key = bytes(range(32))
        self.address = ADDRESS
        self.mac = FakeMac(self.key, timeout=mac_timeout)
        self.watcher = FakeWatcher()
        self.pad = FakePad()
        self.pool = pool if pool is not None else ThreadPoolExecutor(max_workers=4)

        self._lock = threading.Lock()
        self._openable = False
        self._link_state = link_state
        self._battery = battery
        self._device_error_once = device_error_once
        self._fail_next_named_open = False
        self._open_attempts = []
        self._pads = {ADDRESS: self.pad}
        self._resolve_gate = resolve_gate
        self.event_only = True

        self._patches = ExitStack()
        for target, replacement in (
            ("sender.resolve", self._resolve),
            ("sender.selected_device", self._selected_device),
            ("sender.open_pad", self._open_pad),
            ("sender.bluez_link_state", self._bluez_link_state),
            ("sender.bluez_battery", self._bluez_battery),
            ("sender.bluez_connected", self._bluez_connected),
            ("sender.bus", self._bus),
        ):
            self._patches.enter_context(patch(target, replacement))

        self.proxy = sender.Proxy(("localhost", 1), self.key, None, self.pool, self.watcher)
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.proxy.run_forever, args=(self.stop_event,),
                                       name="Proxy-under-test", daemon=True)
        self._started = False
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, _exc_type, _exc, _traceback):
        self.close()
        return False

    def start(self):
        self._started = True
        self.thread.start()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self.stop_event.set()
        if self._started:
            self.thread.join(3)
        self.proxy.close()
        self.pool.shutdown(wait=True)
        self._patches.close()
        self.watcher.close()
        for pad in self._pads.values():
            pad.close()
        self.mac.stop()
        if self._started and self.thread.is_alive():
            raise RuntimeError("proxy thread did not stop")

    def _resolve(self, _host, _port):
        if self._resolve_gate is not None:
            self._resolve_gate.wait()
        return [(socket.AF_INET, ("127.0.0.1", self.mac.port))]

    def _selected_device(self, _path):
        with self._lock:
            if self._device_error_once:
                self._device_error_once = False
                raise RuntimeError("injected test failure")
            return self.address

    def _open_pad(self, address, name=None):
        with self._lock:
            self._open_attempts.append((address, name))
            pad = self._pads.get(address)
            if address != self.address or not self._openable or pad is None:
                return None
            if self.event_only and name is None:
                return None
            if name is not None and self._fail_next_named_open:
                self._fail_next_named_open = False
                return None
        return pad.open()

    def _bus(self, *_args):
        raise AssertionError("busctl must not run in Proxy integration tests")

    def _bluez_link_state(self, _address):
        with self._lock:
            return self._link_state

    def _bluez_battery(self, _address):
        return self._battery

    def _bluez_connected(self, _address, _reconnect):
        return False

    def set_openable(self, openable):
        with self._lock:
            self._openable = openable

    def set_link_state(self, linked):
        with self._lock:
            self._link_state = linked

    def fail_next_named_open(self):
        with self._lock:
            self._fail_next_named_open = True

    def set_address(self, address):
        with self._lock:
            self.address = address

    def add_pad(self, address):
        pad = FakePad()
        with self._lock:
            self._pads[address] = pad
        return pad

    def open_attempts(self):
        with self._lock:
            return list(self._open_attempts)


def wait_for_nonce(harness):
    return wait_for(lambda: (harness.proxy.session is not None and
                             harness.proxy.session.nonce is not None),
                    2.5, "sender to learn a challenge nonce")


def wake_and_measure(harness, payload, node=NODE):
    harness.set_openable(True)
    open_count = harness.pad.open_count
    start = harness.watcher.notify(node, sender.IN_CREATE | sender.IN_ATTRIB)
    if not harness.pad.wait_for_open(open_count, 1.5):
        raise AssertionError("timed out waiting for pad reader to open after watcher event")
    harness.pad.write(b"\x02" + payload)
    stamp = wait_for_report(harness.mac, payload)
    return stamp - start


def wake_and_measure_with_ready_report(harness, payload, node=NODE):
    harness.set_openable(True)
    open_count = harness.pad.open_count
    original_open = harness.pad.open
    injected = False

    def open_with_report():
        nonlocal injected
        fd = original_open()
        if not injected:
            injected = True
            harness.pad.write(b"\x02" + payload)
        return fd

    harness.pad.open = open_with_report
    try:
        start = harness.watcher.notify(node, sender.IN_CREATE | sender.IN_ATTRIB)
        if not harness.pad.wait_for_open(open_count, 1.5):
            raise AssertionError("timed out waiting for pad reader to open after watcher event")
        stamp = wait_for_report(harness.mac, payload)
        return stamp - start
    finally:
        try:
            delattr(harness.pad, "open")
        except AttributeError:
            pass


def detach_pad(harness, node=NODE):
    if harness.proxy.pad is None:
        raise AssertionError("pad was not open before detach")
    harness.set_openable(False)
    harness.watcher.notify(node, sender.IN_DELETE)
    wait_for(lambda: harness.proxy.pad is None, 1.5, "pad to close")
    wait_for(lambda: not harness.proxy.linked, 1.5, "link state to drop")


def wait_for_proxy_background_idle(harness, timeout=1.5):
    return wait_for(lambda: (harness.proxy.resolution is None and
                             harness.proxy.registration_read is None and
                             harness.proxy.link_poll is None and
                             harness.proxy.battery_read is None and
                             harness.proxy.reconnect is None and
                             not harness.proxy.battery_refresh_pending),
                    timeout, "proxy background work to finish")


def wait_for_proxy_select(harness, timeout=1.5, required_fd=None,
                          minimum_timeout=0.04):
    watcher_fd = harness.watcher.fileno()
    entries = []
    real_select = select.select

    def select_spy(readers, writers, errors, select_timeout=None):
        entry = None
        if watcher_fd in readers and (required_fd is None or required_fd in readers):
            entry = [time.perf_counter(), select_timeout, True]
            entries.append(entry)
        try:
            return real_select(readers, writers, errors, select_timeout)
        finally:
            if entry is not None:
                entry[2] = False

    def settled():
        if not entries:
            return False
        stamp, select_timeout, active = entries[-1]
        if not active:
            return False
        if select_timeout is not None and select_timeout < minimum_timeout:
            return False
        return time.perf_counter() - stamp >= 0.005

    with patch.object(select, "select", select_spy):
        wait_for(settled, timeout, "proxy to settle into select")
        return entries[-1][0]


def defer_periodic_proxy_work(harness, delay=10):
    deadline = sender.clock() + delay
    proxy = harness.proxy
    proxy.next_hello = max(proxy.next_hello, deadline)
    proxy.next_link_poll = max(proxy.next_link_poll, deadline)
    proxy.next_rescan = max(proxy.next_rescan, deadline)
    proxy.next_dns = max(proxy.next_dns, deadline)
    proxy.next_registration_read = max(proxy.next_registration_read, deadline)
    proxy.next_battery_read = max(proxy.next_battery_read, deadline)
    proxy.next_reconnect = max(proxy.next_reconnect, deadline)


def wait_for_quiet_proxy_select(harness, timeout=1.5, required_fd=None,
                                minimum_timeout=0.04):
    wait_for_proxy_background_idle(harness, timeout=timeout)
    defer_periodic_proxy_work(harness)
    entry = wait_for_proxy_select(harness, timeout=timeout, required_fd=required_fd,
                                  minimum_timeout=minimum_timeout)
    defer_periodic_proxy_work(harness)
    return entry


def inotify_event(mask, name, padding=1):
    raw = os.fsencode(name)
    length = len(raw) + padding if raw else 0
    return (sender.INOTIFY_EVENT.pack(1, mask, 0, length) +
            raw + bytes(padding if raw else 0))


class ProtocolTests(unittest.TestCase):
    def test_challenge_rotation_and_replay(self):
        key = bytes(range(32))
        session = sender.Session(key)
        self.assertIsNone(session.frame(b"K"))
        self.assertIsNone(session.frame(b"B", b"\xff"))
        self.assertEqual(len(session.hello()), 53)
        challenges = []
        for value in (1, 2):
            data = b"ATP1C" + session.sender + bytes([value]) * 16
            challenges.append(data + hmac.digest(key, data, "sha256"))
        first, second = challenges
        self.assertFalse(session.accept(first[:-1]))
        self.assertFalse(session.accept(first[:-32] + bytes(32)))
        self.assertTrue(session.accept(first))
        packet = session.frame(b"R", bytes(range(20)))
        self.assertEqual(packet[:-32], b"ATP1R" + first[5:37] + (1).to_bytes(8, "big") + bytes(range(20)))
        self.assertEqual(packet[-32:], hmac.digest(key, packet[:-32], "sha256"))
        battery = session.frame(b"B", bytes([52]))
        self.assertEqual(battery[:-32], b"ATP1B" + first[5:37] + (1).to_bytes(8, "big") + bytes([52]))
        self.assertEqual(battery[-32:], hmac.digest(key, battery[:-32], "sha256"))
        self.assertTrue(session.accept(first))
        self.assertEqual(session.frame(b"B", b"\x00")[37:45], (2).to_bytes(8, "big"))
        self.assertEqual(session.frame(b"K")[37:45], (2).to_bytes(8, "big"))
        self.assertTrue(session.accept(second))
        self.assertFalse(session.accept(first))
        self.assertEqual(session.frame(b"K")[37:45], (1).to_bytes(8, "big"))
        self.assertEqual(session.frame(b"B", b"\xff")[37:45], (1).to_bytes(8, "big"))

    def test_old_nonces_stay_bounded(self):
        key = bytes(range(32))
        session = sender.Session(key)
        for index in range(1105):
            self.assertTrue(session.accept(challenge(session, index.to_bytes(16, "big"), key)))
            self.assertLessEqual(len(session.old_nonces), 1024)
        self.assertEqual(len(session.old_nonces), 1024)
        self.assertNotIn((0).to_bytes(16, "big"), session.old_nonces)
        self.assertIn((1103).to_bytes(16, "big"), session.old_nonces)

    def test_clock_is_monotonic_float(self):
        first = sender.clock()
        second = sender.clock()
        self.assertIsInstance(first, float)
        self.assertLessEqual(first, second)

    def test_parse_inotify_events_filters_names_and_padding(self):
        data = b"".join((
            inotify_event(sender.IN_CREATE, "hidraw1", padding=5),
            inotify_event(sender.IN_CREATE, "not-a-pad", padding=3),
            inotify_event(sender.IN_ATTRIB, "hidraw2", padding=9),
            inotify_event(sender.IN_MOVED_TO, "hidraw", padding=1),
            inotify_event(sender.IN_DELETE, ""),
        ))
        names, overflow = sender.parse_inotify_events(data)
        self.assertEqual(names, {"hidraw", "hidraw1", "hidraw2"})
        self.assertFalse(overflow)

    def test_parse_inotify_events_reports_queue_overflow(self):
        data = inotify_event(sender.IN_Q_OVERFLOW, "")
        names, overflow = sender.parse_inotify_events(data)
        self.assertEqual(names, set())
        self.assertTrue(overflow)

    def test_hidraw_requires_bluetooth_and_registered_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            node = Path(tmp)
            (node / "device").mkdir()
            file = node / "device/uevent"
            address = "AA:BB:CC:DD:EE:FF"
            file.write_text(f"HID_ID={sender.HID_ID}\nHID_UNIQ={address.lower()}\n")
            self.assertTrue(sender.hid_matches(node, address))
            self.assertFalse(sender.hid_matches(node, "00:11:22:33:44:55"))
            file.write_text(f"HID_ID=0003:0000248A:00008208\nHID_UNIQ={address}\n")
            self.assertFalse(sender.hid_matches(node, address))


class ConnectionTests(unittest.TestCase):
    @patch("sender.bus")
    def test_battery_reads_selected_device_and_validates_byte(self, bus):
        for value, expected in (("y 0", 0), ("y 57", 57), ("y 100", 100),
                                ("y 101", 255), ("y -1", 255), ("u 30", 255), (None, 255)):
            with self.subTest(value=value):
                bus.return_value = value
                self.assertEqual(sender.bluez_battery("01:23:45:67:89:AB"), expected)
                bus.assert_called_with("get-property", "org.bluez", "/org/bluez/hci0/dev_01_23_45_67_89_AB",
                                       "org.bluez.Battery1", "Percentage")

    @patch("sender.bus")
    def test_link_state_triages_true_false_and_query_failure(self, bus):
        for value, expected in (("b true", True), ("b false", False), ("", None), (None, None)):
            with self.subTest(value=value):
                bus.return_value = value
                self.assertIs(sender.bluez_link_state("01:23:45:67:89:AB"), expected)

    @patch("sender.bus")
    def test_reconnect_requires_trusted_bond(self, bus):
        addr = "AA:BB:CC:DD:EE:FF"
        bus.side_effect = ["b false", None, "b true", "b false"]
        self.assertFalse(sender.bluez_connected(addr, True))
        self.assertEqual(bus.call_count, 4)
        self.assertNotIn("Connect", bus.call_args.args)
        bus.reset_mock()
        bus.side_effect = ["b false", "b true", "b true", ""]
        self.assertFalse(sender.bluez_connected(addr, True))
        self.assertEqual(bus.call_args.args[-1], "Connect")
        self.assertIn("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF", bus.call_args.args)

    def test_open_pad_treats_permission_error_as_unavailable(self):
        with patch("sender.hid_matches", return_value=True), \
                patch("sender.os.open", side_effect=PermissionError(13, "Permission denied")):
            self.assertIsNone(sender.open_pad(ADDRESS, NODE))

    def test_open_pad_closes_fd_when_post_open_validation_raises(self):
        real_open = os.open
        opened = []
        checks = []

        def devnull_open(_path, _flags, *_args):
            fd = real_open(os.devnull, os.O_RDONLY)
            opened.append(fd)
            return fd

        def flaky_matches(_node, _address):
            checks.append(True)
            if len(checks) == 1:
                return True
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid")

        try:
            with patch("sender.hid_matches", side_effect=flaky_matches), \
                    patch("sender.os.open", side_effect=devnull_open):
                try:
                    sender.open_pad(ADDRESS, NODE)
                except UnicodeDecodeError:
                    pass
            self.assertEqual(len(opened), 1)
            with self.assertRaises(OSError):
                os.fstat(opened[0])
        finally:
            for fd in opened:
                try:
                    os.close(fd)
                except OSError:
                    pass


class ProxyRegistrationTests(unittest.TestCase):
    def test_periodic_reads_use_pool_singleflight_cadence_and_close_cancels(self):
        pool = Mock()
        calls = []

        def submit(fn, *args):
            future = Future()
            calls.append((fn, args, future))
            return future

        pool.submit.side_effect = submit
        proxy = sender.Proxy(("localhost", 41953), bytes(32), None, pool, None)
        self.addCleanup(proxy.close)
        proxy._registration_initialized = True
        proxy.next_registration_read = 0

        proxy._maintain_registration(0)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][0], sender.selected_device)
        self.assertEqual(calls[0][1], (None,))
        first = calls[0][2]
        self.assertIs(proxy.registration_read, first)

        proxy._maintain_registration(0.2)
        self.assertEqual(len(calls), 1)

        first.set_result(None)
        proxy._finish_futures(0.3)
        self.assertIsNone(proxy.registration_read)
        proxy._maintain_registration(0.4)
        self.assertEqual(len(calls), 1)
        proxy._maintain_registration(1.1)
        self.assertEqual(len(calls), 2)

        second = calls[1][2]
        proxy.close()
        self.assertTrue(second.cancelled())
        self.assertIsNone(proxy.registration_read)


class ProxyBatteryTests(unittest.TestCase):
    def test_battery_read_repeats_every_30_seconds_while_registered(self):
        pool = Mock()
        calls = []

        def submit(fn, *args):
            future = Future()
            calls.append((fn, args, future))
            return future

        pool.submit.side_effect = submit
        proxy = sender.Proxy(("localhost", 41953), bytes(32), None, pool, None)
        self.addCleanup(proxy.close)
        proxy.address = ADDRESS
        proxy.next_reconnect = 1000
        proxy.next_battery_read = 0

        proxy._manage_bluez(0)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][0], sender.bluez_battery)
        self.assertEqual(calls[0][1], (ADDRESS,))

        calls[0][2].set_result(52)
        proxy._finish_futures(1)
        self.assertEqual(proxy.next_battery_read, 31)
        self.assertIsNone(proxy.battery_read)

        proxy._manage_bluez(30)
        self.assertEqual(len(calls), 1)
        proxy._manage_bluez(31)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[1][0], sender.bluez_battery)

    def test_wake_battery_refresh_survives_inflight_read_completion(self):
        pool = Mock()
        calls = []

        def submit(fn, *args):
            future = Future()
            calls.append((fn, args, future))
            return future

        pool.submit.side_effect = submit
        proxy = sender.Proxy(("localhost", 41953), bytes(32), None, pool, None)
        self.addCleanup(proxy.close)
        proxy.address = ADDRESS
        proxy.next_reconnect = 1000
        proxy.next_battery_read = 0

        proxy._manage_bluez(0)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][0], sender.bluez_battery)
        first = calls[0][2]
        first.set_running_or_notify_cancel()

        proxy._set_linked(True, 1)
        self.assertEqual(len(calls), 1)

        first.set_result(52)
        proxy._finish_futures(2)
        proxy._manage_bluez(2)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[1][0], sender.bluez_battery)
        self.assertEqual(calls[1][1], (ADDRESS,))

    def test_battery_read_completed_during_refresh_replacement_is_consumed(self):
        key = bytes(32)
        pool = Mock()
        calls = []

        def submit(fn, *args):
            future = Future()
            calls.append((fn, args, future))
            return future

        pool.submit.side_effect = submit
        proxy = sender.Proxy(("localhost", 41953), key, None, pool, None)
        self.addCleanup(proxy.close)
        proxy.address = ADDRESS
        proxy.next_reconnect = 1000
        proxy.next_battery_read = 0

        proxy._manage_bluez(0)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][0], sender.bluez_battery)
        first = calls[0][2]
        self.assertTrue(first.set_running_or_notify_cancel())

        proxy._request_battery_read(1)
        proxy._finish_futures(1)
        first.set_result(52)

        sock = Mock()
        session = sender.Session(key)
        session.nonce = bytes([1]) * 16
        proxy.sock = sock
        proxy.session = session
        proxy.linked = True
        proxy.next_hello = 1000
        proxy.next_keepalive = 1000
        proxy.next_battery_send = 1000

        proxy._manage_bluez(1)
        proxy._finish_futures(2)
        self.assertEqual(proxy.battery, 52)
        self.assertEqual(proxy.next_battery_send, 0)

        proxy._timed_actions(2)
        frames = self.battery_frames(sock)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0][45], 52)

    @staticmethod
    def battery_frames(sock):
        frames = []
        for call in sock.send.call_args_list:
            packet = call.args[0]
            if len(packet) == 78 and packet[4:5] == b"B":
                frames.append(packet)
        return frames

    def test_battery_repeats_on_idle_and_refreshes_on_change_and_new_nonce(self):
        key = bytes(32)
        proxy = sender.Proxy(("localhost", 41953), key, None, Mock(), None)
        self.addCleanup(proxy.close)
        sock = Mock()
        session = sender.Session(key)
        session.nonce = bytes([1]) * 16
        proxy.sock = sock
        proxy.session = session
        proxy.linked = True
        proxy.battery = 52
        proxy.next_hello = 1000
        proxy.next_keepalive = 1000
        proxy.next_battery_send = 0

        proxy._timed_actions(0)
        proxy._timed_actions(4.9)
        proxy._timed_actions(5)
        frames = self.battery_frames(sock)
        self.assertEqual(len(frames), 2)
        self.assertEqual([frame[45] for frame in frames], [52, 52])
        self.assertEqual([frame[37:45] for frame in frames],
                         [(1).to_bytes(8, "big"), (2).to_bytes(8, "big")])

        future = Future()
        future.set_result(57)
        proxy.address = ADDRESS
        proxy.battery_read = (future, ADDRESS)
        proxy.next_battery_send = 1000
        proxy._finish_futures(31)
        self.assertEqual(proxy.battery, 57)
        self.assertEqual(proxy.next_battery_send, 0)
        proxy._timed_actions(31)
        frames = self.battery_frames(sock)
        self.assertEqual(len(frames), 3)
        self.assertEqual(frames[-1][45], 57)
        self.assertEqual(frames[-1][37:45], (3).to_bytes(8, "big"))

        nonce = bytes([2]) * 16
        sock.recv.return_value = challenge(session, nonce, key)
        proxy._read_socket(32)
        self.assertEqual(session.nonce, nonce)
        self.assertEqual(proxy.next_battery_send, 32)
        proxy._timed_actions(32)
        frames = self.battery_frames(sock)
        self.assertEqual(len(frames), 4)
        self.assertEqual(frames[-1][45], 57)
        self.assertEqual(frames[-1][37:45], (1).to_bytes(8, "big"))


class ProxySocketTests(unittest.TestCase):
    def test_socket_recreation_waits_100ms_after_timeout_or_endpoint_removal(self):
        old_endpoint = (socket.AF_INET, ("127.0.0.1", 41953))
        new_endpoint = (socket.AF_INET, ("127.0.0.1", 41954))
        scenarios = (
            ("challenge timeout", [old_endpoint], 0),
            ("endpoint removal", [new_endpoint], 4.0),
        )
        for scenario, endpoints, last_challenge in scenarios:
            with self.subTest(scenario=scenario):
                proxy = sender.Proxy(("localhost", 41953), bytes(32), None, Mock(), None)
                self.addCleanup(proxy.close)
                proxy.endpoints = endpoints
                proxy.endpoint = old_endpoint
                proxy.sock = Mock()
                proxy.session = sender.Session(bytes(32))
                proxy.last_challenge = last_challenge

                with patch("sender.socket.socket") as socket_factory:
                    proxy._manage_socket(4.01)
                    self.assertIsNone(proxy.sock)
                    socket_factory.assert_not_called()
                    proxy._manage_socket(4.10)
                    socket_factory.assert_not_called()

                    created = Mock()
                    socket_factory.return_value = created
                    proxy._manage_socket(4.12)
                    self.assertIs(proxy.sock, created)


class MainLoggingTests(unittest.TestCase):
    def test_main_logs_through_queue_handler_and_listener(self):
        listeners = []

        class ListenerSpy:
            def __init__(self, queue, *handlers, **kwargs):
                self.queue = queue
                self.handlers = handlers
                self.kwargs = kwargs
                self.started = False
                self.stopped = False
                listeners.append(self)

            def start(self):
                self.started = True

            def stop(self):
                self.stopped = True

            def __enter__(self):
                self.start()
                return self

            def __exit__(self, *_exc):
                self.stop()
                return False

        observed_handlers = []

        def fake_run(*_args):
            observed_handlers.extend(logging.getLogger().handlers)

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            config = directory / "proxy.conf"
            key_file = directory / "proxy.key"
            device_file = directory / "device"
            config.write_text("[proxy]\nhost = localhost\nport = 41953\n")
            key_file.write_text("00" * 32)

            root = logging.getLogger()
            old_handlers = root.handlers[:]
            old_level = root.level
            for handler in old_handlers:
                root.removeHandler(handler)
            try:
                argv = [
                    "sender.py",
                    "--config", str(config),
                    "--key-file", str(key_file),
                    "--device-file", str(device_file),
                ]
                with ExitStack() as stack:
                    real_listener = logging.handlers.QueueListener
                    stack.enter_context(patch("logging.handlers.QueueListener", ListenerSpy))
                    for name, value in list(vars(sender).items()):
                        if value is real_listener:
                            stack.enter_context(patch.object(sender, name, ListenerSpy))
                    stack.enter_context(patch("sender.run", side_effect=fake_run))
                    stack.enter_context(patch.object(sys, "argv", argv))
                    sender.main()
            finally:
                for handler in list(root.handlers):
                    root.removeHandler(handler)
                for handler in old_handlers:
                    root.addHandler(handler)
                root.setLevel(old_level)

        queue_handlers = [handler for handler in observed_handlers
                          if isinstance(handler, logging.handlers.QueueHandler)]
        self.assertTrue(queue_handlers)
        self.assertEqual(len(listeners), 1)
        self.assertTrue(listeners[0].started)
        self.assertTrue(any(handler.queue is listeners[0].queue for handler in queue_handlers))


class PrewarmAndStartupTests(unittest.TestCase):
    def test_prewarm_starts_all_workers_before_returning(self):
        with ThreadPoolExecutor(max_workers=sender.POOL_WORKERS) as pool:
            start = time.perf_counter()
            sender.prewarm(pool, sender.POOL_WORKERS)
            elapsed = time.perf_counter() - start
            self.assertLess(elapsed, 1.0)
            self.assertEqual(len(pool._threads), sender.POOL_WORKERS)

            future = pool.submit(lambda: None)
            future.result(timeout=1)
            self.assertEqual(len(pool._threads), sender.POOL_WORKERS)

    def test_run_survives_hidraw_watcher_failure_after_prewarming(self):
        thread_counts = []

        def run_forever_spy(proxy, stop=None):
            thread_counts.append(len(proxy.pool._threads))

        with patch("sender.HidrawWatcher", side_effect=OSError("injected watcher failure")), \
                patch.object(sender.Proxy, "run_forever", run_forever_spy):
            sender.run("localhost", 41953, bytes(32), None)
        self.assertEqual(thread_counts, [sender.POOL_WORKERS])


class ProxyIntegrationTests(unittest.TestCase):
    def test_wake_latency_before_session_timeout(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)

            wake_and_measure(harness, make_payload(0x0100, count=1, tip=True))
            self.assertTrue(harness.mac.connected_events())
            nonces = harness.mac.challenge_nonces()
            self.assertTrue(nonces)
            initial_count = len(nonces)
            initial_nonce = nonces[-1]
            detach_pad(harness)

            latencies = []
            for cycle in range(3):
                time.sleep(0.05)
                wait_for_proxy_background_idle(harness, timeout=0.7)
                wait_for_proxy_select(harness, timeout=0.4)
                payload = make_payload(0x0101 + cycle, count=1, tip=True)
                latencies.append(wake_and_measure_with_ready_report(harness, payload))
                if cycle != 2:
                    detach_pad(harness)

            worst = max(latencies)
            self.assertLess(worst, 0.010, "wake latencies: " + repr(latencies))
            wait_for(lambda: len(harness.mac.challenge_nonces()) > initial_count,
                     0.8, "a post-wake hello challenge")
            new_nonces = harness.mac.challenge_nonces()[initial_count:]
            self.assertTrue(all(nonce == initial_nonce for nonce in new_nonces))
            self.assertEqual(harness.mac.errors(), [])

    def test_wake_latency_after_nonce_rotation(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)
            initial_payload = make_payload(0x0200, count=1, tip=True)
            wake_and_measure(harness, initial_payload)
            initial_senders = {sender_id for _stamp, sender_id in harness.mac.hellos()}
            self.assertEqual(len(initial_senders), 1)
            nonces = harness.mac.challenge_nonces()
            initial_count = len(nonces)
            initial_nonce = nonces[-1]
            detach_pad(harness)
            wait_for_report(harness.mac, neutral_payload(initial_payload))

            time.sleep(2.6)
            wait_for(lambda: any(nonce != initial_nonce
                                 for nonce in harness.mac.challenge_nonces()[initial_count:]),
                     1.0, "FakeMac to rotate its nonce")
            self.assertTrue(harness.mac.disconnected_events())

            latency = wake_and_measure(harness, make_payload(0x0201, count=1, tip=True))
            self.assertLess(latency, 0.010)
            all_senders = {sender_id for _stamp, sender_id in harness.mac.hellos()}
            self.assertEqual(all_senders, initial_senders)
            self.assertEqual(harness.mac.errors(), [])

    def test_burst_reports_keep_boundaries_and_only_latest_is_resent_around_rotation(self):
        with ProxyHarness(mac_timeout=5.0) as harness:
            harness.start()
            wait_for_nonce(harness)
            initial_nonce = harness.mac.challenge_nonces()[-1]
            initial_challenge_count = len(harness.mac.challenge_nonces())
            original_read_pad = harness.proxy._read_pad
            read_entered = threading.Event()
            release_reads = threading.Event()

            def gated_read_pad(now):
                read_entered.set()
                release_reads.wait(1.0)
                original_read_pad(now)

            harness.proxy._read_pad = gated_read_pad
            harness.mac.hold_challenges()
            try:
                harness.mac.expire_before_next_input()
                harness.set_openable(True)
                open_count = harness.pad.open_count
                harness.watcher.notify(NODE, sender.IN_CREATE | sender.IN_ATTRIB)
                if not harness.pad.wait_for_open(open_count, 1.5):
                    raise AssertionError("timed out waiting for pad reader to open after watcher event")
                wait_for(lambda: harness.proxy.pad is not None, 1.5, "pad to be published")

                payloads = [make_payload(0x0210 + index, count=1, tip=True) for index in range(5)]

                def report_frame_count():
                    return sum(1 for _stamp, kind in harness.mac.frames() if kind == b"R")

                before_reports = harness.proxy.report_counter
                before_report_frames = report_frame_count()
                harness.pad.write(b"\x02" + payloads[0])
                self.assertTrue(read_entered.wait(1.0), "proxy did not start reading the pad")
                for payload in payloads[1:]:
                    harness.pad.write(b"\x02" + payload)
                release_reads.set()

                wait_for(lambda: harness.proxy.report_counter - before_reports >= len(payloads),
                         1.0, "each burst report to be read individually")
                self.assertEqual(harness.proxy.report_counter - before_reports, len(payloads))
                wait_for(lambda: report_frame_count() - before_report_frames >= len(payloads),
                         1.0, "the burst to be drained under the old nonce")
                self.assertGreaterEqual(report_frame_count() - before_report_frames, len(payloads))
                self.assertEqual(len(harness.mac.challenge_nonces()), initial_challenge_count)
            finally:
                release_reads.set()
                delattr(harness.proxy, "_read_pad")
                harness.mac.release_challenges()

            wait_for_report(harness.mac, payloads[-1])
            for payload in payloads[:-1]:
                self.assertEqual(report_count(harness.mac, payload), 0)
            self.assertEqual(report_count(harness.mac, payloads[-1]), 1)
            self.assertNotEqual(harness.mac.challenge_nonces()[-1], initial_nonce)
            self.assertEqual(harness.mac.errors(), [])

    def test_report_written_before_open_is_never_delivered(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)

            lost_before_open = make_payload(0x0500, count=1, tip=True)
            harness.pad.write(b"\x02" + lost_before_open)
            self.assertEqual(harness.pad.dropped_count, 1)

            live = make_payload(0x0501, count=0)
            wake_and_measure(harness, live)
            detach_pad(harness)

            lost_after_close = make_payload(0x0502, count=1, tip=True)
            harness.pad.write(b"\x02" + lost_after_close)
            wake_and_measure(harness, make_payload(0x0503, count=0))

            self.assertEqual(report_count(harness.mac, lost_before_open), 0)
            self.assertEqual(report_count(harness.mac, lost_after_close), 0)
            self.assertEqual(report_count(harness.mac, live), 1)
            self.assertEqual(harness.mac.errors(), [])

    def test_followup_hello_covers_expiry_boundary(self):
        with ProxyHarness(battery=None, mac_timeout=5.0) as harness:
            harness.start()
            wait_for_nonce(harness)
            wake_and_measure(harness, make_payload(0x0510, count=0))
            detach_pad(harness)
            hello_count = len(harness.mac.hellos())
            wait_for(lambda: len(harness.mac.hellos()) > hello_count,
                     0.7, "periodic hello while detached")
            self.assertFalse(harness.mac.disconnected_events())
            initial_nonce = harness.mac.challenge_nonces()[-1]

            harness.mac.expire_before_next_input()
            hello_count = len(harness.mac.hellos())
            latency = wake_and_measure(harness, make_payload(0x0511, count=1, tip=True))
            self.assertLess(latency, 0.010)
            self.assertEqual(len(harness.mac.hellos()) - hello_count, 2)
            self.assertTrue(harness.mac.disconnected_events())
            self.assertNotEqual(harness.mac.challenge_nonces()[-1], initial_nonce)
            self.assertEqual(harness.mac.errors(), [])

    def test_expiry_boundary_wake_latency_with_slow_pool_submit(self):
        pool = SlowSubmitPool(delay=0.015)
        with ProxyHarness(battery=None, mac_timeout=5.0, pool=pool) as harness:
            harness.start()
            wait_for_nonce(harness)
            wake_and_measure(harness, make_payload(0x0512, count=0))
            detach_pad(harness)
            hello_count = len(harness.mac.hellos())
            wait_for(lambda: len(harness.mac.hellos()) > hello_count,
                     0.7, "periodic hello while detached")
            self.assertFalse(harness.mac.disconnected_events())
            initial_nonce = harness.mac.challenge_nonces()[-1]

            wait_for_quiet_proxy_select(harness, minimum_timeout=0.1)
            harness.mac.expire_before_next_input()
            hello_count = len(harness.mac.hellos())
            challenge_count = len(harness.mac.challenge_nonces())
            latency = wake_and_measure(harness, make_payload(0x0513, count=1, tip=True))
            self.assertLess(latency, 0.010)
            self.assertEqual(len(harness.mac.hellos()) - hello_count, 2)
            boundary_nonces = harness.mac.challenge_nonces()[challenge_count:]
            self.assertEqual(len(boundary_nonces), 2)
            self.assertEqual(boundary_nonces[0], initial_nonce)
            self.assertNotEqual(boundary_nonces[-1], initial_nonce)
            self.assertTrue(harness.mac.disconnected_events())
            self.assertEqual(harness.mac.errors(), [])

    def test_blocked_report_retry_and_blocked_keepalive_do_not_open_sequence_gaps(self):
        blocker = SendBlocker()

        def controlled_socket(*args, **kwargs):
            controlled = BlockableSocket(*args, **kwargs)
            controlled.send_blocker = blocker
            return controlled

        with ProxyHarness(mac_timeout=5.0) as harness:
            with patch("sender.socket.socket", side_effect=controlled_socket):
                harness.start()
                wait_for_nonce(harness)
            self.assertIsInstance(harness.proxy.sock, BlockableSocket)

            harness.set_openable(True)
            open_count = harness.pad.open_count
            harness.watcher.notify(NODE, sender.IN_CREATE | sender.IN_ATTRIB)
            if not harness.pad.wait_for_open(open_count, 1.5):
                raise AssertionError("timed out waiting for pad reader to open after watcher event")
            wait_for(lambda: harness.proxy.pad is not None, 1.5, "pad to be published")
            wait_for(lambda: bool(harness.mac.keepalives()), 1.5, "initial keepalive")

            blocker.arm_once(b"R")
            blocked_payload = make_payload(0x0630, count=1, tip=True)
            harness.pad.write(b"\x02" + blocked_payload)
            wait_for_report(harness.mac, blocked_payload, timeout=0.5)
            self.assertEqual(blocker.blocked_count(b"R"), 1)
            report_sends = blocker.send_times(b"R")
            self.assertGreaterEqual(len(report_sends), 2)
            self.assertLess(report_sends[1] - report_sends[0], 0.11)

            followup_payload = make_payload(0x0631, count=1, tip=True)
            harness.pad.write(b"\x02" + followup_payload)
            wait_for_report(harness.mac, followup_payload)
            self.assertEqual(harness.mac.resets(), [])

            blocker.arm_once(b"K")
            blocked_at = wait_for(lambda: (blocker.blocked_times(b"K")[0]
                                           if blocker.blocked_times(b"K") else None),
                                  1.0, "one keepalive send to be blocked")
            wait_for(lambda: any(stamp > blocked_at for stamp in harness.mac.keepalives()),
                     1.0, "a keepalive after the blocked send")
            self.assertEqual(harness.mac.resets(), [])
            self.assertEqual(harness.mac.errors(), [])

    def test_initial_dns_starts_before_startup_pad_attach_and_is_not_quieted(self):
        events = []

        class ImmediatePool:
            def submit(self, fn, *args, **kwargs):
                events.append("resolve" if getattr(fn, "__name__", "") == "_resolve" else "submit")
                future = Future()
                try:
                    result = fn(*args, **kwargs)
                except BaseException as error:
                    future.set_exception(error)
                else:
                    future.set_result(result)
                return future

            def shutdown(self, wait=True, **kwargs):
                return None

        with ProxyHarness(battery=None, pool=ImmediatePool()) as harness:
            harness.event_only = False
            harness.set_openable(True)
            payload = make_payload(0x0640, count=1, tip=True)
            original_open = harness.pad.open
            open_stamps = []

            def open_with_report():
                events.append("pad-open")
                open_stamps.append(time.perf_counter())
                fd = original_open()
                harness.pad.write(b"\x02" + payload)
                return fd

            harness.pad.open = open_with_report
            try:
                harness.start()
                wait_for(lambda: harness.proxy.pad is not None, 1.0,
                         "startup pad to attach")
                challenge_stamp = wait_for(
                    lambda: (harness.mac.challenge_events()[0][0]
                             if harness.mac.challenge_events() else None),
                    1.0, "first challenge after startup")
                report_stamp = wait_for_report(harness.mac, payload, timeout=1.0)
            finally:
                try:
                    delattr(harness.pad, "open")
                except AttributeError:
                    pass

            self.assertLess(events.index("resolve"), events.index("pad-open"))
            self.assertGreaterEqual(challenge_stamp, open_stamps[0])
            self.assertLess(challenge_stamp - open_stamps[0], 0.015)
            self.assertLess(report_stamp - challenge_stamp, 0.010)
            self.assertEqual(harness.mac.errors(), [])

    def test_dns_completion_wakes_select_and_sends_hello_immediately(self):
        resolve_gate = threading.Event()
        with ProxyHarness(resolve_gate=resolve_gate) as harness:
            proxy_select_entries = []
            real_select = select.select
            watcher_fd = harness.watcher.fileno()

            def select_spy(readers, writers, errors, timeout=None):
                if watcher_fd in readers and (timeout is None or timeout >= 0.1):
                    proxy_select_entries.append(time.perf_counter())
                return real_select(readers, writers, errors, timeout)

            def resolution_running():
                resolution = harness.proxy.resolution
                if resolution is None:
                    return False
                future = resolution[0] if isinstance(resolution, tuple) else resolution
                return future.running()

            try:
                with patch.object(select, "select", select_spy):
                    harness.start()
                    wait_for(resolution_running, 1.5, "blocked DNS resolution to start")
                    entry_count = len(proxy_select_entries)

                    def fresh_entry():
                        if len(proxy_select_entries) <= entry_count:
                            return None
                        stamp = proxy_select_entries[-1]
                        if time.perf_counter() - stamp <= 0.020:
                            return stamp
                        return None

                    wait_for(fresh_entry, 1.5,
                             "proxy to enter a long select while DNS is blocked")
                    self.assertEqual(harness.mac.hellos(), [])
                    start = time.perf_counter()
                    resolve_gate.set()
                    stamp = wait_for(lambda: (harness.mac.hellos()[0][0]
                                              if harness.mac.hellos() else None),
                                     1.0, "first hello after DNS completion")
                    self.assertLess(stamp - start, 0.020)
            finally:
                resolve_gate.set()
            self.assertEqual(harness.mac.errors(), [])

    def test_initial_wake_pipe_failure_is_retried_and_dns_still_completes(self):
        real_make_pipe = sender.Proxy._make_wake_pipe
        attempts = []

        def flaky_pipe(*_args):
            attempts.append(time.perf_counter())
            if len(attempts) == 1:
                raise OSError(errno.ENFILE, "too many open files")
            return real_make_pipe()

        resolve_gate = threading.Event()
        with patch.object(sender.Proxy, "_make_wake_pipe", staticmethod(flaky_pipe)):
            with ProxyHarness(resolve_gate=resolve_gate) as harness:
                self.assertIsNone(harness.proxy._wake_read_fd)
                self.assertIsNone(harness.proxy._wake_write_fd)
                pending_resolution = Future()
                harness.proxy.resolution = pending_resolution
                try:
                    self.assertLessEqual(harness.proxy._select_timeout(sender.clock()), 0.010)
                finally:
                    harness.proxy.resolution = None
                    pending_resolution.cancel()
                try:
                    harness.start()

                    def resolution_running():
                        resolution = harness.proxy.resolution
                        if resolution is None:
                            return False
                        future = resolution[0] if isinstance(resolution, tuple) else resolution
                        return future.running()

                    wait_for(resolution_running, 1.5, "blocked DNS resolution to start")
                    start = time.perf_counter()
                    resolve_gate.set()
                    stamp = wait_for(lambda: (harness.mac.hellos()[0][0]
                                              if harness.mac.hellos() else None),
                                     1.0, "hello after DNS completion without a self-pipe")
                    self.assertLess(stamp - start, 0.030)
                    wait_for(lambda: (harness.proxy._wake_read_fd is not None and
                                      harness.proxy._wake_write_fd is not None),
                             2.0, "self-pipe creation retry")
                finally:
                    resolve_gate.set()
                self.assertEqual(harness.mac.errors(), [])

    def test_broken_wake_pipe_falls_back_to_polling_until_rebuilt(self):
        with ProxyHarness(battery=None) as harness:
            harness.start()
            wait_for_nonce(harness)
            wake_and_measure(harness, make_payload(0x0650, count=0))
            read_fd = harness.proxy._wake_read_fd
            self.assertIsNotNone(read_fd)
            self.assertIsNotNone(harness.proxy._wake_write_fd)

            pipe_attempts = []

            def failing_pipe():
                pipe_attempts.append(time.perf_counter())
                raise OSError(errno.ENFILE, "too many open files")

            payload = make_payload(0x0651, count=1, tip=True)
            real_select = select.select
            select_errors = []

            def select_spy(readers, writers, errors, timeout=None):
                try:
                    return real_select(readers, writers, errors, timeout)
                except OSError as error:
                    if error.errno == errno.EBADF:
                        select_errors.append(error)
                    raise

            with patch("sender.os.pipe", side_effect=failing_pipe), \
                    patch.object(select, "select", select_spy):
                os.close(read_fd)
                wait_for(lambda: (harness.proxy._wake_read_fd is None and
                                  harness.proxy._wake_write_fd is None),
                         1.0, "broken self-pipe to be cleared")
                wait_for(lambda: bool(pipe_attempts), 1.0,
                         "self-pipe replacement attempt")
                harness.pad.write(b"\x02" + payload)
                wait_for_report(harness.mac, payload, timeout=1.0)
                self.assertEqual(len(pipe_attempts), 1)
                self.assertLessEqual(len(select_errors), 1)

            wait_for(lambda: (harness.proxy._wake_read_fd is not None and
                              harness.proxy._wake_write_fd is not None and
                              harness.proxy._fd_valid(harness.proxy._wake_read_fd) and
                              harness.proxy._fd_valid(harness.proxy._wake_write_fd)),
                     2.0, "self-pipe to be recreated after os.pipe recovers")
            self.assertEqual(harness.mac.errors(), [])

    def test_session_construction_failure_recovers_and_sends_hello(self):
        real_session = sender.Session
        attempts = []

        def flaky_session(key):
            attempts.append(key)
            if len(attempts) == 1:
                raise RuntimeError("injected Session construction failure")
            return real_session(key)

        with ProxyHarness() as harness:
            with patch("sender.Session", side_effect=flaky_session):
                harness.proxy.last_challenge = sender.clock()
                start = time.perf_counter()
                harness.start()
                stamp = wait_for(lambda: (harness.mac.hellos()[0][0]
                                          if harness.mac.hellos() else None),
                                 1.0, "hello after Session construction failure")
                self.assertLess(stamp - start, 1.0)
                self.assertGreaterEqual(len(attempts), 2)
                self.assertTrue(harness.thread.is_alive())
                self.assertIsNotNone(harness.proxy.sock)
                self.assertIsNotNone(harness.proxy.session)
            self.assertEqual(harness.mac.errors(), [])

    def test_externally_closed_socket_is_rebuilt_and_hello_resumes(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)
            harness.proxy.next_hello = sender.clock() + 10
            sock = harness.proxy.sock
            self.assertIsNotNone(sock)

            def hello_from_replacement():
                replacement = harness.proxy.sock
                if replacement is None or replacement is sock:
                    return None
                try:
                    replacement_peer = replacement.getsockname()
                except OSError:
                    return None
                for stamp, _sender_id, peer in harness.mac.hello_details():
                    if stamp >= start and peer[1] == replacement_peer[1]:
                        return stamp
                return None

            start = time.perf_counter()
            sock.close()
            stamp = wait_for(hello_from_replacement, 1.0, "hello from a rebuilt socket")
            self.assertLess(stamp - start, 1.0)
            self.assertIsNot(harness.proxy.sock, sock)
            self.assertIsNotNone(harness.proxy.sock)
            self.assertTrue(harness.thread.is_alive())
            self.assertEqual(harness.mac.errors(), [])

    def test_uhid_retained_wake_latency(self):
        with ProxyHarness(link_state=False) as harness:
            harness.start()
            wait_for_nonce(harness)
            harness.set_openable(True)
            harness.watcher.notify(NODE, sender.IN_CREATE | sender.IN_ATTRIB)
            wait_for(lambda: harness.proxy.pad is not None, 1.5, "UHID pad to open")
            wait_for(lambda: bool(harness.mac.connected_events()), 1.5, "initial UHID keepalive")
            wait_for(lambda: not harness.proxy.linked, 1.5, "BlueZ false to unlink UHID pad")
            self.assertIsNotNone(harness.proxy.pad)
            pad_fd = harness.proxy.pad
            generation = harness.proxy.pad_generation

            payload = make_payload(0x0300, count=1, tip=True)
            harness.set_link_state(True)
            start = harness.pad.write(b"\x02" + payload)
            stamp = wait_for_report(harness.mac, payload)
            self.assertLess(stamp - start, 0.010)
            self.assertEqual(harness.proxy.pad, pad_fd)
            self.assertEqual(harness.proxy.pad_generation, generation)
            self.assertEqual(harness.mac.errors(), [])

    def test_uhid_retained_wake_is_not_delayed_by_pool_submit(self):
        pool = SlowSubmitPool(delay=0.015)
        with ProxyHarness(link_state=False, mac_timeout=5.0, pool=pool) as harness:
            harness.start()
            wait_for_nonce(harness)
            harness.set_openable(True)
            harness.watcher.notify(NODE, sender.IN_CREATE | sender.IN_ATTRIB)
            wait_for(lambda: harness.proxy.pad is not None, 1.5, "UHID pad to open")
            wait_for(lambda: bool(harness.mac.connected_events()), 1.5, "initial UHID keepalive")
            wait_for(lambda: not harness.proxy.linked, 1.5, "BlueZ false to unlink UHID pad")
            self.assertIsNotNone(harness.proxy.pad)
            pad_fd = harness.proxy.pad
            generation = harness.proxy.pad_generation

            payload = make_payload(0x0301, count=1, tip=True)
            harness.set_link_state(True)
            wait_for_quiet_proxy_select(harness, required_fd=pad_fd,
                                        minimum_timeout=0.1)
            start = harness.pad.write(b"\x02" + payload)
            stamp = wait_for_report(harness.mac, payload)
            self.assertLess(stamp - start, 0.010)
            self.assertEqual(harness.proxy.pad, pad_fd)
            self.assertEqual(harness.proxy.pad_generation, generation)
            self.assertEqual(harness.mac.errors(), [])

    def test_registration_read_stays_off_retained_pad_wake_path(self):
        with ProxyHarness(link_state=False, battery=None, mac_timeout=5.0) as harness:
            harness.start()
            wait_for_nonce(harness)
            harness.set_openable(True)
            harness.watcher.notify(NODE, sender.IN_CREATE | sender.IN_ATTRIB)
            wait_for(lambda: harness.proxy.pad is not None, 1.5, "UHID pad to open")
            wait_for(lambda: bool(harness.mac.connected_events()), 1.5,
                     "initial UHID keepalive")
            wait_for(lambda: not harness.proxy.linked, 1.5,
                     "BlueZ false to unlink UHID pad")
            self.assertIsNotNone(harness.proxy.pad)
            pad_fd = harness.proxy.pad
            harness.proxy.next_registration_read = sender.clock() + 10
            wait_for_proxy_background_idle(harness)

            harness.set_link_state(True)
            harness.proxy.next_link_poll = sender.clock() + 10
            harness.proxy.next_hello = sender.clock() + 10
            harness.proxy.next_registration_read = sender.clock() + 10
            read_lock = threading.Lock()
            read_starts = []
            read_finishes = []
            read_releases = []

            def start_count():
                with read_lock:
                    return len(read_starts)

            def finish_count():
                with read_lock:
                    return len(read_finishes)

            def read_start(index):
                with read_lock:
                    return read_starts[index]

            def release_read(index):
                with read_lock:
                    release = read_releases[index]
                release.set()

            def release_all_reads():
                with read_lock:
                    releases = list(read_releases)
                for release in releases:
                    release.set()

            def slow_selected_device(path):
                release = threading.Event()
                with read_lock:
                    read_starts.append(time.perf_counter())
                    read_releases.append(release)
                release.wait(1.0)
                with read_lock:
                    read_finishes.append(time.perf_counter())
                return harness._selected_device(path)

            with patch("sender.selected_device", slow_selected_device):
                try:
                    harness.proxy.next_registration_read = sender.clock() - 1
                    wait_for(lambda: (start_count() == 1 and
                                      harness.proxy.registration_read is not None),
                             0.7, "registration refresh to start")
                    wait_for_proxy_select(harness, required_fd=pad_fd)

                    payload = make_payload(0x0303, count=1, tip=True)
                    start = harness.pad.write(b"\x02" + payload)
                    accept_stamp = wait_for_report(harness.mac, payload, timeout=1.0)
                    self.assertLess(accept_stamp - start, 0.010)
                    self.assertEqual(finish_count(), 0)
                    release_read(0)
                    wait_for(lambda: finish_count() == 1,
                             0.7, "in-flight registration refresh to finish")
                    wait_for(lambda: harness.proxy.registration_read is None,
                             0.7, "in-flight registration refresh to be consumed")
                    harness.proxy.next_registration_read = sender.clock() + 10

                    harness.set_link_state(False)
                    harness.proxy.next_link_poll = sender.clock()
                    wait_for(lambda: not harness.proxy.linked, 1.5,
                             "BlueZ false to unlink the retained pad again")
                    harness.proxy.next_link_poll = sender.clock() + 10
                    harness.set_link_state(True)
                    wait_for_proxy_select(harness, required_fd=pad_fd)

                    reads_before = start_count()
                    harness.proxy.next_registration_read = sender.clock() - 1
                    payload = make_payload(0x0304, count=1, tip=True)
                    start = harness.pad.write(b"\x02" + payload)
                    accept_stamp = wait_for_report(harness.mac, payload, timeout=1.0)
                    self.assertLess(accept_stamp - start, 0.010)
                    self.assertEqual(start_count(), reads_before)

                    wait_for(lambda: start_count() > reads_before,
                             0.7, "deferred registration refresh")
                    deferred_read = read_start(reads_before)
                    self.assertGreater(deferred_read, accept_stamp)
                    self.assertGreaterEqual(deferred_read - start,
                                            sender.WAKE_QUIET * 0.75)
                    release_read(reads_before)
                    wait_for(lambda: finish_count() > reads_before,
                             0.7, "deferred registration refresh to finish")
                    wait_for(lambda: harness.proxy.registration_read is None,
                             0.7, "deferred registration refresh to be consumed")

                    active_reads = start_count()
                    deadline = time.perf_counter() + sender.REGISTRATION_INTERVAL + 0.1
                    while time.perf_counter() < deadline:
                        time.sleep(0.005)
                    with read_lock:
                        followup_starts = list(read_starts[active_reads:])
                    self.assertLessEqual(len(followup_starts), 1)
                    if followup_starts:
                        self.assertGreaterEqual(followup_starts[0] - deferred_read,
                                                sender.REGISTRATION_INTERVAL * 0.9)
                finally:
                    release_all_reads()
            self.assertEqual(harness.mac.errors(), [])

    def test_prewarmed_pool_link_poll_submission_does_not_delay_uhid_wake(self):
        pool = ThreadPoolExecutor(max_workers=sender.POOL_WORKERS)
        sender.prewarm(pool, sender.POOL_WORKERS)
        self.assertEqual(len(pool._threads), sender.POOL_WORKERS)
        with ProxyHarness(link_state=False, mac_timeout=5.0, pool=pool) as harness:
            harness.start()
            wait_for_nonce(harness)
            harness.set_openable(True)
            harness.watcher.notify(NODE, sender.IN_CREATE | sender.IN_ATTRIB)
            wait_for(lambda: harness.proxy.pad is not None, 1.5, "UHID pad to open")
            wait_for(lambda: bool(harness.mac.connected_events()), 1.5, "initial UHID keepalive")
            wait_for(lambda: not harness.proxy.linked, 1.5, "BlueZ false to unlink UHID pad")
            self.assertIsNotNone(harness.proxy.pad)
            wait_for(lambda: (harness.proxy.battery_read is None and
                              not harness.proxy.battery_refresh_pending),
                     1.5, "initial battery read to finish")

            payload = make_payload(0x0302, count=1, tip=True)
            harness.set_link_state(True)
            written = []
            real_submit = pool.submit
            link_poll_fn = sender.bluez_link_state

            def submit_probe(fn, *args, **kwargs):
                if not written and fn is link_poll_fn:
                    written.append(harness.pad.write(b"\x02" + payload))
                return real_submit(fn, *args, **kwargs)

            pool.submit = submit_probe
            try:
                harness.proxy.next_link_poll = sender.clock()

                def report_injected():
                    if written:
                        return written[0]
                    if harness.proxy.link_poll is None:
                        harness.proxy.next_link_poll = sender.clock()
                    return None

                write_stamp = wait_for(report_injected,
                                       1.5, "report injection during link poll submission")
                accept_stamp = wait_for_report(harness.mac, payload, timeout=1.0)
            finally:
                pool.submit = real_submit
            self.assertLess(accept_stamp - write_stamp, 0.010)
            self.assertEqual(harness.mac.errors(), [])

    def test_unlinked_period_has_no_input_frames_and_sender_id_is_stable(self):
        with ProxyHarness(mac_timeout=0.45) as harness:
            harness.start()
            wait_for_nonce(harness)
            initial_senders = {sender_id for _stamp, sender_id in harness.mac.hellos()}
            self.assertEqual(len(initial_senders), 1)

            payload = make_payload(0x0400, count=1, tip=True)
            wake_and_measure(harness, payload)
            detach_pad(harness)
            wait_for_report(harness.mac, neutral_payload(payload))

            frame_count = len(harness.mac.frames())
            hello_count = len(harness.mac.hellos())
            deadline = time.perf_counter() + harness.mac.timeout + 0.25
            while time.perf_counter() < deadline:
                self.assertEqual(len(harness.mac.frames()), frame_count)
                time.sleep(0.001)
            self.assertTrue(harness.mac.disconnected_events())
            wait_for(lambda: len(harness.mac.hellos()) > hello_count,
                     0.5, "hellos to continue while unlinked")
            self.assertEqual(len(harness.mac.frames()), frame_count)

            wake_and_measure(harness, make_payload(0x0401, count=0))
            all_senders = {sender_id for _stamp, sender_id in harness.mac.hellos()}
            self.assertEqual(len(all_senders), 1)
            self.assertEqual(all_senders, initial_senders)
            self.assertEqual(harness.mac.errors(), [])

    def test_registered_address_change_rescans_immediately(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)
            wake_and_measure(harness, make_payload(0x0520, count=0))
            harness.proxy.next_registration_read = sender.clock() + 10
            wait_for_proxy_background_idle(harness)
            replacement = "11:22:33:44:55:66"
            replacement_pad = harness.add_pad(replacement)
            open_count = replacement_pad.open_count
            attempt_count = len(harness.open_attempts())
            harness.event_only = False
            harness.proxy.next_rescan = sender.clock() + 1.0

            harness.proxy.next_registration_read = sender.clock() - 1
            start = time.perf_counter()
            harness.set_address(replacement)
            harness.pad.write(b"\x02" + make_payload(0x0521, count=0))
            wait_for(lambda: (replacement_pad.open_count > open_count and
                              harness.proxy.pad is not None),
                     1.5, "pad to reopen after registered address change")
            elapsed = time.perf_counter() - start
            self.assertLess(elapsed, sender.REGISTRATION_INTERVAL + 0.2)
            self.assertIn((replacement, None), harness.open_attempts()[attempt_count:])
            self.assertEqual(harness.mac.errors(), [])

    def test_permission_error_then_attrib_event_attaches(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)
            harness.fail_next_named_open()
            harness.set_openable(True)
            harness.watcher.notify(NODE, sender.IN_CREATE)
            wait_for(lambda: sum(1 for _address, name in harness.open_attempts() if name == NODE),
                     1.5, "first hidraw open attempt")
            self.assertIsNone(harness.proxy.pad)
            harness.watcher.notify(NODE, sender.IN_ATTRIB)
            wait_for(lambda: harness.proxy.pad is not None, 1.5, "pad to attach after IN_ATTRIB")
            self.assertTrue(harness.thread.is_alive())
            self.assertEqual(harness.mac.errors(), [])

    def test_injected_loop_exception_does_not_stop_run_forever(self):
        with ProxyHarness(device_error_once=True) as harness:
            harness.start()
            wait_for(lambda: harness.proxy.address == ADDRESS,
                     1.5, "asynchronous retry after the initial registration failure")
            wait_for_nonce(harness)
            latency = wake_and_measure(harness, make_payload(0x0600, count=1, tip=True))
            self.assertLess(latency, 0.010)
            self.assertTrue(harness.thread.is_alive())
            self.assertEqual(harness.mac.errors(), [])

    def test_loop_exception_preserves_socket_session_and_mac_connection(self):
        with ProxyHarness(mac_timeout=5.0) as harness:
            harness.start()
            wait_for_nonce(harness)
            wake_and_measure(harness, make_payload(0x0610, count=0))
            wait_for(lambda: bool(harness.mac.connected_events()), 1.5,
                     "FakeMac to accept the initial report")

            sock = harness.proxy.sock
            session = harness.proxy.session
            self.assertIsNotNone(sock)
            self.assertIsNotNone(session)
            fileno = sock.fileno()
            sender_id = session.sender

            real_scan_pad = harness.proxy._scan_pad
            injected = False

            def fail_scan_once(now, force=False):
                nonlocal injected
                if not injected:
                    injected = True
                    raise RuntimeError("injected scan failure")
                return real_scan_pad(now, force=force)

            harness.proxy._scan_pad = fail_scan_once
            wait_for(lambda: harness.proxy.pad is None, 1.5,
                     "injected exception to close the pad")
            wait_for(lambda: not harness.proxy.linked, 1.5,
                     "injected exception to unlink the pad")

            self.assertIs(harness.proxy.sock, sock)
            self.assertEqual(harness.proxy.sock.fileno(), fileno)
            self.assertIs(harness.proxy.session, session)
            self.assertEqual(harness.proxy.session.sender, sender_id)

            open_count = harness.pad.open_count
            harness.watcher.notify(NODE, sender.IN_CREATE | sender.IN_ATTRIB)
            wait_for(lambda: (harness.pad.open_count > open_count and
                              harness.proxy.pad is not None),
                     1.5, "pad to re-attach after the injected exception")
            payload = make_payload(0x0611, count=0)
            harness.pad.write(b"\x02" + payload)
            wait_for_report(harness.mac, payload)
            self.assertEqual(harness.mac.disconnected_events(), [])
            self.assertEqual(harness.mac.errors(), [])

    def test_registration_read_failure_leaves_pad_wake_state_unchanged(self):
        with ProxyHarness(mac_timeout=5.0) as harness:
            harness.start()
            wait_for_nonce(harness)
            wake_and_measure(harness, make_payload(0x0612, count=0))
            pad = harness.proxy.pad
            generation = harness.proxy.pad_generation
            harness.proxy.next_registration_read = sender.clock() + 10
            wait_for_proxy_background_idle(harness)

            entered = threading.Event()
            release = threading.Event()

            def failing_selected_device(_path):
                entered.set()
                release.wait(1.0)
                raise RuntimeError("injected registration failure")

            with patch("sender.selected_device", failing_selected_device):
                harness.proxy.next_registration_read = sender.clock() - 1
                wait_for(lambda: entered.is_set(),
                         0.7, "failing registration refresh to start")
                self.assertIsNotNone(harness.proxy.registration_read)
                with self.assertLogs(level="WARNING") as logs:
                    release.set()
                    wait_for(lambda: harness.proxy.registration_read is None,
                             0.7, "failing registration refresh to be consumed")

            self.assertTrue(any("RuntimeError" in line for line in logs.output))
            self.assertEqual(harness.proxy.pad, pad)
            self.assertEqual(harness.proxy.pad_generation, generation)
            self.assertTrue(harness.proxy.linked)
            self.assertEqual(harness.proxy.address, ADDRESS)

            payload = make_payload(0x0613, count=0)
            start = harness.pad.write(b"\x02" + payload)
            stamp = wait_for_report(harness.mac, payload)
            self.assertLess(stamp - start, 0.010)
            self.assertEqual(harness.mac.errors(), [])

    def test_link_loss_with_finger_down_sends_exactly_one_neutral_release(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)
            payload = make_payload(0x0700, count=1, tip=True, button=True)
            wake_and_measure(harness, payload)
            detach_pad(harness)
            neutral = neutral_payload(payload)
            wait_for_report(harness.mac, neutral)

            deadline = time.perf_counter() + 0.45
            while time.perf_counter() < deadline:
                self.assertEqual(report_count(harness.mac, neutral), 1)
                time.sleep(0.001)
            self.assertEqual(harness.mac.errors(), [])

    def test_link_loss_without_touch_or_button_sends_no_neutral_release(self):
        with ProxyHarness() as harness:
            harness.start()
            wait_for_nonce(harness)
            payload = make_payload(0x0800, count=1, tip=False, button=False)
            wake_and_measure(harness, payload)
            detach_pad(harness)
            neutral = neutral_payload(payload)

            deadline = time.perf_counter() + 0.45
            while time.perf_counter() < deadline:
                self.assertEqual(report_count(harness.mac, neutral), 0)
                time.sleep(0.001)
            self.assertEqual(harness.mac.errors(), [])

    def test_blocked_neutral_release_uses_original_deadline_across_wake(self):
        initial_payload = make_payload(0x0910, count=1, tip=True, button=True)
        neutral = neutral_payload(initial_payload)
        blocked = []
        blocked_lock = threading.Lock()

        class NeutralBlocker:
            def note_send(self, _frame):
                pass

            def should_block(self, frame):
                if (not frame.startswith(sender.MAGIC) or len(frame) != 97 or
                        frame[4:5] != b"R" or frame[45:65] != neutral):
                    return False
                with blocked_lock:
                    blocked.append(time.perf_counter())
                return True

        blocker = NeutralBlocker()

        def controlled_socket(*args, **kwargs):
            controlled = BlockableSocket(*args, **kwargs)
            controlled.send_blocker = blocker
            return controlled

        def first_blocked():
            with blocked_lock:
                return blocked[0] if blocked else None

        with ProxyHarness(mac_timeout=5.0) as harness:
            with patch("sender.socket.socket", side_effect=controlled_socket):
                harness.start()
                wait_for_nonce(harness)
            self.assertIsInstance(harness.proxy.sock, BlockableSocket)

            wake_and_measure(harness, initial_payload)
            harness.set_link_state(False)
            harness.proxy.next_link_poll = sender.clock()

            def release_blocked():
                first = first_blocked()
                if first is not None:
                    return first
                if harness.proxy.link_poll is None:
                    harness.proxy.next_link_poll = sender.clock()
                return None

            first_blocked_at = wait_for(release_blocked, 1.5,
                                        "neutral release send to be blocked")
            wait_for(lambda: not harness.proxy.linked, 0.5,
                     "link state to drop after the blocked release")
            self.assertIsNotNone(harness.proxy.pad)

            wake_at = first_blocked_at + sender.REPORT_RETRY_TIMEOUT * 0.7
            while time.perf_counter() < wake_at:
                time.sleep(0.001)
            harness.set_link_state(True)
            touch_payload = make_payload(0x0911, count=1, tip=True)
            write_stamp = harness.pad.write(b"\x02" + touch_payload)
            self.assertLess(write_stamp - first_blocked_at,
                            sender.REPORT_RETRY_TIMEOUT)

            accept_stamp = wait_for_report(harness.mac, touch_payload, timeout=0.7)
            self.assertGreaterEqual(accept_stamp - first_blocked_at,
                                    sender.REPORT_RETRY_TIMEOUT * 0.85)
            self.assertLess(accept_stamp - first_blocked_at,
                            sender.REPORT_RETRY_TIMEOUT * 1.4)
            self.assertEqual(report_count(harness.mac, neutral), 0)
            self.assertEqual(report_count(harness.mac, touch_payload), 1)
            self.assertIsNone(harness.proxy.pending_release)
            self.assertEqual(harness.mac.resets(), [])
            self.assertEqual(harness.mac.errors(), [])

    def test_blocked_neutral_release_precedes_touch_after_quick_wake(self):
        blocker = SendBlocker()

        def controlled_socket(*args, **kwargs):
            controlled = BlockableSocket(*args, **kwargs)
            controlled.send_blocker = blocker
            return controlled

        with ProxyHarness(mac_timeout=5.0) as harness:
            with patch("sender.socket.socket", side_effect=controlled_socket):
                harness.start()
                wait_for_nonce(harness)
            self.assertIsInstance(harness.proxy.sock, BlockableSocket)

            initial_payload = make_payload(0x0900, count=1, tip=True, button=True)
            wake_and_measure(harness, initial_payload)
            session = harness.proxy.session
            nonce = session.nonce

            touch_payload = make_payload(0x0901, count=1, tip=True)
            neutral = neutral_payload(initial_payload)
            neutral_blocked = threading.Event()
            gated_select_entered = threading.Event()
            allow_gated_select = threading.Event()
            original_select_timeout = harness.proxy._select_timeout

            def gated_select_timeout(now):
                if (harness.proxy.pending_release is not None and
                        not harness.proxy.linked and
                        not allow_gated_select.is_set()):
                    gated_select_entered.set()
                    allow_gated_select.wait()
                return original_select_timeout(now)

            harness.proxy._select_timeout = gated_select_timeout
            try:
                def note_blocked_release(kind, frame):
                    if (kind == b"R" and len(frame) == 97 and
                            frame[45:65] == neutral):
                        neutral_blocked.set()

                blocker.on_blocked = note_blocked_release
                blocker.arm_once(b"R")
                harness.set_link_state(False)
                harness.proxy.next_link_poll = sender.clock()

                def release_blocked():
                    if neutral_blocked.is_set():
                        return True
                    if harness.proxy.link_poll is None:
                        harness.proxy.next_link_poll = sender.clock()
                    return False

                wait_for(release_blocked, 1.5,
                         "neutral release send to be blocked")
                self.assertEqual(blocker.blocked_count(b"R"), 1)
                wait_for(lambda: gated_select_entered.is_set(), 1.5,
                         "proxy to hold the blocked release before select")
                self.assertFalse(harness.proxy.linked)
                self.assertIsNotNone(harness.proxy.pad)

                harness.set_link_state(True)
                harness.pad.write(b"\x02" + touch_payload)
                allow_gated_select.set()

                wait_for_report(harness.mac, neutral, timeout=1.0)
                wait_for_report(harness.mac, touch_payload, timeout=1.0)
            finally:
                allow_gated_select.set()
                try:
                    delattr(harness.proxy, "_select_timeout")
                except AttributeError:
                    pass

            details = harness.mac.report_details()
            neutral_indexes = [index for index, record in enumerate(details)
                               if record[2] == neutral]
            touch_indexes = [index for index, record in enumerate(details)
                             if record[2] == touch_payload]
            self.assertEqual(len(neutral_indexes), 1)
            self.assertEqual(len(touch_indexes), 1)
            neutral_index = neutral_indexes[0]
            touch_index = touch_indexes[0]
            self.assertLess(neutral_index, touch_index)
            self.assertEqual(neutral[18], 0)
            self.assertEqual(neutral[19] & 1, 0)
            self.assertEqual(details[touch_index][1] - details[neutral_index][1], 1)
            self.assertIs(harness.proxy.session, session)
            self.assertEqual(session.nonce, nonce)
            self.assertEqual(harness.mac.resets(), [])
            self.assertEqual(harness.mac.errors(), [])


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux inotify")
class HidrawWatcherTests(unittest.TestCase):
    def test_real_watcher_reports_create_and_attrib_for_hidraw_nodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            watcher = sender.HidrawWatcher(tmp)
            try:
                if watcher.fileno() is None:
                    self.skipTest("inotify is unavailable")
                watcher.drain()
                path = Path(tmp) / "hidraw9"
                path.write_text("x")

                def saw_create():
                    names = watcher.drain()
                    return bool(names and "hidraw9" in names)

                wait_for(saw_create, 1.0, "hidraw create event")
                current_mode = path.stat().st_mode & 0o777
                os.chmod(path, 0o400 if current_mode != 0o400 else 0o600)

                def saw_attrib():
                    watcher.drain()
                    return bool(watcher.event_masks.get("hidraw9", 0) & sender.IN_ATTRIB)

                wait_for(saw_attrib, 1.0, "hidraw attrib event")
            finally:
                watcher.close()


if __name__ == "__main__":
    unittest.main()
