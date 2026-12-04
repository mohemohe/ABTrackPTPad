#!/usr/bin/env python3
"""Forward a registered TK053's Bluetooth digitizer reports and battery level to ABTrackPTPad."""
import argparse
from collections import OrderedDict
import configparser
from concurrent.futures import ThreadPoolExecutor
try:
    import ctypes
    import ctypes.util
except ImportError:
    ctypes = None
import errno
import hmac
import logging.handlers
import os
from pathlib import Path
import queue
import re
import secrets
import select
import socket
import struct
import subprocess
import sys
import threading
import time

CONFIG = Path("/etc/abtrackptpad/proxy.conf")
KEY = Path("/etc/abtrackptpad/proxy.key")
DEVICE = Path("/var/lib/abtrackptpad/device")
HID_ID = "0005:0000248A:00008208"
ADDRESS = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")
MAGIC = b"ATP1"
BATTERY_UNAVAILABLE = 0xff
WAKE_QUIET = 0.02
REPORT_RETRY_TIMEOUT = 0.1
REGISTRATION_INTERVAL = 1.0
POOL_WORKERS = 4

IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000
IN_ATTRIB = 0x4
IN_MOVED_TO = 0x80
IN_CREATE = 0x100
IN_DELETE = 0x200
IN_Q_OVERFLOW = 0x4000
INOTIFY_MASK = IN_CREATE | IN_ATTRIB | IN_DELETE | IN_MOVED_TO
INOTIFY_EVENT = struct.Struct("iIII")
_INOTIFY_FALLBACK_LOGGED = False


def clock():
    # CLOCK_BOOTTIME includes suspended time, including Pi suspend across a gesture.
    boottime = getattr(time, "CLOCK_BOOTTIME", None)
    if boottime is not None:
        try:
            return time.clock_gettime(boottime)
        except OSError:
            pass
    return time.clock_gettime(time.CLOCK_MONOTONIC)


def prewarm(pool, workers):
    barrier = threading.Barrier(workers + 1, timeout=5)

    def wait():
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass

    try:
        for _ in range(workers):
            pool.submit(wait)
    except Exception:
        barrier.abort()
        raise
    try:
        barrier.wait()
    except threading.BrokenBarrierError:
        pass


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


def open_pad(address, name=None):
    if name is None:
        try:
            nodes = list(Path("/sys/class/hidraw").glob("hidraw*"))
        except OSError:
            return None
    else:
        nodes = [Path("/sys/class/hidraw") / name]
    for node in nodes:
        if not hid_matches(node, address):
            continue
        try:
            fd = os.open("/dev/" + node.name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            continue
        validated = False
        try:
            try:
                # Recheck the opened device's major/minor in case the node was replaced.
                dev = os.fstat(fd).st_rdev
                matches = hid_matches(Path(f"/sys/dev/char/{os.major(dev)}:{os.minor(dev)}"), address)
            except OSError:
                matches = False
            if matches:
                validated = True
                return fd
        finally:
            if not validated:
                try:
                    os.close(fd)
                except OSError:
                    pass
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


def bluez_link_state(address):
    value = bus("get-property", "org.bluez", bluez_device_path(address), "org.bluez.Device1", "Connected")
    if value == "b true":
        return True
    if value == "b false":
        return False
    return None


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
        self.old_nonces = OrderedDict()

    def signed(self, kind, body):
        data = MAGIC + kind + body
        return data + hmac.digest(self.key, data, "sha256")

    def hello(self):
        return self.signed(b"H", self.sender)

    def _remember_old_nonce(self, nonce):
        self.old_nonces[nonce] = None
        while len(self.old_nonces) > 1024:
            self.old_nonces.popitem(last=False)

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
                self._remember_old_nonce(self.nonce)
            self.nonce = nonce
            self.sequence = 0
            self.battery_sequence = 0
        return True

    def commit(self, kind):
        if kind == b"B":
            self.battery_sequence += 1
        else:
            self.sequence += 1

    def frame(self, kind, payload=b"", commit=True):
        if self.nonce is None:
            return None
        # A lost or unsupported battery frame must not appear as a missing HID report.
        if kind == b"B":
            sequence = self.battery_sequence + 1
        else:
            sequence = self.sequence + 1
        packet = self.signed(kind, self.sender + self.nonce + sequence.to_bytes(8, "big") + payload)
        if commit:
            self.commit(kind)
        return packet


def _parse_inotify_records(data):
    records = []
    overflow = False
    offset = 0
    while offset + INOTIFY_EVENT.size <= len(data):
        _wd, mask, _cookie, length = INOTIFY_EVENT.unpack_from(data, offset)
        offset += INOTIFY_EVENT.size
        if mask & IN_Q_OVERFLOW:
            overflow = True
        if offset + length > len(data):
            break
        raw = data[offset:offset + length]
        offset += length
        name = os.fsdecode(raw.split(b"\0", 1)[0])
        if name:
            records.append((name, mask))
    return records, overflow


def parse_inotify_events(data):
    records, overflow = _parse_inotify_records(data)
    return {name for name, _mask in records if name.startswith("hidraw")}, overflow


def _log_inotify_fallback():
    global _INOTIFY_FALLBACK_LOGGED
    if not _INOTIFY_FALLBACK_LOGGED:
        logging.info("inotify unavailable; falling back to periodic hidraw scanning")
        _INOTIFY_FALLBACK_LOGGED = True


class HidrawWatcher:
    def __init__(self, directory="/dev"):
        self._fd = None
        self.event_masks = {}
        if ctypes is None:
            _log_inotify_fallback()
            return
        fd = -1
        try:
            libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
            inotify_init1 = libc.inotify_init1
            inotify_add_watch = libc.inotify_add_watch
            inotify_init1.argtypes = [ctypes.c_int]
            inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
            if fd < 0:
                raise OSError(ctypes.get_errno(), "inotify_init1 failed")
            if inotify_add_watch(fd, os.fsencode(directory), INOTIFY_MASK) < 0:
                raise OSError(ctypes.get_errno(), "inotify_add_watch failed")
            self._fd = fd
        except Exception:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            _log_inotify_fallback()

    def fileno(self):
        return self._fd

    def drain(self):
        if self._fd is None:
            return set()
        names = set()
        masks = {}
        overflow = False
        while True:
            try:
                data = os.read(self._fd, 65536)
            except BlockingIOError:
                break
            except OSError:
                self.close()
                _log_inotify_fallback()
                return None
            if not data:
                break
            records, had_overflow = _parse_inotify_records(data)
            for name, mask in records:
                if name.startswith("hidraw"):
                    names.add(name)
                    masks[name] = masks.get(name, 0) | mask
            overflow = overflow or had_overflow
        self.event_masks = masks
        if overflow:
            return None
        return names

    def close(self):
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


class Proxy:
    def __init__(self, destination, key, path, pool, watcher=None):
        self.destination = destination
        self.key = key
        self.path = path
        self.pool = pool
        self.watcher = watcher
        self._wake_lock = threading.Lock()
        self._wake_read_fd = None
        self._wake_write_fd = None
        self._wake_pipe_retry_at = 0
        self._wake_pipe_last_log = None
        self._init_wake_pipe()

        self.pad = None
        self.pad_node = None
        self.pad_generation = 0
        self.address = None
        self._registration_initialized = False
        self.next_registration_read = 0
        self.registration_read = None
        self.linked = False

        self.sock = None
        self.endpoint = None
        self.endpoints = []
        self.candidate = 0
        self.session = None

        self.next_hello = 0
        self.next_wake_hello = None
        self.next_keepalive = 0
        self.last_challenge = 0
        self.next_link_poll = 0
        self.next_rescan = 0
        self.next_dns = 0
        self._initial_dns_submitted = False
        self.next_battery_read = 0
        self.next_battery_send = 0
        self.next_reconnect = 0
        self.socket_retry_at = 0

        self.resolution = None
        self.link_poll = None
        self.battery_read = None
        self.battery_read_token = None
        self.reconnect = None
        self.battery = None
        self.battery_refresh_pending = False
        self.battery_refresh_token = 0

        self.report_counter = 0
        self.last_forwarded = None
        self.latest_since_wake = None
        self.wake_time = None
        self.first_report_logged = False
        self.pending_report = None
        self.pending_report_deadline = None
        self.pending_report_generation = 0
        self.pending_release = None
        self.pending_release_deadline = None
        self.pending_release_generation = 0
        self.pending_release_nonce = None
        self.pending_release_session = None
        self.last_loop = None
        self._error_log_times = {}

    @staticmethod
    def _make_wake_pipe():
        read_fd, write_fd = os.pipe()
        try:
            os.set_blocking(read_fd, False)
            os.set_blocking(write_fd, False)
            os.set_inheritable(read_fd, False)
            os.set_inheritable(write_fd, False)
        except Exception:
            for fd in (read_fd, write_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        return read_fd, write_fd

    def _init_wake_pipe(self):
        try:
            read_fd, write_fd = self._make_wake_pipe()
        except Exception as error:
            self._wake_pipe_retry_at = clock() + 1
            self._log_wake_pipe_error(error)
            return False
        with self._wake_lock:
            old_read_fd = self._wake_read_fd
            old_write_fd = self._wake_write_fd
            self._wake_read_fd = read_fd
            self._wake_write_fd = write_fd
        self._wake_pipe_retry_at = 0
        for fd in (old_read_fd, old_write_fd):
            if fd is None or fd in (read_fd, write_fd):
                continue
            try:
                os.close(fd)
            except OSError:
                pass
        return True

    def _log_wake_pipe_error(self, error):
        now = time.monotonic()
        last = self._wake_pipe_last_log
        if last is not None and now - last < 5:
            return
        self._wake_pipe_last_log = now
        logging.warning("Sender self-pipe unavailable: %s", type(error).__name__)

    def _maintain_wake_pipe(self, now):
        with self._wake_lock:
            missing = self._wake_read_fd is None or self._wake_write_fd is None
        if not missing or now < self._wake_pipe_retry_at:
            return
        self._wake_pipe_retry_at = now + 1
        self._init_wake_pipe()

    def _wake_for_future(self, _future):
        with self._wake_lock:
            fd = self._wake_write_fd
            if fd is None:
                return
            try:
                os.write(fd, b"x")
            except (BlockingIOError, OSError):
                pass

    def _drain_wake_pipe(self):
        broken = False
        with self._wake_lock:
            fd = self._wake_read_fd
            if fd is None:
                return
            while True:
                try:
                    data = os.read(fd, 4096)
                except BlockingIOError:
                    break
                except OSError:
                    broken = True
                    break
                if not data:
                    broken = True
                    break
        if broken:
            self._recover_wake_pipe_after_error()

    def _close_wake_pipe(self):
        with self._wake_lock:
            read_fd = self._wake_read_fd
            write_fd = self._wake_write_fd
            self._wake_read_fd = None
            self._wake_write_fd = None
        for fd in (read_fd, write_fd):
            if fd is None:
                continue
            try:
                os.close(fd)
            except OSError:
                pass

    def _submit_pool(self, fn, *args):
        future = self.pool.submit(fn, *args)
        future.add_done_callback(self._wake_for_future)
        return future

    def step(self):
        now = clock()
        clock_jump = self.last_loop is not None and now - self.last_loop > 3
        self.last_loop = now
        pending_at_start = (self.pending_report, self.pending_report_deadline,
                            self.pending_report_generation, self.pending_release,
                            self.pending_release_deadline, self.pending_release_generation)

        self._submit_initial_dns()
        if not self._registration_initialized:
            self._read_initial_registration(now)
        self._drain_watcher(now)
        self._scan_pad(now, force=clock_jump)

        timeout = self._select_timeout(now)
        readers = []
        watcher_fd = self._watcher_fd()
        if watcher_fd is not None:
            readers.append(watcher_fd)
        if self.pad is not None:
            readers.append(self.pad)
        if self.sock is not None:
            readers.append(self.sock)
        if self._wake_read_fd is not None:
            readers.append(self._wake_read_fd)
        writers = []
        if ((self.pending_report is not None or self.pending_release is not None) and
                self.sock is not None):
            writers.append(self.sock)
        try:
            readable, _writable, _error = select.select(readers, writers, [], timeout)
        except OSError as error:
            wake_fds = (self._wake_read_fd, self._wake_write_fd)
            if error.errno == errno.EBADF and any(
                    fd is not None and not self._fd_valid(fd) for fd in wake_fds):
                self._recover_wake_pipe_after_error()
                return
            raise

        now = clock()
        self._handle_readable(readable, now)
        if ((self.pending_report is not None or self.pending_release is not None) and
                (self.pending_report, self.pending_report_deadline,
                 self.pending_report_generation, self.pending_release,
                 self.pending_release_deadline, self.pending_release_generation) == pending_at_start):
            self._retry_pending_report(now)
        self._drain_wake_pipe()
        self._maintain_wake_pipe(now)
        self._finish_futures(now)
        self._manage_socket(now)
        self._timed_actions(now)
        self._manage_dns(now)
        self._maintain_registration(now)
        self._manage_bluez(now)

    def run_forever(self, stop=None):
        while stop is None or not stop.is_set():
            try:
                self.step()
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as error:
                self._log_loop_error(error)
                self._reset_after_error()
                try:
                    select.select([], [], [], 0.05)
                except Exception:
                    pass

    def close(self):
        self._close_wake_pipe()
        for future in self._futures():
            try:
                future.cancel()
            except Exception:
                pass
        self.resolution = None
        self.registration_read = None
        self.link_poll = None
        self.battery_read = None
        self.battery_read_token = None
        self.reconnect = None

        fd = self.pad
        self.pad = None
        self.pad_node = None
        self.linked = False
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass
        sock = self.sock
        self.sock = None
        self.session = None
        self.endpoint = None
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    def _futures(self):
        result = []
        if self.resolution is not None:
            result.append(self.resolution)
        if self.registration_read is not None:
            result.append(self.registration_read)
        if self.link_poll is not None:
            result.append(self.link_poll[0])
        if self.battery_read is not None:
            result.append(self.battery_read[0])
        if self.reconnect is not None:
            result.append(self.reconnect[0])
        return result

    def _log_loop_error(self, error):
        cls = type(error)
        now = time.monotonic()
        if now - self._error_log_times.get(cls, -5) < 5:
            return
        self._error_log_times[cls] = now
        logging.warning("Sender loop error: %s", cls.__name__)

    @staticmethod
    def _fd_valid(fd):
        try:
            number = fd.fileno() if hasattr(fd, "fileno") else fd
        except Exception:
            return False
        if not isinstance(number, int) or number < 0:
            return False
        try:
            os.fstat(number)
        except (OSError, ValueError, TypeError, OverflowError):
            return False
        return True

    def _reset_after_error(self):
        try:
            now = clock()
        except Exception:
            now = time.monotonic()
        recoveries = (
            lambda: self._recover_pad_after_error(now),
            lambda: self._recover_socket_after_error(now),
            self._recover_watcher_after_error,
            self._recover_wake_pipe_after_error,
        )
        for recovery in recoveries:
            try:
                recovery()
            except Exception:
                pass
        if self.pad is None and self.linked:
            try:
                self._set_linked(False, now)
            except Exception:
                self.linked = False
                self.latest_since_wake = None

    def _recover_pad_after_error(self, now):
        fd = self.pad
        if fd is None:
            return
        try:
            self._close_pad(now)
        except Exception:
            if self.pad == fd:
                self.pad = None
                self.pad_node = None
                self.pad_generation += 1
                try:
                    os.close(fd)
                except Exception:
                    pass
            self.linked = False
            self.latest_since_wake = None

    def _recover_socket_after_error(self, now):
        sock = self.sock
        if sock is None or self._fd_valid(sock):
            return
        try:
            self._socket_error(now)
        except Exception:
            if self.sock is sock:
                self.sock = None
                self.endpoint = None
                self.session = None
            try:
                sock.close()
            except Exception:
                pass
            self.socket_retry_at = now + 0.1

    def _recover_watcher_after_error(self):
        watcher = self.watcher
        if watcher is None:
            return
        try:
            fd = watcher.fileno()
        except Exception:
            invalid = True
        else:
            invalid = fd is None or not self._fd_valid(fd)
        if not invalid:
            return
        try:
            watcher.close()
        except Exception:
            pass
        if self.watcher is watcher:
            self.watcher = None
        self.next_rescan = 0

    def _recover_wake_pipe_after_error(self):
        with self._wake_lock:
            read_fd = self._wake_read_fd
            write_fd = self._wake_write_fd
        if read_fd is None and write_fd is None:
            return
        read_valid = read_fd is not None and self._fd_valid(read_fd)
        write_valid = write_fd is not None and self._fd_valid(write_fd)
        if read_valid and write_valid:
            return
        with self._wake_lock:
            if (self._wake_read_fd != read_fd or
                    self._wake_write_fd != write_fd):
                return
            self._wake_read_fd = None
            self._wake_write_fd = None
        for fd in (read_fd, write_fd):
            if fd is None:
                continue
            try:
                os.close(fd)
            except OSError:
                pass
        self._init_wake_pipe()

    def _finish_battery_read(self, future, address, now):
        try:
            value = future.result()
        except Exception:
            value = None
        refresh_token = self.battery_read_token
        self.battery_read = None
        self.battery_read_token = None
        completed_refresh = (refresh_token is not None and
                             refresh_token == self.battery_refresh_token)
        if completed_refresh:
            self.battery_refresh_pending = False
        if completed_refresh or not self.battery_refresh_pending:
            self.next_battery_read = now + 30
        if address == self.address and value is not None and value != self.battery:
            self.battery = value
            self.next_battery_send = 0

    def _finish_futures(self, now):
        if self.resolution is not None and self.resolution.done():
            try:
                new = self.resolution.result()
                if new:
                    self.endpoints = list(new)
            except Exception:
                new = []
            self.resolution = None
            self.next_dns = now + (20 if new else 3)

        if self.registration_read is not None:
            future = self.registration_read
            if future.done():
                self.registration_read = None
                try:
                    address = future.result()
                except Exception as error:
                    self._log_loop_error(error)
                else:
                    if self._apply_device_address(address, now):
                        self._scan_pad(now, force=True)

        if self.link_poll is not None:
            future, address, generation, counter = self.link_poll
            if future.done():
                try:
                    state = future.result()
                except Exception:
                    state = None
                self.link_poll = None
                self.next_link_poll = now + 1
                if (state is False and self.pad is not None and self.address == address and
                        self.pad_generation == generation and self.report_counter == counter):
                    self._set_linked(False, now)

        if self.battery_read is not None:
            future, address = self.battery_read
            if future.done():
                self._finish_battery_read(future, address, now)

        if self.reconnect is not None:
            future, _address = self.reconnect
            if future.done():
                try:
                    future.result()
                except Exception:
                    pass
                self.reconnect = None

    def _read_initial_registration(self, now):
        self._registration_initialized = True
        self._apply_device_address(selected_device(self.path), now)
        self.next_registration_read = now + REGISTRATION_INTERVAL

    def _maintain_registration(self, now):
        if not self._registration_initialized or self._wake_quiet_active(now):
            return
        if self.registration_read is not None or now < self.next_registration_read:
            return
        self.next_registration_read = now + REGISTRATION_INTERVAL
        self.registration_read = self._submit_pool(selected_device, self.path)

    def _apply_device_address(self, address, now):
        if address == self.address:
            return False
        if self.pad is not None:
            self._close_pad(now)
        self.address = address
        self.battery = None
        self.last_forwarded = None
        self.next_reconnect = 0
        self.next_rescan = now
        self._request_battery_read(now)
        return True

    def _submit_initial_dns(self):
        if self._initial_dns_submitted:
            return
        if self.resolution is None:
            self.resolution = self._submit_pool(resolve, *self.destination)
        self._initial_dns_submitted = True

    def _manage_dns(self, now):
        if self._wake_quiet_active(now):
            return
        if self.resolution is None and now >= self.next_dns:
            self.resolution = self._submit_pool(resolve, *self.destination)

    def _manage_socket(self, now):
        if self.sock is not None:
            if now - self.last_challenge >= 4 or self.endpoint not in self.endpoints:
                self._socket_error(now)
        if self.sock is not None or not self.endpoints or now < self.socket_retry_at:
            return

        endpoint = self.endpoints[self.candidate % len(self.endpoints)]
        self.candidate += 1
        family, peer = endpoint
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            try:
                sock.connect(peer)
                sock.setblocking(False)
                session = Session(self.key)
            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass
                raise
        except Exception:
            self.endpoint = None
            self.socket_retry_at = now + 0.1
            return
        self.endpoint = endpoint
        self.sock = sock
        self.session = session
        self.last_challenge = now
        self.next_hello = now
        self.next_keepalive = now

    def _manage_bluez(self, now):
        quiet = self._wake_quiet_active(now)
        if (not quiet and self.pad is not None and self.address and self.link_poll is None and
                now >= self.next_link_poll):
            future = self._submit_pool(bluez_link_state, self.address)
            self.link_poll = (future, self.address, self.pad_generation, self.report_counter)

        if self.address:
            if self.battery_read is not None:
                future, address = self.battery_read
                if future.done():
                    self._finish_battery_read(future, address, now)
                elif (self.battery_refresh_pending and
                        self.battery_read_token != self.battery_refresh_token):
                    try:
                        cancelled = future.cancel()
                    except Exception:
                        cancelled = False
                    if cancelled:
                        self.battery_read = None
                        self.battery_read_token = None
                    elif future.done():
                        self._finish_battery_read(future, address, now)
            if self.battery_read is None:
                due = self.battery_refresh_pending or now >= self.next_battery_read
                if due and not quiet:
                    self._submit_battery_read()

        if (not quiet and self.pad is None and self.address and self.reconnect is None and
                now >= self.next_reconnect):
            future = self._submit_pool(bluez_connected, self.address, True)
            self.reconnect = (future, self.address)
            self.next_reconnect = now + 30

    def _watcher_fd(self):
        if self.watcher is None:
            return None
        return self.watcher.fileno()

    def _drain_watcher(self, now):
        if self.watcher is None:
            return
        events = self.watcher.drain()
        if events is None:
            if self.pad is not None and self.pad_node and not self._pad_node_still_valid(self.pad_node):
                self._close_pad(now)
            if self.pad is None:
                self._scan_pad(now, force=True)
            return
        if not events:
            return

        if self.pad is not None:
            if self.pad_node in events and self._open_node_event_is_delete():
                self._close_pad(now)
            if self.pad is not None:
                return

        if not self.address:
            return
        for name in sorted(events):
            if not name.startswith("hidraw"):
                continue
            if self._try_open_pad(now, name):
                break

    def _scan_pad(self, now, force=False):
        if self.pad is not None or not self.address:
            return
        interval = 1 if self._watcher_fd() is not None else 0.25
        if not force and now < self.next_rescan:
            return
        self.next_rescan = now + interval
        self._try_open_pad(now)

    def _try_open_pad(self, now, name=None):
        if self.pad is not None or not self.address:
            return False
        if name is None:
            fd = open_pad(self.address)
        else:
            fd = open_pad(self.address, name)
        if fd is None:
            return False
        self.pad = fd
        self.pad_generation += 1
        self.pad_node = name if name is not None else self._identify_pad_node(fd)
        self._set_linked(True, now)
        logging.info("Attached to registered TK053")
        return True

    def _identify_pad_node(self, fd):
        try:
            dev = os.fstat(fd).st_rdev
        except OSError:
            return None
        wanted = f"{os.major(dev)}:{os.minor(dev)}"
        try:
            nodes = list(Path("/sys/class/hidraw").glob("hidraw*"))
        except OSError:
            return None
        for node in nodes:
            try:
                if (node / "dev").read_text().strip() == wanted:
                    return node.name
            except OSError:
                continue
        return None

    def _open_node_event_is_delete(self):
        masks = getattr(self.watcher, "event_masks", None)
        if isinstance(masks, dict) and self.pad_node in masks:
            return bool(masks[self.pad_node] & IN_DELETE)
        return not self._pad_node_still_valid(self.pad_node)

    def _pad_node_still_valid(self, name):
        if self.pad is None or self.address is None or name is None:
            return False
        if not hid_matches(Path("/sys/class/hidraw") / name, self.address):
            return False
        try:
            return os.stat("/dev/" + name).st_rdev == os.fstat(self.pad).st_rdev
        except OSError:
            return False

    def _close_pad(self, now):
        fd = self.pad
        if fd is None:
            return
        if self.linked:
            self._set_linked(False, now)
        self.pad = None
        self.pad_node = None
        self.pad_generation += 1
        try:
            os.close(fd)
        except OSError:
            pass
        logging.info("Closed TK053 stream")

    def _set_linked(self, linked, now):
        if self.linked == linked:
            return
        if linked:
            self.linked = True
            self.wake_time = now
            self.first_report_logged = False
            self.latest_since_wake = None
            self._send_immediate_hello(now)
            self.next_wake_hello = now + 0.003
            if self.session is not None and self.session.nonce is not None:
                self._send_session_frame(b"K", b"", now)
                self.next_keepalive = now + 0.4
            self._request_battery_read(now)
        else:
            self._clear_pending_report()
            self._send_neutral_release(now)
            self.linked = False
            self.latest_since_wake = None
            logging.info("TK053 link lost")

    def _send_immediate_hello(self, now):
        if self.sock is None or self.session is None:
            return
        self.next_hello = now + 0.5
        self._send_frame(self.session.hello(), now)

    def _submit_battery_read(self):
        refresh_token = self.battery_refresh_token if self.battery_refresh_pending else None
        future = self._submit_pool(bluez_battery, self.address)
        self.battery_read = (future, self.address)
        self.battery_read_token = refresh_token

    def _request_battery_read(self, _now):
        self.battery_refresh_token += 1
        self.battery_refresh_pending = True
        self.next_battery_read = 0

    def _send_neutral_release(self, now):
        payload = self.last_forwarded
        if payload is None or len(payload) != 20:
            return
        count = min(payload[18], 4)
        touching = any(payload[index * 4] & 2 for index in range(count))
        if not touching and not (payload[19] & 1):
            return
        if self.sock is None or self.session is None or self.session.nonce is None:
            return
        neutral = bytes(16) + payload[16:18] + bytes(2)
        self._send_release_frame(neutral, now)

    def _close_socket(self):
        sock = self.sock
        self.sock = None
        self.endpoint = None
        self.session = None
        self._clear_pending_release()
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _socket_error(self, now):
        self._close_socket()
        self.socket_retry_at = now + 0.1

    def _wake_quiet_active(self, now):
        return self.wake_time is not None and now < self.wake_time + WAKE_QUIET

    def _select_timeout(self, now):
        deadlines = []
        quiet = self._wake_quiet_active(now)
        if quiet:
            deadlines.append(self.wake_time + WAKE_QUIET)
        if self.resolution is None and not quiet:
            deadlines.append(self.next_dns)
        if (self._registration_initialized and self.registration_read is None and
                not quiet):
            deadlines.append(self.next_registration_read)
        if self.sock is not None:
            deadlines.append(self.next_hello)
            if self.next_wake_hello is not None:
                deadlines.append(self.next_wake_hello)
            if (self.linked and self.session is not None and self.session.nonce is not None):
                deadlines.append(self.next_keepalive)
                if self.battery is not None:
                    deadlines.append(self.next_battery_send)
        elif self.endpoints:
            deadlines.append(self.socket_retry_at)
        if self.pad is not None:
            if self.link_poll is None and not quiet:
                deadlines.append(self.next_link_poll)
        elif self.address:
            deadlines.append(self.next_rescan)
            if self.reconnect is None and not quiet:
                deadlines.append(self.next_reconnect)
        if self.address and self.battery_read is None and not quiet:
            deadlines.append(self.next_battery_read)
        if self.pending_report is not None and self.pending_report_deadline is not None:
            deadlines.append(self.pending_report_deadline)
        if self.pending_release is not None and self.pending_release_deadline is not None:
            deadlines.append(self.pending_release_deadline)
        if not deadlines:
            timeout = 0.12
        else:
            timeout = max(0, min(0.12, min(deadlines) - now))
        pipe_missing = self._wake_read_fd is None or self._wake_write_fd is None
        if pipe_missing and self._futures():
            timeout = min(timeout, 0.01)
        return timeout

    def _handle_readable(self, readable, now):
        pad_generation = self.pad_generation
        watcher_fd = self._watcher_fd()
        if watcher_fd is not None and watcher_fd in readable:
            self._drain_watcher(now)
        if (self.pad is not None and
                (self.pad in readable or self.pad_generation != pad_generation)):
            self._read_pad(now)
        if self.sock is not None and self.sock in readable:
            self._read_socket(now)

    def _read_pad(self, now):
        # Bound each batch so hot input cannot starve keepalive or link checks.
        for _ in range(64):
            if self.pad is None:
                return
            try:
                report = os.read(self.pad, 256)
            except BlockingIOError:
                return
            except OSError:
                self._close_pad(now)
                return
            if not report:
                self._close_pad(now)
                return
            self.report_counter += 1
            self._set_linked(True, now)
            if len(report) == 21 and report[0] == 2:
                payload = report[1:]
                self.latest_since_wake = payload
                if self.session is not None and self.session.nonce is not None:
                    self._send_report(payload, now)

    def _read_socket(self, now):
        session = self.session
        if self.sock is None or session is None:
            return
        try:
            packet = self.sock.recv(512)
        except BlockingIOError:
            return
        except OSError:
            self._socket_error(now)
            return
        previous_nonce = session.nonce
        if not session.accept(packet):
            return
        self.last_challenge = now
        if session.nonce == previous_nonce:
            return
        self._clear_pending_release()
        self.next_battery_send = now
        if self.linked:
            if self.latest_since_wake is not None:
                sent = self._send_report(self.latest_since_wake, now, retrying=True)
            else:
                sent = self._send_session_frame(b"K", b"", now)
            self.next_keepalive = now + 0.4 if sent else now
        logging.info("Authenticated Mac receiver")

    def _timed_actions(self, now):
        if self.sock is None or self.session is None:
            return
        if self.next_wake_hello is not None and now >= self.next_wake_hello:
            self.next_wake_hello = None
            self._send_frame(self.session.hello(), now)
            if self.sock is None or self.session is None:
                return
        if now >= self.next_hello:
            self.next_hello = now + 0.5
            self._send_frame(self.session.hello(), now)
        if not self.linked or self.session is None or self.session.nonce is None:
            return
        if now >= self.next_keepalive:
            self.next_keepalive = now + 0.4
            self._send_session_frame(b"K", b"", now)
        if self.session is not None and self.battery is not None and now >= self.next_battery_send:
            # Retransmit the latest sample at the next interval if the socket cannot take it.
            self.next_battery_send = now + 5
            self._send_session_frame(b"B", bytes([self.battery]), now)

    def _remember_pending_report(self, payload, now, restart=True):
        replacement = restart or self.pending_report != payload
        if replacement:
            self.pending_report_generation += 1
        if replacement or self.pending_report_deadline is None:
            self.pending_report_deadline = now + REPORT_RETRY_TIMEOUT
        self.pending_report = payload

    def _clear_pending_report(self):
        self.pending_report = None
        self.pending_report_deadline = None

    def _remember_pending_release(self, payload, now, restart=True):
        session = self.session
        nonce = session.nonce if session is not None else None
        replacement = (restart or self.pending_release != payload or
                       self.pending_release_session is not session or
                       self.pending_release_nonce != nonce)
        if replacement:
            self.pending_release_generation += 1
            self.pending_release_deadline = now + REPORT_RETRY_TIMEOUT
        self.pending_release = payload
        self.pending_release_session = session
        self.pending_release_nonce = nonce

    def _clear_pending_release(self):
        self.pending_release = None
        self.pending_release_deadline = None
        self.pending_release_nonce = None
        self.pending_release_session = None

    def _flush_pending_release(self, now):
        payload = self.pending_release
        if payload is None:
            return True
        session = self.session
        if (session is None or session is not self.pending_release_session or
                session.nonce != self.pending_release_nonce):
            self._clear_pending_release()
            return True
        deadline = self.pending_release_deadline
        if deadline is not None and now >= deadline:
            self._clear_pending_release()
            return True
        if self.sock is None or session.nonce is None:
            return False
        return self._send_release_frame(payload, now, retrying=True)

    def _send_release_frame(self, payload, now, retrying=False):
        sent = self._send_session_frame(b"R", payload, now, retrying_report=retrying,
                                        pending_slot="release")
        if sent is None:
            return False
        self.last_forwarded = payload
        return True

    def _retry_pending_report(self, now):
        release_ready = self._flush_pending_release(now)
        payload = self.pending_report
        if payload is not None:
            deadline = self.pending_report_deadline
            if deadline is None or now >= deadline:
                self._clear_pending_report()
                payload = None
        if not release_ready or payload is None:
            return False
        if self.sock is None or self.session is None or self.session.nonce is None:
            return False
        return self._send_report(payload, now, retrying=True)

    def _send_report(self, payload, now, retrying=False):
        if self.sock is None or self.session is None or self.session.nonce is None:
            return False
        if not self._flush_pending_release(now):
            if (self.sock is not None and self.session is not None and
                    self.session.nonce is not None):
                self._remember_pending_report(payload, now, restart=not retrying)
            return False
        sent_at = self._send_session_frame(b"R", payload, now, timestamp=True,
                                           retrying_report=retrying)
        if sent_at is None:
            return False
        self.last_forwarded = payload
        if not self.first_report_logged:
            if self.wake_time is not None:
                logging.info("Forwarded first TK053 digitizer report %.1f ms after wake",
                             (sent_at - self.wake_time) * 1000)
            self.first_report_logged = True
        return True

    def _send_session_frame(self, kind, payload, now, timestamp=False, retrying_report=False,
                            pending_slot="report"):
        session = self.session
        if self.sock is None or session is None or session.nonce is None:
            return None
        frame = session.frame(kind, payload, commit=False)
        if frame is None:
            return None
        try:
            self.sock.send(frame)
        except BlockingIOError:
            if kind == b"R":
                if pending_slot == "release":
                    self._remember_pending_release(payload, now, restart=not retrying_report)
                elif pending_slot == "report":
                    self._remember_pending_report(payload, now, restart=not retrying_report)
            return None
        except OSError:
            self._socket_error(now)
            return None
        session.commit(kind)
        if kind == b"R":
            if pending_slot == "release":
                self._clear_pending_release()
            elif pending_slot == "report":
                self._clear_pending_report()
        return clock() if timestamp else True

    def _send_frame(self, frame, now):
        return self._send_frame_impl(frame, now, False) is not None

    def _send_frame_impl(self, frame, now, timestamp):
        if self.sock is None or frame is None:
            return None
        try:
            self.sock.send(frame)
            return clock() if timestamp else True
        except BlockingIOError:
            return None
        except OSError:
            self._socket_error(now)
            return None


def run(host, port, key, path):
    with ThreadPoolExecutor(max_workers=POOL_WORKERS) as pool:
        try:
            prewarm(pool, POOL_WORKERS)
        except Exception as error:
            logging.warning("Worker pool prewarm failed: %s", type(error).__name__)
        try:
            watcher = HidrawWatcher()
        except Exception as error:
            logging.warning("HidrawWatcher unavailable: %s", type(error).__name__)
            watcher = None
        proxy = Proxy((host, port), key, path, pool, watcher)
        try:
            proxy.run_forever()
        finally:
            proxy.close()
            if watcher is not None:
                watcher.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--key-file", type=Path, default=KEY)
    parser.add_argument("--device-file", type=Path, default=DEVICE)
    args = parser.parse_args()
    log_queue = queue.Queue()
    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(logging.Formatter("%(message)s"))
    listener = logging.handlers.QueueListener(log_queue, stream_handler)
    queue_handler = logging.handlers.QueueHandler(log_queue)
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
    root_logger.addHandler(queue_handler)
    listener.start()
    try:
        try:
            host, port, key = load_config(args.config, args.key_file)
            run(host, port, key, args.device_file)
        except (KeyError, OSError, ValueError, configparser.Error) as error:
            # ConfigParser exceptions may include raw lines. Never log configuration text.
            raise SystemExit("Proxy configuration or device access failed: " + type(error).__name__) from None
    finally:
        listener.stop()


if __name__ == "__main__":
    main()
