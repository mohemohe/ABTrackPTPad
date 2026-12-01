import hmac
import tempfile
import unittest
from concurrent.futures import Future
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

import sender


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

    def test_stream_repeats_battery_on_idle_and_refreshes_on_change_and_new_nonce(self):
        key = bytes(32)
        session = sender.Session(key)
        sock = Mock()
        address = "01:23:45:67:89:AB"
        now = 0
        reads = []
        updates = []

        def submit(fn, *args):
            future = Future()
            if fn is sender.bluez_battery:
                self.assertEqual(args, (address,))
                reads.append(now)
                future.set_result(0 if len(reads) == 1 else 255)
            elif fn is sender.resolve:
                future.set_result([(sender.socket.AF_INET, ("127.0.0.1", 41953))])
            else:
                self.assertIs(fn, sender.bluez_connected)
                future.set_result(now < 35)
            return future

        def advance(readers, *_):
            nonlocal now
            now += 1
            self.assertLess(now, 40)
            return ([sock] if sock in readers else []), [], []

        def send(packet):
            if packet[4:5] == b"B":
                updates.append((now, packet[45]))

        sock.send.side_effect = send
        sock.recv.side_effect = lambda _: session.signed(b"C", session.sender + bytes([1 if now < 4 else 2]) * 16)
        with ExitStack() as patches:
            patches.enter_context(patch("sender.clock", side_effect=lambda: now))
            patches.enter_context(patch("sender.selected_device", return_value=address))
            patches.enter_context(patch("sender.Session", return_value=session))
            patches.enter_context(patch("sender.socket.socket", return_value=sock))
            patches.enter_context(patch("sender.select.select", side_effect=advance))
            sender.stream(42, address, ("localhost", 41953), key, None, Mock(submit=submit))

        self.assertEqual(reads, [0, 31])
        self.assertEqual(updates, [(2, 0), (4, 0), (9, 0), (14, 0), (19, 0), (24, 0), (29, 0), (33, 255)])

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


if __name__ == "__main__":
    unittest.main()
