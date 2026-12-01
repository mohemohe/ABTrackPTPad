import hmac
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sender


class ProtocolTests(unittest.TestCase):
    def test_challenge_rotation_and_replay(self):
        key = bytes(range(32))
        session = sender.Session(key)
        self.assertIsNone(session.frame(b"K"))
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
        self.assertTrue(session.accept(first))
        self.assertEqual(session.frame(b"K")[37:45], (2).to_bytes(8, "big"))
        self.assertTrue(session.accept(second))
        self.assertFalse(session.accept(first))
        self.assertEqual(session.frame(b"K")[37:45], (1).to_bytes(8, "big"))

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
