"""Pairing regression tests use local D-Bus messages and never connect to bluetoothd."""
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

try:
    import dbus.lowlevel
except ImportError:
    dbus = None

loader = SourceFileLoader("abtrack_pair", str(Path(__file__).with_name("abtrack-pair")))
pair = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(pair)
ADDRESS = "AA:BB:CC:DD:EE:01"
OTHER = "AA:BB:CC:DD:EE:02"


@unittest.skipUnless(dbus, "requires python3-dbus")
class PairTests(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        for attr, value in (("STATE", Path(state.name)), ("dbus", dbus)):
            change = patch.object(pair, attr, value, create=True)
            change.start()
            self.addCleanup(change.stop)
        self.bluez = object.__new__(pair.BlueZ)
        self.bluez.props = Mock()
        self.bluez.adapter = Mock()

    def test_adopt_sends_properties_set_with_variants(self):
        path = pair.ADAPTER_PATH + "/dev_" + ADDRESS.replace(":", "_")
        props = {"Address": ADDRESS, "Name": "amazon_tp 2", "Bonded": True}
        device_props = Mock()
        self.bluez.find = Mock(return_value=(path, props))
        self.bluez.connect = Mock(return_value=props)
        self.bluez.iface = Mock(return_value=device_props)
        self.bluez.props.Get.side_effect = ["pi", "MAC"]
        pair.configure(self.bluez, "adopt", ADDRESS, None)
        self.assertEqual(pair.binding(), ADDRESS)

        for proxy, obj, iface, prop, value, value_type in (
            (self.bluez.props, pair.ADAPTER_PATH, pair.ADAPTER, "Alias", "MAC", dbus.String),
            (device_props, path, pair.DEVICE, "Trusted", True, dbus.Boolean),
        ):
            proxy.Set.assert_called_once()
            msg = dbus.lowlevel.MethodCallMessage(pair.BLUEZ, obj, pair.PROPS, "Set")
            msg.append(*proxy.Set.call_args.args)  # Infer the types just like the non-introspecting proxy.
            self.assertEqual(msg.get_signature(), "ssv")
            args = msg.get_args_list()
            self.assertEqual(args, [iface, prop, value])
            self.assertIsInstance(args[2], value_type)
            self.assertEqual(args[2].variant_level, 1)

    def test_unpair_removes_only_registered_pad(self):
        devices = {}
        for addr in (ADDRESS, OTHER):
            path = pair.ADAPTER_PATH + "/dev_" + addr.replace(":", "_")
            devices[path] = {pair.DEVICE: {"Address": addr, "Name": "amazon_tp 1",
                                          "Adapter": pair.ADAPTER_PATH, "Bonded": True}}
        self.bluez.manager = Mock()
        self.bluez.manager.GetManagedObjects.return_value = devices
        self.bluez.adapter.RemoveDevice.side_effect = lambda path, timeout: devices.pop(path)
        pair.save_binding(ADDRESS)
        pair.unpair(self.bluez, pair.binding())
        self.bluez.adapter.RemoveDevice.assert_called_once()
        obj = self.bluez.adapter.RemoveDevice.call_args.args[0]
        self.assertIsInstance(obj, dbus.ObjectPath)
        self.assertEqual([p[pair.DEVICE]["Address"] for p in devices.values()], [OTHER])
        self.assertIsNone(pair.binding())


if __name__ == "__main__":
    unittest.main()
