"""What counts as a room's own temperature, and how layout props read."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("LAYOUT", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "layout.example.json"))
import config  # noqa: E402
import server  # noqa: E402


class Equipment(unittest.TestCase):
    def test_hardware_is_not_room_air(self):
        for n in ("NAS (Volume 1) average disk temp", "NAS (Drive 1) temperature", "MyNAS temperature", "Fireplace plug Temperature", "CPU temperature"):
            self.assertTrue(server.EQUIPMENT.search(n), n)

    def test_room_sensors_still_count(self):
        for n in ("Bedroom Temperature", "Living Room Temperature", "Thermostat Temperature", "Nursery temperature"):
            self.assertFalse(server.EQUIPMENT.search(n), n)


class Props(unittest.TestCase):
    def test_threshold_and_switch(self):
        st = {"sensor.fire_w": {"state": "1400", "attributes": {}}, "switch.tree": {"state": "off", "attributes": {}}}
        fire = server.describe_prop({"prop": "fireplace", "entity": "sensor.fire_w", "above": 10, "name": "Fireplace"}, st)
        tree = server.describe_prop({"prop": "tree", "entity": "switch.tree", "name": "Tree"}, st)
        self.assertTrue(fire["on"])
        self.assertFalse(tree["on"])


class LayoutChecks(unittest.TestCase):
    def errors(self, **room):
        d = json.loads(json.dumps(server.LAYOUT))
        d["house"]["rooms"][0].update(room)
        return config.check(d)[0]

    def test_furniture_and_props(self):
        self.assertEqual(self.errors(furniture="office", props=[{"prop": "fan", "entity": "switch.fan"}]), [])
        self.assertEqual(len(self.errors(furniture="castle")), 1)
        self.assertEqual(len(self.errors(props=[{"prop": "fan"}])), 1)

    def test_the_drawing_knows_every_choice(self):
        js = open(os.path.join(os.path.dirname(os.path.abspath(server.__file__)), "static", "house3d.js"), encoding="utf-8")
        with js:
            code = js.read()
        for k in config.FURNITURE:
            self.assertRegex(code, rf"\b{k}: \[\[")
        for k in config.PROPS:
            self.assertIn(f'"{k}"', code)


if __name__ == "__main__":
    unittest.main()
