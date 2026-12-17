"""The new-device watch: what counts as new, what is pushed, and what outside viewers see.
python -m unittest discover -s tests"""
import copy
import ipaddress
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import alerts  # noqa: E402
import lanscan  # noqa: E402
import lanwatch  # noqa: E402

NET, T0, H = ["10.0.0.0/24"], 1_800_000_000.0, 3600
CFG = {**lanwatch.DEFAULTS, "networks": NET, "alert": True}
A, B, C = "3c:00:00:00:00:0a", "3c:00:00:00:00:0b", "3c:00:00:00:00:0c"


class Watch(unittest.TestCase):
    def setUp(self):
        self.state = {"nets": {}, "devices": {}, "last": None}
        self.sent = []

    def go(self, at, found, cfg=CFG, mapped=frozenset(), ok=True):
        ask = lanwatch.fold(self.state, found, cfg["networks"], cfg, T0 + at)
        lanwatch.tell(self.state, cfg, mapped, lambda *a: self.sent.append(a) or ok)
        v = lanwatch.view(self.state, cfg, mapped, T0 + at)
        return ask, [d["ip"] for d in v["devices"] if d["new"]], v

    def test_learns_then_reports_once(self):
        self.assertEqual(self.go(0, {"10.0.0.5": A})[:2], (["10.0.0.5"], []))
        self.assertEqual(self.go(2 * H, {"10.0.0.5": A, "10.0.0.6": B})[1], [])            # still learning
        lanwatch.describe(self.state, [{"ip": "10.0.0.5", "name": "nas", "hint": ""}], T0 + 2 * H)
        ask, new, _ = self.go(30 * H, {"10.0.0.5": A, "10.0.0.7": C})
        self.assertEqual((ask, new, len(self.sent)), (["10.0.0.7"], ["10.0.0.7"], 1))       # the known one isn't asked again
        self.go(31 * H, {"10.0.0.7": C})
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.go((30 + 8 * 24) * H, {"10.0.0.7": C})[1], [])                # no longer new after a week

    def test_new_address_same_hardware_is_not_new(self):
        self.go(0, {"10.0.0.5": A})
        self.assertEqual(self.go(48 * H, {"10.0.0.99": A})[1], [])

    def test_map_names_and_accept_vouch(self):
        self.go(0, {})
        found = {"10.0.0.5": A, "10.0.0.6": B, "10.0.0.7": C}
        cfg = {**CFG, "names": {B.upper(): "TV"}}
        self.assertEqual(self.go(48 * H, found, cfg, {"10.0.0.5"})[1], ["10.0.0.7"])
        self.assertEqual(lanwatch.accept(self.state, [C]), 1)
        self.assertEqual(self.go(49 * H, found, cfg, {"10.0.0.5"})[1], [])

    def test_other_hardware_on_a_mapped_address_is_new(self):
        self.go(0, {"10.0.0.5": A}, mapped={"10.0.0.5"})
        self.assertEqual(self.go(48 * H, {"10.0.0.5": B}, mapped={"10.0.0.5"})[1], ["10.0.0.5"])

    def test_each_network_learns_for_itself(self):
        self.go(0, {"10.0.0.5": A})
        cfg = {**CFG, "networks": [*NET, "10.0.9.0/24"]}
        self.assertEqual(self.go(48 * H, {"10.0.9.1": None, "10.0.0.6": B}, cfg)[1], ["10.0.0.6"])

    def test_firewall_fills_in_routed_networks(self):
        nets = [ipaddress.ip_network(n) for n in ("10.0.0.0/24", "10.0.30.0/24")]
        with tempfile.TemporaryDirectory() as t, mock.patch.object(lanwatch, "FIREWALL", Path(t) / "fw.json"):
            found = {"10.0.0.5": A, "10.0.30.9": None}
            lanwatch.add_routed(found, nets, T0)                                            # no file: nothing changes
            self.assertEqual(found, {"10.0.0.5": A, "10.0.30.9": None})
            lanwatch.FIREWALL.write_text(json.dumps({"collected_at": T0 - 60, "arp": {"10.0.0.8": "x", "10.0.30.9": B, "10.0.30.10": C}}))
            lanwatch.add_routed(found, nets, T0 + 7200)                                     # too old
            self.assertIsNone(found["10.0.30.9"])
            lanwatch.add_routed(found, nets, T0)
            self.assertEqual(found, {"10.0.0.5": A, "10.0.30.9": B, "10.0.30.10": C})       # the local network speaks for itself

    def test_learning_the_hardware_address_later_is_not_a_new_device(self):
        self.go(0, {"10.0.0.5": None})
        self.assertEqual(self.go(48 * H, {"10.0.0.5": A})[1], [])
        self.assertEqual(list(self.state["devices"]), [A])

    def test_failed_push_is_retried_and_turning_alerts_on_is_quiet(self):
        self.go(0, {})
        self.go(48 * H, {"10.0.0.5": A}, ok=False)
        self.go(49 * H, {"10.0.0.5": A})
        self.assertEqual(len(self.sent), 2)
        self.go(50 * H, {"10.0.0.6": B}, {**CFG, "alert": False})
        self.go(51 * H, {"10.0.0.6": B})
        self.assertEqual(len(self.sent), 2)

    def test_many_at_once_is_one_push(self):
        self.go(0, {})
        self.go(48 * H, {f"10.0.0.{i}": f"3c:00:00:00:01:{i:02x}" for i in range(10, 40)})
        self.assertEqual(len(self.sent), 1)
        self.assertIn("30 new devices", self.sent[0][0])
        with mock.patch.object(alerts, "FORMAT", "json"):
            self.assertNotIn(b"10.0.0.", alerts.payload(*self.sent[0])[0])

    def test_state_survives_a_restart_and_broken_files(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(lanwatch, "FILE", Path(t) / "devices.json"):
            self.assertEqual(lanwatch.load()["devices"], {})
            self.go(0, {"10.0.0.5": A})
            lanwatch.save(self.state)
            self.assertEqual(lanwatch.load(), self.state)
            lanwatch.FILE.write_text("{half")
            self.assertEqual(lanwatch.load()["last"], None)

    def test_outside_viewers_get_no_addresses(self):
        with mock.patch.dict(os.environ, {"LAYOUT": os.path.join(os.path.dirname(lanwatch.__file__), "layout.example.json")}):
            import server
        v = self.go(0, {"10.0.0.5": A})[2]
        out = str(server.redact({"network": copy.deepcopy(v)}, True))
        self.assertNotIn("10.0.0.5", out)
        self.assertNotIn(A, out)

    def test_bad_settings_are_named(self):
        for w in ({"networks": ["8.8.8.0/24"]}, {"minutes": 1}, {"netwroks": []}):
            self.assertTrue(lanwatch.check({"watch": w}), w)
        self.assertEqual(lanwatch.check({}), [])


class Find(unittest.TestCase):
    def test_router_answering_for_everyone_is_ignored(self):
        net = [ipaddress.ip_network("10.0.9.0/28")]
        with mock.patch.object(lanscan, "neighbours", dict), \
             mock.patch.object(lanscan, "probe", lambda ip, p: "open" if (ip, p) == ("10.0.9.4", 80) else "refused"):
            self.assertEqual(lanscan.find(net), {"10.0.9.4": None})


if __name__ == "__main__":
    unittest.main()
