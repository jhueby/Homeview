"""Drafting layout.json: the LAN scanner's limits, and that every draft is a valid, readable map.
python -m unittest discover -s tests"""
import copy
import http.server
import ipaddress
import itertools
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import config  # noqa: E402
import discover  # noqa: E402
import lanscan  # noqa: E402


def device(ip, name="", apps=(), ports=(), mac=None, gw="10.0.0.1"):
    web = [{"port": p, "url": f"http://{ip}:{p}/", "app": a, "kind": k, "title": a} for p, a, k in apps]
    return lanscan.summarise({"ip": ip, "mac": mac, "name": name, "ports": [p for p, *_ in apps] + list(ports), "web": web}, gw)


DEVICES = [device("10.0.0.1", ports=[443]), device("10.0.0.11", "pve1", [(8006, "Proxmox VE", "host")]),
           device("10.0.0.30", "nas", [(5001, "Synology DSM", "nas")]), device("10.0.0.52", "plex", [(32400, "Plex", "service")]),
           device("10.0.0.60", "docker", [(3000, "Grafana", "service"), (9443, "Portainer", "service")]),
           device("10.0.0.90", ports=[62078], mac="da:00:00:00:00:01"), device("10.0.0.91", "printer", ports=[631])]
PROM = {"hosts": [{"instance": "10.0.0.11:9100", "name": "pve1", "sub": "Proxmox VE"}], "jobs": [], "guests": {"plex": "10.0.0.11:9100"},
        "wan": True, "plex": True, "synology": True}


def areas(*items):
    return [{"id": n.lower().replace(" ", "_"), "name": n, "floor": f, "used": True} for n, f in items]


def overlaps(boxes):
    return [(a, b) for a, b in itertools.combinations(boxes, 2)
            if a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]]


class Scanner(unittest.TestCase):
    def test_refuses_anything_but_a_small_private_network(self):
        for net in ("8.8.8.0/24", "0.0.0.0/0", "10.0.0.0/16", "2001:db8::/120", "nonsense"):
            with self.assertRaises(SystemExit):
                lanscan.networks([net])
        self.assertEqual(lanscan.networks(["10.0.0.7/24"]), [ipaddress.ip_network("10.0.0.0/24")])

    def test_raw_printer_port_is_never_used(self):
        self.assertNotIn(9100, {*lanscan.WEB, *lanscan.OTHER, *lanscan.ALIVE})

    def test_neighbour_tables(self):
        win = "  10.0.0.1     3c-ab-00-00-00-01     dynamic\n  10.0.0.255   ff-ff-ff-ff-ff-ff     static\n  224.0.0.22   01-00-5e-00-00-16  static"
        mac = "? (10.0.0.5) at 8:0:27:1:2:3 on en0 ifscope [ethernet]\n? (10.0.0.6) at (incomplete) on en0"
        linux = "IP address  HW type Flags HW address Mask Device\n10.0.0.7 0x1 0x2 08:00:27:aa:bb:cc * eth0\n10.0.0.8 0x1 0x0 00:00:00:00:00:00 * eth0"
        self.assertEqual(lanscan.parse_neighbours(win), {"10.0.0.1": "3c:ab:00:00:00:01"})
        self.assertEqual(lanscan.parse_neighbours(mac), {"10.0.0.5": "08:00:27:01:02:03"})
        self.assertEqual(lanscan.parse_neighbours(linux), {"10.0.0.7": "08:00:27:aa:bb:cc"})

    def test_real_scan_of_a_local_server(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"<html><title>Gra\x07fana</title>".replace(b"\x07", b""))

            def log_message(self, *_):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            with mock.patch.object(lanscan, "WEB", {port: "http"}), mock.patch.object(lanscan, "ALIVE", (port,)), \
                 mock.patch.object(lanscan, "OTHER", {}), mock.patch.object(lanscan, "neighbours", dict):
                found = lanscan.scan([ipaddress.ip_network("127.0.0.1/32")])
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual([(d["ip"], d["kind"], d["web"][0]["app"]) for d in found], [("127.0.0.1", "service", "Grafana")])

    def test_what_a_box_is(self):
        self.assertEqual(device("10.0.0.5", "gw", [(11434, "Ollama", "gpu"), (3000, "Grafana", "service")])["kind"], "service")
        self.assertEqual(device("10.0.0.5", "gpu1", [(11434, "Ollama", "gpu")])["kind"], "gpu")
        self.assertEqual(device("10.0.0.5", "OFFICE-NAS")["kind"], "nas")
        self.assertIsNone(device("10.0.0.5", "jonas-laptop")["kind"])
        self.assertEqual(device("10.0.0.5", "", [(8006, "Proxmox VE", "host")])["sub"], ".5")
        self.assertNotIn("phone", device("10.0.0.5", ports=[22], mac="da:00:00:00:00:01")["hint"])
        self.assertEqual(lanscan.identify("", "cisco-IOS", ""), ("Cisco IOS", "switch"))

    def test_device_text_is_made_safe(self):
        self.assertEqual(lanscan.clean("a\x1b[31m\n  b‮" + "x" * 99)[:8], "a [31m b")
        self.assertLessEqual(len(lanscan.clean("x" * 99)), 40)


class House(unittest.TestCase):
    def check(self, ha):
        h = discover.draft_house(ha)
        s = [(r["shape"]["x"], r["shape"]["y"], r["shape"]["x"] + r["shape"]["w"], r["shape"]["y"] + r["shape"]["h"]) for r in h["rooms"]]
        self.assertEqual(overlaps(s), [])
        self.assertTrue(all(x >= 0 and y >= 0 and x2 <= 1000 and y2 <= 560 for x, y, x2, y2 in s), s)
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "l.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"house": h}, f)
            self.assertEqual(config.check(config.load(p))[0], [])
        return h

    def test_floors_stack_and_a_basement_goes_underground(self):
        h = self.check({"areas": areas(("Bedroom", "up"), ("Kitchen", "main"), ("Laundry", "base"), ("Back yard", None)),
                        "floors": [{"id": "main", "name": "Main", "level": 0}, {"id": "base", "name": "Basement", "level": -1},
                                   {"id": "up", "name": "Upstairs", "level": 1}], "ids": ["person.alex", "sun.sun", "weather.home"]})
        y = {r["id"]: r["shape"]["y"] for r in h["rooms"]}
        self.assertTrue(y["bedroom"] < y["kitchen"] < 400 <= y["laundry"])
        self.assertEqual([lv["id"] for lv in h["levels"]], ["up", "main", "base", "outside"])
        self.assertEqual(h["rooms"][-1]["type"], "yard")
        self.assertEqual(h["globals"], {"weather": "weather.home", "sun": "sun.sun", "persons": ["person.alex"]})

    def test_any_number_of_rooms_fits(self):
        for n in (1, 6, 7, 13, 40):
            h = self.check({"areas": areas(*((f"Room {i}", None) for i in range(n))), "floors": [], "ids": []})
            self.assertEqual(len(h["rooms"]), n)

    def test_empty_areas_are_left_out(self):
        a = areas(("Attic", None))
        a[0]["used"] = False
        self.assertEqual(self.check({"areas": a, "floors": [], "ids": []})["rooms"], [])


class Lab(unittest.TestCase):
    def draft(self, prom=PROM, devices=DEVICES, **kw):
        return discover.draft_nodes(copy.deepcopy(prom), copy.deepcopy(devices), resolve=lambda h: h, **kw)

    def test_draft(self):
        nodes, links = self.draft(ha_url="http://10.0.0.40:8123", zones=True)
        by = {n["id"]: n for n in nodes}
        self.assertEqual(by["pve1"]["source"], "prom_host")                       # Prometheus and the scan: one box
        self.assertEqual(by["pve1"]["links"][0]["label"], "Proxmox VE")
        self.assertEqual((by["nas"]["source"], by["plex"]["source"], by["home_assistant"]["source"]), ("synology", "plex", "homeassistant"))
        self.assertEqual((by["docker"]["label"], by["docker"]["sub"]), ("docker", "Grafana, Portainer"))
        self.assertIn(["pve1", "plex", "guest"], links)
        self.assertIn(["internet", "router", "wan"], links)
        self.assertEqual(len(nodes), 8)

    def test_unrecognised_devices_stay_off_the_map(self):
        nodes, _ = self.draft()
        self.assertFalse({"10.0.0.90", "10.0.0.91"} & {n.get("ip") for n in nodes})
        self.assertIn("phone", DEVICES[-2]["hint"])

    def test_two_synologys_do_not_share_one_reading(self):
        nodes, _ = self.draft(devices=[*DEVICES, device("10.0.0.31", "nas2", [(5001, "Synology DSM", "nas")])])
        self.assertFalse(any(n.get("source") == "synology" for n in nodes if n.get("ip")))

    def test_placed_map_is_valid_and_readable(self):
        many = [device(f"10.0.1.{i}", f"app{i}", [(3000, "Grafana", "service"), (81, "Pi-hole", "service")]) for i in range(60)]
        for devices in (DEVICES, DEVICES + many[:20], DEVICES + many):
            nodes, links = self.draft(devices=devices, zones=True)
            placed, over = discover.place(nodes)
            self.assertEqual(len(placed) + len(over), len(nodes))
            size = lambda n: discover.SIZE.get(n["kind"], (150, 66))  # noqa: E731
            boxes = [(n["x"] - size(n)[0] / 2, n["y"] - size(n)[1] / 2, n["x"] + size(n)[0] / 2, n["y"] + size(n)[1] / 2) for n in placed]
            self.assertEqual(overlaps(boxes), [])
            self.assertTrue(all(b[0] >= 0 and b[1] >= 0 and b[2] <= 1400 and b[3] <= 760 for b in boxes))

    def test_missing_compares_by_address(self):
        d = config.load(os.path.join(ROOT, "layout.example.json"))
        nodes, _ = self.draft(devices=[*DEVICES, device("10.0.0.77", "new", [(8096, "Jellyfin", "service")])])
        house = discover.draft_house({"areas": areas(("Office", None), ("Attic", None)), "floors": [], "ids": []})
        new = discover.new_in(d, house, nodes, [{"host": "home.example.com"}, {"host": "new.example.com"}], DEVICES)
        self.assertEqual([n["label"] for n in new["lab.nodes"]], ["docker", "Jellyfin"])
        self.assertEqual([r["id"] for r in new["house.rooms"]], ["attic"])
        self.assertEqual([h["host"] for h in new["surface.hosts"]], ["new.example.com"])
        self.assertEqual([x["ip"] for x in new["devices"]], ["10.0.0.90", "10.0.0.91"])


if __name__ == "__main__":
    unittest.main()
