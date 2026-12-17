"""Plex forward: known viewers never alert, strangers do.  python -m unittest discover -s tests"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import surface  # noqa: E402

NETS = {"198.51.100.0/24"}
CFG = {"apps": {"plex": {"fw_rule": "Allow Plex"}}}


def src(ip, n, b=1000):
    return {"ip": ip, "sessions": n, "bytes": b, "country": "United States", "apps": ["ssl"], "kind": "client"}


def fw(*srcs, rule="Allow Plex", port="tcp/32400"):
    return {"collected_at": time.time(), "security_rules": [{"name": rule, "source": ["any"], "profiles": {"virus": "default"}}],
            "inbound": [{"nat_enabled": True, "allow_rules": [rule], "target_ip": "192.0.2.5", "ports": port}],
            "activity": {rule: {"sessions": sum(s["sessions"] for s in srcs), "sources": len(srcs), "by_source": list(srcs)}},
            "history": {rule: {"2026-12-14": 100, "2026-12-15": 100, "2026-12-16": 1228}}}


def crowd(f, viewers):
    r = {"findings": []}
    surface.apply_firewall(r, f, CFG, [], viewers)
    return [(x["sev"], x["title"]) for x in r["findings"] if "Heavy" in x["title"] or "Unfamiliar" in x["title"]]


class Viewers(unittest.TestCase):
    def test_busy_known_viewer_is_silent(self):
        self.assertEqual(crowd(fw(src("198.51.100.9", 5000, 10**11), src("203.0.113.7", 4)), NETS), [])

    def test_scan_is_medium_flood_is_high(self):
        self.assertEqual(crowd(fw(src("198.51.100.9", 900), src("203.0.113.7", 134)), NETS)[0][0], "medium")
        self.assertEqual(crowd(fw(src("198.51.100.9", 900), src("203.0.113.7", 300)), NETS)[0][0], "high")

    def test_stranger_streaming_is_flagged(self):
        self.assertEqual(crowd(fw(src("203.0.113.7", 3, 10**9)), NETS)[0][0], "medium")

    def test_without_viewer_list_the_old_rule_applies(self):
        self.assertEqual(crowd(fw(src("198.51.100.9", 1228)), None), [("high", "Heavy inbound traffic on tcp/32400 (a LAN host)")])

    def test_other_forwards_keep_the_old_rule(self):
        f = fw(src("198.51.100.9", 1228), rule="Allow Web Inbound", port="tcp/8443")
        self.assertEqual(crowd(f, NETS)[0][0], "high")

    def test_stale_or_missing_list_is_none(self):
        old = lambda q: [{"metric": {"net": "198.51.100.0/24"}, "value": [0, str(time.time() - 9999)]}]  # noqa: E731
        self.assertIsNone(surface.viewer_nets(old))
        self.assertIsNone(surface.viewer_nets(lambda q: []))
        new = lambda q: [{"metric": {"net": "198.51.100.0/24"}, "value": [0, str(time.time())]}]  # noqa: E731
        self.assertEqual(surface.viewer_nets(new), NETS)


if __name__ == "__main__":
    unittest.main()
