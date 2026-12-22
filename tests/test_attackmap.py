"""Attack map: firewall line parsing, de-duplication, the hour summary, and the location database reader."""
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import attackmap  # noqa: E402
import geoip  # noqa: E402

DROP = ('type=traffic subtype=drop src=1.1.1.9 dst=9.9.9.9 sport=2221 dport=445 natsrc=0.0.0.0 proto=tcp '
        'app=not-applicable action=drop rule="Block PAN Lists" from=WAN to=WAN inbound_if=ethernet1/2 bytes=74')
ALLOW = ('type=traffic subtype=end src=1.1.1.50 dst=9.9.9.9 sport=50111 dport=32400 proto=tcp '
         'app=plex action=allow rule="Plex inbound" from=WAN to=LAN bytes=9000')


class FakeDB:
    built = 0

    def lookup(self, ip):
        if ip.startswith("1.1.1."):
            return {"location": {"latitude": 52.37, "longitude": 4.9}, "country": {"iso_code": "NL", "names": {"en": "The Netherlands"}},
                    "city": {"names": {"en": "Amsterdam (Centrum)"}}}
        if ip == "9.9.9.9":
            return {"location": {"latitude": 39.7, "longitude": -105.0}, "country": {"iso_code": "US", "names": {"en": "United States"}}}
        return None


def reset():
    attackmap.EVENTS.clear()
    attackmap._SEEN.clear()
    attackmap._HOME_VOTES.clear()
    attackmap.STATUS.update(seq=0, unlocated=0, home=None, next_start=0.0, error=None)


class Parse(unittest.TestCase):
    def test_blocked_line(self):
        e = attackmap.parse(DROP)
        self.assertEqual((e["src"], e["dport"], e["proto"], e["rule"], e["blocked"]), ("1.1.1.9", 445, "tcp", "Block PAN Lists", True))

    def test_allowed_line(self):
        e = attackmap.parse(ALLOW)
        self.assertFalse(e["blocked"])
        self.assertEqual(e["app"], "plex")

    def test_ignores_outbound_private_and_session_start(self):
        with mock.patch.object(attackmap, "ZONE", "WAN"):
            self.assertIsNone(attackmap.parse(DROP.replace("from=WAN", "from=LAN")))
            self.assertIsNotNone(attackmap.parse(DROP))
        self.assertIsNotNone(attackmap.parse(DROP.replace("from=WAN", "from=LAN")))      # no zone set: every line counts
        self.assertIsNone(attackmap.parse(DROP.replace("src=1.1.1.9", "src=10.0.0.20")))
        self.assertIsNone(attackmap.parse(ALLOW.replace("subtype=end", "subtype=start")))
        self.assertIsNone(attackmap.parse("not a firewall line"))


class Ingest(unittest.TestCase):
    def setUp(self):
        reset()

    def test_places_events_and_skips_repeats(self):
        now_ns = 1_800_000_000 * 10**9
        rows = [(now_ns, DROP), (now_ns + 10**9, ALLOW), (now_ns + 2 * 10**9, DROP.replace("1.1.1.9", "8.8.8.8"))]
        self.assertEqual(attackmap.ingest(rows, FakeDB()), 2)
        self.assertEqual(attackmap.ingest(rows, FakeDB()), 0)            # the overlap re-reads the same lines
        self.assertEqual(attackmap.STATUS["unlocated"], 1)               # 8.8.8.8 is not in the fake database
        e = attackmap.EVENTS[0]
        self.assertEqual((e["cc"], e["city"], e["id"]), ("NL", "Amsterdam", 1))
        self.assertNotIn("dst", e)                                       # the home address is never served
        self.assertEqual(attackmap.STATUS["home"], {"lat": 39.7, "lon": -105.0})

    def test_snapshot_counts_and_since(self):
        now = 1_800_000_000
        rows = [((now - 120) * 10**9, DROP), ((now - 60) * 10**9, DROP.replace("sport=2221", "sport=2222")), ((now - 5) * 10**9, ALLOW)]
        attackmap.ingest(rows, FakeDB())
        snap = attackmap.snapshot(now=now)
        self.assertEqual((snap["total"], snap["blocked"], snap["allowed"], snap["country_count"]), (3, 2, 1, 1))
        self.assertEqual(snap["ports"][0], {"port": 445, "proto": "tcp", "n": 2})
        self.assertEqual(snap["minutes"][-1], [0, 1])
        self.assertEqual(snap["minutes"][-2], [1, 0])
        self.assertEqual(len(snap["events"]), 3)
        self.assertEqual(snap["spots"][0]["n"], 3)
        newer = attackmap.snapshot(since=2, epoch=attackmap.EPOCH, now=now)
        self.assertEqual([e["id"] for e in newer["events"]], [3])
        restarted = attackmap.snapshot(since=2, epoch=attackmap.EPOCH - 1, now=now)   # a page from before a restart
        self.assertEqual(len(restarted["events"]), 3)
        self.assertEqual(attackmap.summary(), {"total": 3, "blocked": 2, "allowed": 1, "ok": True})


def tiny_mmdb() -> bytes:
    """One search-tree node: 0.0.0.0/1 -> a city record, 128.0.0.0/1 -> nothing."""
    s = lambda t: bytes([0x40 | len(t)]) + t.encode()  # noqa: E731
    m = lambda n: bytes([0xE0 | n])  # noqa: E731
    data = (m(3) + s("country") + m(2) + s("iso_code") + s("US") + s("names") + m(1) + s("en") + s("United States")
            + s("city") + m(1) + s("names") + m(1) + s("en") + s("Denver (Downtown)")
            + s("location") + m(2) + s("latitude") + b"\x68" + struct.pack(">d", 39.74) + s("longitude") + b"\x68" + struct.pack(">d", -104.99))
    tree = (1 + 16).to_bytes(3, "big") + (1).to_bytes(3, "big")
    meta = (m(4) + s("node_count") + b"\xc1\x01" + s("record_size") + b"\xa1\x18" + s("ip_version") + b"\xa1\x04"
            + s("build_epoch") + b"\x04\x02" + (1_796_000_000).to_bytes(4, "big"))
    return tree + b"\x00" * 16 + data + geoip.MARKER + meta


class GeoReader(unittest.TestCase):
    def test_reads_a_database(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.mmdb")
            with open(path, "wb") as f:
                f.write(tiny_mmdb())
            db = geoip.GeoDB(path)
            try:
                self.assertEqual((db.nodes, db.bits, db.built), (1, 24, 1_796_000_000))
                self.assertEqual(geoip.place(db.lookup("73.1.2.3")),
                                 {"lat": 39.74, "lon": -104.99, "cc": "US", "country": "United States", "city": "Denver"})
                self.assertIsNone(db.lookup("200.1.2.3"))
                self.assertIsNone(db.lookup("not an address"))
            finally:
                db.buf.close()


if __name__ == "__main__":
    unittest.main()
