"""Alert behaviour, replayed without a network: python -m unittest discover -s tests  (from the homeview folder)."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import alerts  # noqa: E402


def F(title, sev="high", push=False):
    return {"title": title, "sev": sev, "detail": "from 203.0.113.7", **({"push": True} if push else {})}


class Plan(unittest.TestCase):
    def test_first_run_only_seeds(self):
        p = alerts.plan([F("835 failed logins in 24 h"), F("x", "medium")], None)
        self.assertEqual(p["send"], [])
        self.assertEqual(p["seed"], ["# failed logins in # h"])

    def test_count_change_does_not_realert(self):
        prev = {"# failed logins in # h"}
        p = alerts.plan([F("6509 failed logins in 24 h")], prev)
        self.assertEqual(p["send"], [])
        self.assertEqual(p["keep"], prev)

    def test_new_high_and_push_flag_alert_medium_does_not(self):
        p = alerts.plan([F("Port 22 open"), F("New Seerr account", "medium", push=True), F("headers", "medium")], set())
        self.assertEqual([k for k, _ in p["send"]], ["Port # open", "New Seerr account"])

    def test_cleared_then_back_alerts_again(self):
        p = alerts.plan([], {"Port # open"})
        self.assertEqual(p["cleared"], ["Port # open"])
        self.assertEqual(p["keep"], set())
        p = alerts.plan([F("Port 22 open")], p["keep"])
        self.assertEqual(len(p["send"]), 1)

    def test_cap_and_summary(self):
        p = alerts.plan([F(f"thing {c}") for c in "abcdef"], set())
        self.assertEqual(len(p["send"]), alerts.MAX_PUSH)
        self.assertEqual(p["summary"], ["thing e", "thing f"])


class PushNew(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.patches = [mock.patch.object(alerts, "URL", "http://ha.invalid/api/webhook/x"),
                        mock.patch.object(alerts, "FILE", os.path.join(self.d, "alerted.json")),
                        mock.patch.object(alerts, "LOG", os.path.join(self.d, "alerts.jsonl"))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def log(self):
        return [json.loads(x) for x in open(alerts.LOG, encoding="utf-8")]

    def test_sequence(self):
        sent = []
        with mock.patch.object(alerts, "_post", lambda t, m, tag: sent.append((t, m))):
            alerts.push_new([F("old 1")])                       # first run: seed only
            alerts.push_new([F("old 1"), F("new 2")])           # one new -> one push
            alerts.push_new([F("old 1"), F("new 3")])           # same key ("new #") -> nothing
        self.assertEqual([t for t, _ in sent], ["Attack surface: new 2"])
        self.assertEqual([r["result"] for r in self.log()], ["seeded", "sent"])

    def test_ips_masked_on_the_wire(self):
        bodies = []

        class R:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b""

        def fake(req, timeout=0):
            bodies.append(req.data.decode())
            return R()
        with mock.patch.object(alerts.urllib.request, "urlopen", fake):
            alerts._post("t", "brute force from 203.0.113.7", "tag")
        self.assertNotIn("203.0.113.7", bodies[0])
        self.assertIn("x.x.x.x", bodies[0])

    def test_failed_push_is_retried(self):
        alerts.push_new([])                                      # seed an empty set
        def boom(*a):
            raise OSError("HA down")
        with mock.patch.object(alerts, "_post", boom):
            alerts.push_new([F("new")])
        sent = []
        with mock.patch.object(alerts, "_post", lambda t, m, tag: sent.append(t)):
            alerts.push_new([F("new")])
        self.assertEqual(sent, ["Attack surface: new"])
        self.assertEqual([r["result"] for r in self.log()], ["failed", "sent"])


if __name__ == "__main__":
    unittest.main()
