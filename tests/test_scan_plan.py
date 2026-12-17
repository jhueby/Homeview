"""The vulnerability scan plan is deterministic: same targets + same templates -> same steps.
python -m unittest discover -s tests  (from the homeview folder)."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

HERE = os.path.dirname(__file__)
spec = importlib.util.spec_from_file_location("homeview_scan", os.path.join(HERE, "..", "deploy", "nuclei", "homeview_scan.py"))
hs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hs)

TARGETS = [
    {"url": "https://10.0.0.52:32400/", "kind": "forward", "tags": ["plex"]},
    {"url": "http://10.0.0.10:3000", "kind": "lan", "tags": ["grafana"]},
    {"url": "http://10.0.0.2", "kind": "lan", "tags": []},
    {"url": "https://10.0.0.30:5001", "kind": "lan", "tags": ["synology"]},
    {"url": "https://requests.example.com/", "kind": "public", "tags": ["overseerr", "nextjs"]},
]


def tree():
    root = Path(tempfile.mkdtemp())
    for rel, tags in {"http/cves/2020/CVE-plex.yaml": "cve,plex", "http/cves/2021/CVE-graf.yaml": "cve, grafana ,lfi",
                      "http/vulnerabilities/next.yaml": "nextjs,ssrf", "http/misc/plexiglass.yaml": "plexiglass",
                      "ssl/weak.yaml": "ssl,tls"}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"id: x\ninfo:\n  name: x\n  severity: high\n  tags: {tags}\n")
    # filtered out at plan time, as Nuclei would at run time: info severity, an excluded tag
    for rel, sev, tags in [("http/technologies/plex-detect.yaml", "info", "tech,plex"),
                           ("http/cves/2022/CVE-plex-dos.yaml", "high", "cve,plex,dos"),
                           ("http/exposed-panels/syno.yaml", "info", "panel,synology")]:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"id: x\ninfo:\n  name: x\n  severity: {sev}\n  tags: {tags}\n")
    return root


class Plan(unittest.TestCase):
    def test_steps(self):
        root = tree()
        steps = {s["name"]: s for s in hs.plan(TARGETS, root)}
        self.assertEqual(steps["broad-lan"]["targets"], ["http://10.0.0.10:3000", "http://10.0.0.2", "https://10.0.0.30:5001"])
        self.assertEqual(steps["broad-internet"]["targets"], ["https://10.0.0.52:32400/", "https://requests.example.com/"])
        self.assertIn("http/takeovers", steps["broad-internet"]["templates"])
        self.assertEqual(steps["tech:plex"]["templates"], ["http/cves/2020/CVE-plex.yaml"])   # whole-tag match only
        self.assertEqual(steps["tech:grafana"]["templates"], ["http/cves/2021/CVE-graf.yaml"])
        self.assertEqual(steps["tech:nextjs+overseerr"]["templates"], ["http/vulnerabilities/next.yaml"])
        self.assertNotIn("tech:synology", steps)   # all-info tag group gets no step (Nuclei: "no templates provided")
        self.assertFalse(any("10.0.0.2" in u for n, s in steps.items() if n.startswith("tech") for u in s["targets"]))

    def test_deterministic(self):
        root = tree()
        self.assertEqual(json.dumps(hs.plan(TARGETS, root)), json.dumps(hs.plan(list(TARGETS), root)))

    def test_only(self):
        self.assertEqual([s["name"] for s in hs.plan(TARGETS, tree(), only="broad-lan")], ["broad-lan"])


if __name__ == "__main__":
    unittest.main()
