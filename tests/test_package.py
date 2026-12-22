"""The repository itself: example config is valid, every documented knob exists, secrets stay out, pins agree.
python -m unittest discover -s tests"""
import copy
import importlib.util
import json
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
import alerts  # noqa: E402
import config  # noqa: E402


def text(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def module(name, *p):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, *p))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Layout(unittest.TestCase):
    def setUp(self):
        self.d = config.load(os.path.join(ROOT, "layout.example.json"))

    def test_example_is_valid(self):
        self.assertEqual(config.check(self.d)[0], [])

    def test_minimal_layout_is_valid(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "layout.json")
            with open(p, "w", encoding="utf-8") as f:
                f.write("{}")
            self.assertEqual(config.check(config.load(p))[0], [])

    def test_mistakes_are_named(self):
        for change, needle in ((lambda d: d["lab"]["links"].append(["nas", "nope", "lan"]), "nope"),
                               (lambda d: d["lab"]["nodes"][0].update(kind="toaster"), "kind"),
                               (lambda d: d["house"]["rooms"][0].update(level="attic"), "attic"),
                               (lambda d: d["surface"]["settings"].update(chek_minutes=5), "chek_minutes"),
                               (lambda d: d["surface"]["hosts"][0].update(kind="magic"), "kind")):
            d = copy.deepcopy(self.d)
            change(d)
            self.assertTrue(any(needle in e for e in config.check(d)[0]), needle)

    def test_every_setting_is_documented(self):
        doc = text("docs", "CONFIGURATION.md")
        for k in [*config.SETTINGS, *config.QUERIES]:
            if not k.startswith("host_"):
                self.assertIn(f"`{k}`", doc)


class Alerts(unittest.TestCase):
    def body(self, fmt, title="Port 1 open", message="from 203.0.113.7 <!channel> @everyone"):
        with mock.patch.object(alerts, "FORMAT", fmt), mock.patch.object(alerts, "LINK", "https://home.example.com/"):
            return alerts.payload(title, message, "tag")

    def test_addresses_are_masked_everywhere(self):
        for fmt in ("homeassistant", "json", "ntfy", "discord", "slack"):
            self.assertNotIn(b"203.0.113.7", self.body(fmt)[0])

    def test_finding_text_cannot_ping_a_channel(self):
        self.assertNotIn("<!channel>", json.loads(self.body("slack")[0])["text"])
        self.assertEqual(json.loads(self.body("discord")[0])["allowed_mentions"], {"parse": []})

    def test_link_opens_the_tab_it_is_about(self):
        self.assertEqual(json.loads(self.body("json")[0])["url"], "https://home.example.com/#surface")
        with mock.patch.object(alerts, "LINK", "https://home.example.com"):
            self.assertEqual(alerts._link("hv-lan"), "https://home.example.com/#lab")
        with mock.patch.object(alerts, "LINK", ""):
            self.assertEqual(alerts._link("hv-lan"), "")

    def test_ntfy_headers_survive_odd_titles(self):
        hdr = self.body("ntfy", title="café — open")[1]
        hdr["Title"].encode("latin-1")


class Logins(unittest.TestCase):
    def setUp(self):
        self.m = module("homeview_logins", "deploy", "logins", "homeview-logins.py")
        self.pats = self.m.load_patterns(os.path.join(ROOT, "deploy", "logins", "login-sources.example.json"))

    def test_example_patterns(self):
        for line, name, ok, user in (
                ("<38>sshd[812]: Failed password for invalid user admin from 198.51.100.4 port 4242 ssh2", "SSH server", False, "admin"),
                ("<38>sshd-session[9]: Accepted publickey for alex from 198.51.100.4 port 4242 ssh2", "SSH server", True, "alex"),
                ("User [root] from [198.51.100.4] failed to sign in to [DSM] via [password]", "Synology DSM", False, "root")):
            e = self.m.parse(line, self.pats)
            self.assertEqual((e["source"], e["ok"], e["user"], e["ip"]), (name, ok, user, "198.51.100.4"))
        self.assertIsNone(self.m.parse("session opened for user root", self.pats))

    def test_globalprotect(self):
        e = self.m.parse("<14>hvgp|t|portal-auth|login|failure|bob|198.51.100.4|NL|portal|bad password|LDAP", [])
        self.assertEqual((e["ok"], e["user"], e["region"]), (False, "bob", "NL"))
        self.assertIsNone(self.m.parse("hvgp|t|portal-prelogin|before-login|success||198.51.100.4|NL|p||", []))


class Discover(unittest.TestCase):
    def test_classify(self):
        c = module("discover", "tools", "discover.py").classify
        rec = lambda name, typ, content, proxied=False: {"name": name, "type": typ, "content": content, "proxied": proxied}  # noqa: E731
        routes = {"app.example.com": "http://10.0.0.5:80"}
        self.assertEqual(c(rec("app.example.com", "CNAME", "x.cfargotunnel.com", True), routes, None)["kind"], "tunnel")
        self.assertEqual(c(rec("vpn.example.com", "A", "203.0.113.10"), routes, "203.0.113.10")["kind"], "ddns")
        self.assertEqual(c(rec("www.example.com", "AAAA", "100::", True), routes, None)["kind"], "worker")
        self.assertEqual(c(rec("shop.example.com", "CNAME", "shops.example.net"), routes, None)["kind"], "thirdparty")
        self.assertIsNone(c(rec("_dmarc.example.com", "TXT", "v=DMARC1"), routes, None))


class Package(unittest.TestCase):
    def test_nuclei_pins_agree(self):
        a, b = text("deploy", "install_nuclei.py"), text("Dockerfile")
        for py, arg in (("VERSION", "NUCLEI_VERSION"), ("TEMPLATES", "TEMPLATES_VERSION"), ("TEMPLATES_SHA256", "TEMPLATES_SHA256")):
            self.assertEqual(re.search(rf'^{py} = "(.+)"', a, re.M)[1], re.search(rf"^ARG {arg}=(.+)$", b, re.M)[1])

    def test_deploy_ships_every_module(self):
        shipped = text("deploy", "deploy.py")
        for f in os.listdir(ROOT):
            if f.endswith(".py"):
                self.assertIn(f'"{f}"', shipped)

    def test_deploy_ships_what_the_page_loads(self):
        shipped, page = text("deploy", "deploy.py"), text("static", "index.html")
        for f in re.findall(r'(?:src|href)="([\w.-]+\.(?:js|css|svg))"', page) + ["world.json"]:
            self.assertIn(f'"static/{f}"', shipped)

    def test_docker_build_can_see_what_it_copies(self):
        allowed = text(".dockerignore")                  # an allow-list: a COPY source that is not on it fails the build
        for src in re.findall(r"^COPY ((?:deploy|docker)/\S+) ", text("Dockerfile"), re.M):
            self.assertIn(f"!{src}\n", allowed)

    def test_site_files_are_ignored(self):
        ig = text(".gitignore")
        for p in ("/layout.json", "*.env", "/deploy/backups/"):
            self.assertIn(p, ig)


if __name__ == "__main__":
    unittest.main()
