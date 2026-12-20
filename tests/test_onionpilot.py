"""Offline tests. The simulated host never starts services or contacts a network."""
import argparse
import contextlib
import copy
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch, Mock
import onionpilot as op

TEST = "domain:check.torproject.org"
LIST = [TEST, "domain:example.org"]
BASE = {
    "api": {"tag":"api", "services":["StatsService"]},
    "inbounds": [{"listen":"127.0.0.1", "port":62789, "protocol":"tunnel", "tag":"api",
                  "settings":{"rewriteAddress":"127.0.0.1"}}],
    "outbounds":[{"tag":"direct", "protocol":"freedom"}, {"tag":"blocked", "protocol":"blackhole"}],
    "routing":{"domainStrategy":"AsIs", "rules":[
        {"type":"field", "inboundTag":["api"], "outboundTag":"api"},
        {"type":"field", "ip":["geoip:private"], "outboundTag":"blocked"},
        {"type":"field", "protocol":["bittorrent"], "outboundTag":"blocked"}
    ]},
}
VLESS = {"tag":"inbound-443", "port":443, "protocol":"vless", "settings":{"clients":[], "decryption":"none"},
         "sniffing":{"enabled":False}}


class BannerTests(unittest.TestCase):
    def test_signature(self):
        self.assertTrue(op.title(80).endswith('dMP    Created By : MARII'))
        self.assertIn(op.title(80), (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8"))

    def test_terminal_width(self):
        for width in (24, 40, 43, 55, 58, 80, 120):
            banner = op.title(width)
            self.assertLessEqual(max(map(len, banner.splitlines())), width)
            self.assertEqual(banner.count(op.CREDIT), 1)


class Fixture(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.state = self.tmp / "state"
        self.state.mkdir()
        stack.enter_context(patch.multiple(op, STATE=self.state, DB=self.tmp/"panel.db",
                                          CONFIG=self.tmp/"config.json", TORRC=self.tmp/"torrc", GEO=self.tmp))
        (self.tmp / "geoip").write_text("# fixture\n0,255,SG\n256,65535,AU\n")
        (self.tmp / "geoip6").write_text("2001:db8::,2001:db8::ffff,SG\n")
        op.TORRC.write_text("# defaults\n")
        with contextlib.closing(sqlite3.connect(op.DB)) as db, db:
            db.executescript("""
                CREATE TABLE settings (id INTEGER PRIMARY KEY,key TEXT UNIQUE,value TEXT);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY,enable INTEGER,port INTEGER,tag TEXT,
                    protocol TEXT,sniffing TEXT,node_id INTEGER,traffic INTEGER DEFAULT 0);
                INSERT INTO inbounds VALUES(1,1,443,'inbound-443','vless','{"enabled":false}',NULL,500);
                INSERT INTO inbounds VALUES(2,1,8443,'inbound-8443','vless','{}',0,1);
                INSERT INTO inbounds VALUES(3,1,443,'remote-443','vless','{}',2,2);
                INSERT INTO settings(key,value) VALUES('other','unchanged');
            """)
            db.execute("INSERT INTO settings(key,value) VALUES(?,?)", (op.KEY, op.js(BASE)))
        self.render()
        self.args = argparse.Namespace(command="install", port=443, yes=True)
        self.calls = []
        self.active = {op.PANEL}
        self.enabled = False
        stack.enter_context(patch.object(op, "service", side_effect=self.service))
        stack.enter_context(patch.object(op, "active", side_effect=lambda u: u in self.active))
        stack.enter_context(patch.object(op, "validate_xray"))
        stack.enter_context(patch.object(op, "missing_packages", return_value=[]))
        stack.enter_context(patch.object(op.time, "sleep"))
        self.runner = stack.enter_context(patch.object(op, "run", side_effect=self.run_cmd))
        self.country = "0.0.0.1"
        self.listener = "127.0.0.1:9050"
        self.fail_start = False

    def run_cmd(self, *cmd, **kw):
        a = " ".join(cmd)
        if a.startswith("systemctl is-enabled"):
            return Mock(returncode=0, stdout="enabled" if self.enabled else "disabled")
        if a.startswith("systemctl show"):
            return Mock(returncode=0, stdout="11\n")
        if a.startswith("ss ") and ":9050" in a:
            line = f'LISTEN 0 4096 {self.listener} 0.0.0.0:* users:(("tor",pid=11,fd=2))'
            return Mock(returncode=0, stdout=line if op.TOR in self.active else "")
        if a.startswith("ss ") and ":443" in a:
            return Mock(returncode=0, stdout='LISTEN 0 4096 *:443 *:* users:(("xray-linux-amd6",pid=15,fd=7))')
        if a.startswith("curl "):
            self.assertIn("--socks5-hostname 127.0.0.1:9050", a)
            self.assertEqual(cmd[-1], op.PROBE)
            return Mock(returncode=0, stdout=op.js({"IsTor":True, "IP":self.country}))
        if a.startswith("tor --verify-config"):
            return Mock(returncode=0)
        raise AssertionError(a)

    def service(self, action, unit):
        self.calls.append((action, unit))
        if action in ("start", "restart"):
            if unit == op.PANEL:
                if self.fail_start:
                    self.fail_start = False
                    raise op.Stop("simulated start failure")
                self.render()
            self.active.add(unit)
        if action == "stop":
            self.active.discard(unit)
        if action in ("enable", "disable"):
            self.enabled = action == "enable"

    def query(self, sql):
        with contextlib.closing(sqlite3.connect(op.DB)) as db, db:
            return db.execute(sql).fetchall()

    def row(self):
        with contextlib.closing(op.connect()) as db:
            return op.values(db, 443)

    def render(self):
        row = self.row()
        c = json.loads(row["template"]) if row["template"] else copy.deepcopy(BASE)
        c["inbounds"].append(dict(VLESS, tag=row["tag"], sniffing=json.loads(row["sniff"])))
        op.CONFIG.write_text(op.js(c))

    def test_panel_audit(self):
        self.query("UPDATE inbounds SET tag='in-443-tcp' WHERE id=1")
        self.render()
        op.audit(443)
        self.assertEqual(self.row()["tag"],"in-443-tcp")
        self.assertEqual(self.calls,[])
        self.query("UPDATE inbounds SET tag='different' WHERE id=1")
        with self.assertRaises(op.Stop):
            op.audit(443)

    def test_comma_update(self):
        op.install(self.args,LIST)
        new=op.domains(None,"Example.org, example.net ,example.net")
        self.assertEqual(op.append_domains(443,new), LIST+["domain:example.net"])
        self.assertEqual(op.append_domains(443,op.domains(None,"example.net")),LIST+["domain:example.net"])
        with self.assertRaises(op.Stop):
            op.domains(None,"a.org,https://bad.org")

    def test_domain_cleanup(self):
        path = self.tmp/"list.txt"
        path.write_text("\ufeff# header\r\nExample.org. # note\r\ndomain:example.org\n")
        self.assertEqual(op.domains(path), LIST)
        for bad in ("127.0.0.1", "*.example.org", "https://example.org", "example.org/path",
                    "example..org", "example.org:80", "-example.org", "org", "domain:"):
            path.write_text(bad)
            with self.assertRaises(op.Stop):
                op.domains(path)

    def test_export(self):
        target = self.tmp/"out"
        op.export(LIST, target)
        self.assertEqual(op.load(target/"outbound.json"), op.outbound())
        self.assertNotIn("inboundTag", op.load(target/"rules.json")[0])
        with self.assertRaises(FileExistsError):
            op.export(LIST, target)

    def test_dry_run(self):
        self.args.command = "plan"
        before = self.row()
        op.install(self.args, LIST)
        self.assertEqual(self.calls, [])
        self.assertEqual(op.journals(), [])
        self.assertEqual(self.row(), before)

    def test_install_update_and_undo(self):
        before = self.row()
        op.install(self.args, LIST)
        now = self.row()
        cfg = json.loads(now["template"])
        self.assertEqual(len(cfg["inbounds"]), 1)
        self.assertEqual(cfg["routing"]["rules"][:3], BASE["routing"]["rules"])
        self.assertEqual(cfg["routing"]["rules"][3]["inboundTag"], ["inbound-443"])
        self.assertEqual(op.live_status(op.load(op.CONFIG), 443, LIST), 2)
        folder = op.journals()[0][0]
        self.assertTrue((folder / "panel-before.db").is_file())
        self.calls.clear()
        op.install(self.args, LIST)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.row(), now)
        with self.assertRaises(op.Stop):
            op.install(self.args, [TEST])
        self.args.domains = Path("explicit.txt")
        op.install(self.args, [TEST])
        self.assertEqual(op.live_status(op.load(op.CONFIG), 443), 1)
        op.restore(op.journals()[0][0])
        self.assertEqual(self.row(), now)
        self.query("UPDATE inbounds SET traffic=8000 WHERE id=1")
        op.restore(folder)
        self.assertEqual(self.row(), before)
        self.assertEqual(self.query("SELECT traffic FROM inbounds WHERE id=1"), [(8000,)])
        self.assertEqual(self.query("SELECT sniffing FROM inbounds WHERE id>1"), [("{}",), ("{}",)])
        self.assertEqual(self.query("SELECT value FROM settings WHERE key='other'"), [("unchanged",)])
        self.assertEqual(op.TORRC.read_text(), "# defaults\n")
        self.assertNotIn(op.TOR, self.active)

    def test_new_database_no_template(self):
        self.query("DELETE FROM settings WHERE key='xrayTemplateConfig'")
        op.install(self.args, LIST)
        self.assertEqual(json.loads(self.row()["template"])["inbounds"], BASE["inbounds"])
        op.restore(op.journals()[0][0])
        self.assertIsNone(self.row()["template"])

    def test_crash_recovery(self):
        self.fail_start = True
        original = self.row()
        with self.assertRaises(op.Stop):
            op.install(self.args, LIST)
        self.assertEqual(self.row(), original)
        self.assertIn(op.PANEL, self.active)
        self.assertEqual(op.journals()[0][1], "restored")

    def test_compare_and_swap(self):
        old, new, _ = op.prepare(443, LIST)
        self.query("UPDATE inbounds SET sniffing='{}' WHERE id=1")
        with self.assertRaises(op.Stop):
            op.change(old, new)
        self.assertEqual(self.row()["template"], old["template"])

    def test_protect_manual_edits(self):
        op.install(self.args, LIST)
        self.query("UPDATE inbounds SET sniffing='{}' WHERE id=1")
        with self.assertRaises(op.Stop):
            op.restore(op.journals()[0][0])
        self.assertEqual(self.row()["sniff"], "{}")

    def test_manually_installed_route_is_checkable(self):
        c = op.load(op.CONFIG)
        c["inbounds"][1]["sniffing"] = op.sniff({})
        c["outbounds"].append(op.outbound())
        for rule in op.pair(LIST):
            rule.pop("ruleTag")
            c["routing"]["rules"].append(rule)
        self.assertEqual(op.live_status(c, 443), 2)
        with self.assertRaises(op.Stop):
            op.routes(c, LIST, "inbound-443")

    def test_after_write_routing_failure(self):
        old = self.row()
        with patch.object(op, "wait_panel", side_effect=op.Stop("simulated listener failure")):
            with self.assertRaises(op.Stop):
                op.install(self.args, LIST)
        self.assertEqual(self.row(), old)
        self.assertEqual(op.TORRC.read_text(), "# defaults\n")
        self.assertIn(op.PANEL, self.active)

    def test_wrong_port(self):
        with self.assertRaises(op.Stop):
            op.prepare(12345, LIST)
        self.assertEqual(self.calls, [])

    def test_new_tor_package(self):
        op.TORRC.unlink()
        calls = []

        def simulate(*cmd, **kwargs):
            if cmd[0] == "apt-get":
                calls.append(cmd[1])
                if cmd[1] == "install":
                    op.TORRC.write_text("# stock\n")
                    self.enabled = True
                    self.active.add(op.TOR)
                return Mock(returncode=0)
            return self.run_cmd(*cmd, **kwargs)

        self.runner.side_effect = simulate
        with patch.object(op, "missing_packages", return_value=["tor", "tor-geoipdb"]):
            op.install(self.args, LIST)
        self.assertEqual(calls, ["update", "install"])
        op.restore(op.journals()[0][0])
        self.assertEqual(op.TORRC.read_text(), "# stock\n")
        self.assertNotIn(op.TOR, self.active)
        self.assertFalse(self.enabled)

    def test_wrong_country(self):
        self.country = "0.0.1.0"
        with self.assertRaises(op.Stop):
            op.install(self.args, LIST)
        self.assertNotIn(("stop", op.PANEL), self.calls)
        self.assertEqual(op.TORRC.read_text(), "# defaults\n")

    def test_geoip6(self):
        self.assertEqual(op.geoip("2001:db8::7"), "SG")
        self.assertEqual(op.geoip("203.0.113.1"), "??")

    def test_unsafe_listener(self):
        self.listener = "0.0.0.0:9050"
        self.active.add(op.TOR)
        with self.assertRaises(op.Stop):
            op.install(self.args, LIST)
        self.assertEqual(self.calls, [])

    def test_custom_tor(self):
        for line in ("ExitNodes {de}", "SocksPort 0.0.0.0:9050", "%include other", "ORPort 9001"):
            with self.assertRaises(op.Stop):
                op.tor_text(line)
        self.assertEqual(op.tor_text(op.tor_text("")), op.tor_text(""))

    def test_tor_only(self):
        op.install(self.args, [], False)
        self.assertNotIn(("stop", op.PANEL), self.calls)
        self.assertTrue(self.enabled)

    def test_unsafe_defaults(self):
        for change in ("bad-first", "manual", "wide", "proxy", "overlap"):
            c = copy.deepcopy(BASE)
            if change == "bad-first":
                c["outbounds"].reverse()
            if change == "manual":
                c["routing"]["rules"].extend(op.pair(LIST))
                c["routing"]["rules"][-1].pop("ruleTag")
            if change == "wide":
                c["routing"]["rules"].append({"network":"tcp", "outboundTag":"direct"})
            if change == "proxy":
                c["outbounds"].append(dict(op.outbound(), protocol="http"))
            if change == "overlap":
                c["routing"]["rules"].append({"domain":LIST, "outboundTag":"blocked"})
            with self.assertRaises(op.Stop, msg=change):
                op.routes(c, LIST, "inbound-443")

    def test_reapply_normalized_fields(self):
        cfg = copy.deepcopy(BASE)
        op.routes(cfg, LIST, "inbound-443")
        for r in cfg["routing"]["rules"][-2:]:
            r.pop("type")
            r.pop("enabled")
        cfg["routing"]["rules"][-1]["port"] = 443
        op.routes(cfg, LIST, "inbound-443")
        self.assertEqual(len(cfg["routing"]["rules"]), 5)

    def test_reject_extra_sniffing(self):
        with self.assertRaises(op.Stop):
            op.sniff({"destOverride":["fakedns"]})
        with self.assertRaises(op.Stop):
            op.sniff({"ipsExcluded":["127.0.0.1"]})


if __name__ == "__main__":
    unittest.main()
