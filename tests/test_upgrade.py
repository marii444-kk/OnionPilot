import argparse
import copy
import io
import json
import stat
import unittest
from unittest.mock import patch
import onionpilot as op
import test_onionpilot as old


class Staging(unittest.TestCase):
    def test_add_and_remove(self):
        ds, _ = op.apply_line([old.TEST], "Example.org., example.net, EXAMPLE.ORG")
        self.assertEqual(ds, old.LIST + ["domain:example.net"])
        self.assertEqual(op.apply_line(ds, "-example.net")[0], old.LIST)
        for line in ["-check.torproject.org", "example.org/abc", "-unknown.org", "#comment", "x.org,,y.org"]:
            with self.assertRaises(op.Stop, msg=line):
                op.apply_line(ds, line)

    def test_max(self):
        full = [old.TEST] + ["domain:d" + str(i) + ".test" for i in range(4999)]
        with self.assertRaises(op.Stop):
            op.apply_line(full, "more.test")


class Upgrade(unittest.TestCase):
    def setUp(self):
        self.host = old.Fixture()
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)
        op.STATE.chmod(0o700)
        self.args = argparse.Namespace(command="install", port=443, yes=True,
                                       hosts="example.org", domains=None)
        p = patch.object(op, "preflight")
        p.start()
        self.addCleanup(p.stop)

    def manual(self, disabled=False):
        self.host.query("DELETE FROM inbounds WHERE id<>1")
        self.host.query("UPDATE inbounds SET tag='in-443-tcp'")
        c = copy.deepcopy(old.BASE)
        c["outbounds"].append(op.outbound())
        for r in op.pair(old.LIST):
            r.pop("ruleTag")
            r["enabled"] = not disabled
            c["routing"]["rules"].append(r)
        row = self.host.row()
        op.change(row, dict(row, template=op.js(c), sniff=op.js(op.sniff({}))))
        self.host.render()
        self.args.hosts = None
        self.args.command = "adopt"

    def test_preserve_manual_and_rollback(self):
        self.manual()
        before = self.host.row()
        op.execute(self.args)
        after = self.host.row()
        self.assertEqual(op.managed(after), old.LIST)
        self.assertEqual(len(op.load(op.CONFIG)["routing"]["rules"]), 5)
        self.assertEqual(op.live_status(op.load(op.CONFIG), 443, old.LIST), 2)
        self.args.command = "rollback"
        op.execute(self.args)
        self.assertEqual(self.host.row(), before)

    def test_disabled_manual_stays_disabled(self):
        self.manual(True)
        before = self.host.row()
        with self.assertRaises(op.Stop):
            op.execute(self.args)
        self.assertEqual(self.host.row(), before)
        self.assertFalse(self.host.calls)

    def test_ambiguous_manual_stays_manual(self):
        self.manual()
        self.host.query("INSERT INTO inbounds VALUES(2,1,444,'other','vless','{}',0,1)")
        with self.assertRaises(op.Stop):
            op.execute(self.args)
        self.assertFalse(self.host.calls)

    def test_quiet_log_and_reinstall(self):
        op.execute(self.args)
        self.assertIn("Tor UP", self.host.out.getvalue())
        self.assertNotIn("1/4", self.host.out.getvalue())
        self.assertTrue((op.STATE / "events.log").exists())
        logfile = op.STATE / "events.log"
        self.assertEqual(stat.S_IMODE(logfile.stat().st_mode), 0o600)
        self.assertIn("1/4", logfile.read_text())
        self.assertNotIn("example.org", logfile.read_text())
        self.assertNotIn(self.host.country, logfile.read_text())
        self.host.calls.clear()
        del self.args.snapshot
        self.args.hosts = None
        op.execute(self.args)
        self.assertFalse(self.host.calls)
        self.assertEqual(op.managed(self.host.row()), old.LIST)

    def test_wrong_exit_no_false_up(self):
        self.host.country = "0.0.1.0"
        with self.assertRaises(op.Stop):
            op.execute(self.args)
        self.assertNotIn("Tor UP", self.host.out.getvalue())
        self.assertIn("SG could not be confirmed", (op.STATE / "events.log").read_text())

    def test_editor_persists_and_removes(self):
        op.execute(self.args)
        self.args.command, self.args.hosts = "domains", None
        for line in ("example.net", "-example.org"):
            with patch.object(op.sys.stdin, "isatty", return_value=True), \
                 patch.object(op, "editor", side_effect=lambda ds, label: op.apply_line(ds, line)[0]):
                op.execute(self.args)
        self.assertEqual(op.managed(self.host.row()), [old.TEST, "domain:example.net"])
        self.assertEqual(self.host.calls.count(("stop", op.PANEL)), 3)

    def test_changed_while_editing(self):
        op.execute(self.args)
        self.args.command, self.args.hosts = "domains", None
        self.host.calls.clear()

        def change(ds, label):
            self.host.query("UPDATE inbounds SET sniffing='{}' WHERE id=1")
            return [old.TEST]

        with patch.object(op.sys.stdin, "isatty", return_value=True), \
             patch.object(op, "editor", side_effect=change), self.assertRaises(op.Stop):
            op.execute(self.args)
        self.assertEqual(self.host.row()["sniff"], "{}")
        self.assertFalse(self.host.calls)

    def test_quiet_when_log_fails(self):
        (op.STATE / "events.log").symlink_to(self.host.tmp / "absent")
        op.execute(self.args)
        self.assertFalse((self.host.tmp / "absent").exists())
        self.assertIn("Tor UP", self.host.out.getvalue())

    def test_preview_manual_no_write(self):
        self.manual()
        self.args.command = "plan"
        row = self.host.row()
        op.execute(self.args)
        self.assertEqual(self.host.row(), row)
        self.assertFalse(self.host.calls)
        self.assertFalse(op.journals())
        self.assertFalse((op.STATE / "events.log").exists())

    def test_multiple_list_rollback_preserves_counters(self):
        self.manual()
        self.args.command = "adopt"
        op.execute(self.args)
        self.host.query("UPDATE inbounds SET traffic=1000000")
        next_args = argparse.Namespace(command="install", port=443, yes=True, domains=None,
                                      hosts=",".join("entry%d.test" % i for i in range(224)))
        op.execute(next_args)
        self.assertEqual(op.live_status(op.load(op.CONFIG), 443), 226)
        self.args.command = "rollback"
        op.execute(self.args)
        self.assertEqual(op.managed(self.host.row()), old.LIST)
        self.assertEqual(self.host.query("SELECT traffic FROM inbounds"), [(1000000,)])

    def test_reject_edited_lists(self):
        c = copy.deepcopy(old.BASE)
        op.routes(c, old.LIST, "in-443-tcp")
        c["routing"]["rules"][-1]["domain"] = [old.TEST]
        with self.assertRaises(op.Stop):
            op.routes(c, old.LIST, "in-443-tcp")


class Examples(unittest.TestCase):
    def test_public_snippets(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1] / "examples"
        self.assertEqual(op.load(root / "rules.json"), op.pair([old.TEST], "in-443-tcp"))
        self.assertEqual(op.load(root / "outbound.json"), op.outbound())
        self.assertEqual(op.load(root / "sniffing.json"), op.sniff({}))
        self.assertEqual(op.domains(None), [old.TEST])
