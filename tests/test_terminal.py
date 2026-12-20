"""PTY checks exercise real keyboard input without touching system services."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "onionpilot.py"


class Console:
    def __init__(self, stack, cwd, command=None, width=84, height=28, **env):
        self.fd, self.slave = pty.openpty()
        stack.callback(os.close, self.fd)
        stack.callback(os.close, self.slave)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0))
        self.original = termios.tcgetattr(self.slave)
        self.proc = subprocess.Popen([sys.executable, "-I", *(command or [str(TOOL)])],
            stdin=self.slave, stdout=self.slave, stderr=self.slave, cwd=cwd,
            env=dict(os.environ, TERM="xterm-256color", **env))
        stack.callback(self.close)
        self.transcript = b""
        self.offset = 0

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=3)

    def until(self, text):
        target = text.encode()
        end = time.monotonic() + 6
        while target not in self.transcript[self.offset:]:
            if not select.select([self.fd], [], [], max(0, end - time.monotonic()))[0]:
                raise AssertionError((text, self.transcript[-800:]))
            self.transcript += os.read(self.fd, 8192)
        self.offset = self.transcript.index(target, self.offset) + len(target)

    def send(self, text):
        os.write(self.fd, text.encode())

    def screen(self):
        data = self.transcript.split(b"\033[2J\033[H")[-1]
        return re.sub(r"\033\[[?0-9;]*[a-zA-Z]", "", data.decode()).replace("\r", "")

    def export(self):
        self.until("Choose")
        self.send("7\n")
        self.until("Inbound tag")
        self.send("\n")
        self.until("Domain > ")

    def quit(self):
        self.send("\n")
        self.until("Choose")
        self.send("0\n")
        self.until("\033[?1049l")
        assert self.proc.wait(timeout=3) == 0


class Keys(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.dir = self.tmp / "onionpilot-export"
        self.console = lambda **kw: Console(stack, self.tmp, **kw)

    def test_ctrl_s_final_pending_and_restore(self):
        c = self.console()
        c.export()
        self.assertIn(b"\033[?1049h\033[2J\033[H", c.transcript)
        self.assertFalse(termios.tcgetattr(c.slave)[0] & termios.IXON)
        c.send("Example.org\n")
        c.until("Added")
        c.send("example.org\n")
        c.until("Already listed")
        c.send("example.net\x13")
        c.until("Enter to return")
        self.assertEqual(termios.tcgetattr(c.slave), c.original)
        r = json.loads((self.dir / "rules.json").read_text())
        self.assertEqual(r[0]["domain"], ["domain:check.torproject.org", "domain:example.org", "domain:example.net"])
        self.assertEqual(r[0]["domain"], r[1]["domain"])
        self.assertEqual(r[1]["inboundTag"], ["in-443-tcp"])
        c.quit()

    def test_fallback_and_bad_input(self):
        c = self.console(width=40, height=20, NO_COLOR="1")
        c.export()
        c.send("https://example.org\x13")
        c.until("needs a hostname")
        self.assertFalse(self.dir.exists())
        c.send("oops\x15example.netx\x7f\n:save\n")
        c.until("Enter to return")
        self.assertIn("domain:example.net", json.loads((self.dir / "rules.json").read_text())[1]["domain"])
        c.quit()

    def test_cancel_interrupt(self):
        c = self.console()
        c.export()
        c.send("example.org\n")
        c.until("Added")
        c.proc.send_signal(signal.SIGINT)
        c.until("Cancelled")
        c.until("Enter to return")
        self.assertFalse(self.dir.exists())
        self.assertEqual(termios.tcgetattr(c.slave), c.original)
        c.quit()

    def test_cancel_command(self):
        c = self.console()
        c.export()
        c.send(":cancel\n")
        c.until("Enter to return")
        self.assertFalse(self.dir.exists())
        c.quit()

    def test_panel_through_menu(self):
        c = self.console(command=[str(ROOT / "tests/demo_panel.py")])
        drive_panel(c)
        c.quit()


def drive_panel(c, capture=lambda name, txt: None):
    c.until("Choose")
    capture("01-menu", c.screen())
    c.send("1\n")
    c.until("Continue?")
    c.send("y\n")
    c.until("Enter to return")
    assert "Tor UP" in c.screen() and "3X-UI ready" in c.screen()
    capture("02-install", c.screen())
    c.send("\n2\n")
    c.until("Domain >")
    for name in ["example.org", "example.net"]:
        c.send(name + "\n")
        c.until("Domain >")
    capture("03-domains", c.screen())
    c.send("\x13")
    c.until("Enter to return")
    assert "Saved" in c.screen()
    c.send("\n3\n")
    c.until("Enter to return")
    assert "3 listed" in c.screen() and "Tor UP" in c.screen()
    capture("04-status", c.screen())
    c.send("\n4\n")
    c.until("P for previous page")
    assert "example.org" not in c.screen() and "Finished." in c.screen()
    capture("05-log", c.screen())
    c.send("\n")
    c.until("Enter to return")
    c.send("\n6\n")
    c.until("Restore this change?")
    c.send("y\n")
    c.until("Enter to return")
    assert "Restored" in c.screen()
    c.send("\n3\n")
    c.until("Enter to return")
    assert "1 listed" in c.screen()
