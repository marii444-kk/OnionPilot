"""Isolated terminal harness for the test suite. No real panel or root access."""
import sys
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root), str(root / "tests")]
import onionpilot as op
from test_onionpilot import Fixture


def demo():
    console = sys.stdout
    host = Fixture()
    host.setUp()
    try:
        sys.stdout = console
        op.STATE.chmod(0o700)
        host.query("DELETE FROM inbounds WHERE id <> 1")
        host.query("UPDATE inbounds SET tag='in-443-tcp'")
        host.render()
        with patch.object(op, "preflight"):
            op.main()
    finally:
        host.doCleanups()


if __name__ == "__main__":
    demo()
