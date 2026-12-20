"""Run offline regression tests with optional, preinstalled local binaries."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    subprocess.run([sys.executable, *map(str, args)], check=True, cwd=ROOT)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xray", type=Path, help="also test VLESS/TLS and 226 sample domains")
    ap.add_argument("--tor", type=Path, help="also validate the generated torrc")
    ap.add_argument("--geoip", type=Path, default=Path("/usr/share/tor"))
    args = ap.parse_args()
    run("-m", "unittest", "discover", "-s", "tests", "-q")
    print("PASS  Offline tests and terminal sessions", flush=True)
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "snippets"
        run("-I", "onionpilot.py", "export", "--output", out)
        for name in ("rules.json", "outbound.json", "sniffing.json"):
            if (out / name).read_bytes() != (ROOT / "examples" / name).read_bytes():
                raise SystemExit("Example is out of date " + name)
        print("PASS  Public JSON matches installer output", flush=True)
        if args.tor:
            run("tests/tor_config.py", args.tor.resolve(), args.geoip.resolve())
            print("PASS  Tor configuration syntax", flush=True)
        if args.xray:
            entries = Path(folder) / "sample.txt"
            entries.write_text("".join(f"test{i}.example.org\n" for i in range(225)))
            run("tests/xray_smoke.py", args.xray.resolve(), "--domains", entries)
            run("tests/vless_smoke.py", args.xray.resolve())
    if not args.tor or not args.xray:
        print("Optional checks only run for binaries specified with --tor or --xray.")
    print("PASS  All selected checks finished")


if __name__ == "__main__":
    main()
