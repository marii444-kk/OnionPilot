"""Use an existing Tor binary and GeoIP folder. Does not start Tor."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onionpilot as app

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("tor", type=Path)
    ap.add_argument("geoip_directory", type=Path)
    ap.add_argument("--stock", type=Path, help="optional stock torrc with comments only")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        cfg = Path(folder) / "torrc"
        cfg.write_text(app.tor_text(args.stock.read_text() if args.stock else "# Stock settings\n"))
        subprocess.run([str(args.tor.resolve()), "--verify-config", "-f", str(cfg),
                        "--DataDirectory", folder,
                        "--GeoIPFile", str(args.geoip_directory.resolve() / "geoip"),
                        "--GeoIPv6File", str(args.geoip_directory.resolve() / "geoip6")], check=True)
