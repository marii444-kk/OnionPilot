#!/usr/bin/python3 -I
"""OnionPilot • selective Singapore Tor routing for native 3X-UI installations."""
import argparse
import contextlib
import copy
import datetime
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import termios

NAME = "OnionPilot"
BANNER = '''   .aMMMb  dMMMMb  dMP .aMMMb  dMMMMb
  dMP"dMP dAP dMP amr dMP"dMP dMP dMP
 dMP dMP dAP dMP dMP dMP dMP dMP dMP
dMP.aMP dAP dMP dMP dMP.aMP dMP dMP
VMMMP" dMP dMP dMP  VMMMP" dMP dMP

        dMMMMb  dMP dMP    .aMMMb dMMMMMMP
       dMP.dMP amr dMP    dMP"dMP   dMP
      dMMMMP" dMP dMP    dMP dMP   dMP
     dMP     dMP dMP    dMP.aMP   dMP
    dMP     dMP dMMMMMP VMMMP"   dMP'''
CREDIT = "Created By : MARII"
VERSION = "1.0.0-rc3"
STATE = Path("/var/lib/onionpilot")
DB = Path("/etc/x-ui/x-ui.db")
BIN = Path("/usr/local/x-ui/bin")
CONFIG = BIN / "config.json"
TORRC = Path("/etc/tor/torrc")
GEO = Path("/usr/share/tor")
PANEL = "x-ui.service"
TOR = "tor@default.service"
MASTER = "tor.service"
KEY = "xrayTemplateConfig"
TAG = "tor-singapore"
CHECK = "check.torproject.org"
# Public builds have no personal data. A private build can supply default hostnames here.
DEFAULT_HOSTS = ()
PROBE = "https://" + CHECK + "/api/ip"
SOCKS = "127.0.0.1:9050"
TOR_OPTIONS = ["ClientOnly 1", "SocksPort " + SOCKS, "ExitNodes {sg}"]
TARGETS = ("http", "tls", "quic")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root",
       "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "l"}


class Stop(Exception):
    """An actionable error that can safely be shown to an administrator."""


def require(ok, msg):
    if not ok:
        raise Stop(msg)


def js(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def atomic(path, text, preserve=False):
    """Write beside the target and fsync before replacing. No public temp files."""
    require(not path.is_symlink(), "Refusing a symbolic link at " + str(path))
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if preserve and path.exists():
                st = path.stat()
                os.fchown(fd, st.st_uid, st.st_gid)
                os.fchmod(fd, stat.S_IMODE(st.st_mode))
            f.write(text)
            f.flush()
            os.fsync(fd)
        os.replace(tmp, path)
        d = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        Path(tmp).unlink(missing_ok=True)


def domains(path, hosts=None):
    names = {CHECK: True}
    lines = [hosts] if hosts else DEFAULT_HOSTS
    if path:
        require(path.is_file() and path.stat().st_size <= 524288, "Use a regular text list up to 512 KiB.")
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    lines = (item for line in lines for item in line.partition("#")[0].split(","))
    for i, line in enumerate(lines, 1):
        d = line.partition("#")[0].strip().lower().removeprefix("domain:").removesuffix(".")
        if not d and not line.partition("#")[0].strip():
            continue
        labels = d.split(".")
        require(1 < len(labels) and len(d) <= 253 and not labels[-1].isdigit()
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                        for part in labels),
                f"Line {i} needs a hostname like example.org. Omit URLs, IPs, wildcards and paths.")
        names[d] = True
    require(len(names) <= 5000, "Use 5000 or fewer distinct entries.")
    if hosts:
        require(any(x.strip() for x in hosts.split(",")) and "#" not in hosts,"Enter valid hostnames.")
    return ["domain:" + d for d in names]


def outbound():
    return {"tag": TAG, "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 9050}]}}


def pair(ds, inbound=None):
    common = {"type": "field", "enabled": True, "domain": ds}
    if inbound:
        common["inboundTag"] = [inbound]
    return [dict(common, network="tcp", outboundTag=TAG, ruleTag="onionpilot-sg-tcp"),
            dict(common, network="udp", port="443", outboundTag="blocked", ruleTag="onionpilot-sg-udp")]


def is_local(ob):
    settings = ob.get("settings") or {}
    servers = settings.get("servers", [settings])
    return (ob.get("protocol") == "socks" and len(servers) == 1
            and servers[0].get("address") == "127.0.0.1" and str(servers[0].get("port")) == "9050"
            and not servers[0].get("users") and not ob.get("proxySettings")
            and not (ob.get("mux") or {}).get("enabled") and not ob.get("sendThrough"))


def inspect_defaults(c):
    obs = c["outbounds"]
    require(obs and obs[0].get("protocol") == "freedom" and obs[0].get("tag") == "direct",
            "Expected direct (freedom) first. Keep custom outbound order and use export instead.")
    require([o["protocol"] for o in obs if o.get("tag") == "blocked"] == ["blackhole"],
            "Expected one blackhole outbound called blocked.")
    require(not c["routing"].get("script"), "Custom routing script found. Use export for manual review.")
    targets = [o for o in obs if o.get("tag") == TAG]
    require(not targets or (len(targets) == 1 and is_local(targets[0])),
            "Existing tor-singapore is different. Resolve it in Outbounds before continuing.")
    return bool(targets)


def sniff(old):
    s = dict(old or {})
    dest = s.get("destOverride") or []
    require(isinstance(dest, list) and set(dest) <= set(TARGETS)
            and not s.get("domainsExcluded") and not s.get("ipsExcluded"),
            "Custom sniffing or exclusions found. Preserve them and use export for manual setup.")
    s.update(enabled=True, routeOnly=True, metadataOnly=False,
             destOverride=list(dict.fromkeys(dest + list(TARGETS))))
    return s


def routes(c, ds, tag):
    """Merge only our two named rules. Leave operator rules ahead of them."""
    if not inspect_defaults(c):
        c["outbounds"].append(outbound())
    rules = c["routing"]["rules"]
    desired = pair(ds, tag)
    ids = {r["ruleTag"] for r in desired}
    own = [i for i, r in enumerate(rules) if r.get("ruleTag") in ids]
    for r in rules:
        if r.get("ruleTag") in ids:
            continue
        require(r.get("outboundTag") != TAG,
                "Existing manual SG rules found. Use check to verify them. No duplicate rules added.")
        if r.get("enabled") is False:
            continue
        require(not set(r.get("domain") or []).intersection(ds),
                "An existing rule already covers a listed domain. Review Routing Rules or use export.")
        require(not (set(r) <= {"type", "enabled", "ruleTag", "outboundTag", "balancerTag",
                                "network", "port", "inboundTag"} and
                     (not r.get("inboundTag") or tag in r["inboundTag"]) and
                     str(r.get("port") or "1-65535") in ("0-65535", "1-65535", "443")),
                "An earlier broad rule may override this route. Use export and inspect rule order.")
    if not own:
        rules.extend(desired)
    else:
        require(len(own) == 2, "Incomplete or repeated OnionPilot rules. Review them in the panel.")
        require(rules[own[0]].get("domain") == rules[own[1]].get("domain"),
                "Managed domain lists disagree. Review both rules.")
        for idx, new in zip(own, desired):
            old = rules[idx]
            normalized = {"type": "field", "enabled": True, **old}
            if "port" in normalized:
                normalized["port"] = str(normalized["port"])
            require(old.get("domain") and normalized == dict(new, domain=old["domain"]),
                    "Managed rule was edited or belongs to another inbound. Use export for manual setup.")
            rules[idx] = new


def connect(write=False):
    require(DB.is_file() and not DB.is_symlink(), "Native 3X-UI SQLite database missing. Use export for other panels.")
    db = sqlite3.connect(DB.as_uri() + ("?mode=rw" if write else "?mode=ro"), timeout=8, uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def values(db, port):
    configs = db.execute('SELECT value FROM settings WHERE "key"=?', (KEY,)).fetchall()
    require(len(configs) <= 1, "Multiple Xray templates. Use export for manual setup.")
    cols = {r[1] for r in db.execute("PRAGMA table_info(inbounds)")}
    require({"id", "enable", "tag", "protocol", "sniffing", "port"} <= cols,
            "Unsupported inbounds table. Use export for manual setup.")
    sql = "SELECT id,tag,sniffing FROM inbounds WHERE port=? AND enable=1 AND lower(protocol)='vless'"
    if "node_id" in cols:
        sql += " AND COALESCE(node_id,0)=0"
    rows = db.execute(sql, (port,)).fetchall()
    require(len(rows) == 1 and rows[0][1], f"Need one enabled local VLESS inbound on {port}. Check --port.")
    i, tag, s = rows[0]
    raw = configs[0][0] if configs else None
    require((not configs or isinstance(raw, str)) and (s is None or isinstance(s, str)),
            "Unexpected database values. Use export for manual setup.")
    return dict(template=raw, sniff=s, id=i, tag=tag, port=port)


def inbound(c, row):
    found = [b for b in c["inbounds"] if b.get("tag") == row["tag"] and
             str(b.get("port")) == str(row["port"]) and b.get("protocol") == "vless"]
    require(len(found) == 1, "Live Xray file differs from the panel. Save and restart Xray, then retry.")
    return found[0]


def template(before, live):
    if before["template"]:
        c = json.loads(before["template"])
        require(isinstance(c, dict) and "outbounds" in c and "routing" in c,
                "Unsupported Xray template. Use export for manual setup.")
        return c
    # An untouched panel may not have saved its embedded default yet.
    # Never persist generated clients or dynamically injected outbounds.
    api = [b for b in live["inbounds"] if b.get("tag") == "api"]
    standard = (len(api) == 1 and api[0].get("listen") == "127.0.0.1"
                and api[0].get("protocol") in ("tunnel", "dokodemo-door")
                and live.get("api", {}).get("tag") == "api"
                and set(live) <= {"api", "inbounds", "outbounds", "routing", "stats", "log", "policy",
                                  "metrics", "dns", "fakedns", "reverse", "observatory", "burstObservatory",
                                  "transport", "remarks"}
                and [o.get("tag") for o in live["outbounds"]] == ["direct", "blocked"]
                and all(r.get("outboundTag") in ("api", "blocked") for r in live["routing"]["rules"])
                and not any(live.get(k) for k in ("reverse", "observatory", "burstObservatory", "transport")))
    require(standard, "No saved template. Save Xray settings in 3X-UI once, then rerun or use export.")
    detail("Fresh panel detected. Using its default configuration with only the API inbound in the template.")
    return copy.deepcopy(dict(live, inbounds=api))


def prepare(port, ds, adopt=False):
    with contextlib.closing(connect()) as db:
        before = values(db, port)
    live = load(CONFIG)
    b = inbound(live, before)
    c = template(before, live)
    s = sniff(json.loads(before["sniff"] or "{}"))
    if adopt:
        # A previously hand-built pair is never claimed without explicit consent.
        for config in (c, live):
            require(manual_pair(config, before["tag"], convert=True) == ds,
                    "Manual rules changed or the two configurations differ. No migration.")
    routes(c, ds, before["tag"])
    routes(live, ds, before["tag"])
    b["sniffing"] = s
    after = dict(before, template=js(c), sniff=js(s))
    for key in ("template", "sniff"):
        if before[key] and json.loads(before[key]) == json.loads(after[key]):
            after[key] = before[key]
    require(not any(b.get("tag") == before["tag"] for b in c.get("inbounds", [])),
            "A live user inbound is embedded in the template. Use export for manual review.")
    stream = b.get("streamSettings") or {}
    require(stream.get("network", "tcp") in ("raw", "tcp", "ws", "grpc", "httpupgrade", "http", "h2"),
            "This transport requires manual review. Use export for manual setup.")
    return before, after, live


def change(old, new, backup=None):
    """Update just two fields with a compare-and-swap guard while x-ui is stopped."""
    with contextlib.closing(connect(True)) as db:
        if backup:
            with contextlib.closing(sqlite3.connect(backup)) as dest:
                db.backup(dest)
                require(dest.execute("PRAGMA quick_check").fetchone() == ("ok",), "Database backup failed verification.")
        with db:
            db.execute("BEGIN IMMEDIATE")
            current = values(db, old["port"])
            if current == new:
                return
            require(current == old, "Panel fields changed since preview. Refusing to overwrite newer edits.")
            if new["template"] is None:
                db.execute('DELETE FROM settings WHERE "key"=?', (KEY,))
            elif old["template"] is None:
                db.execute('INSERT INTO settings ("key",value) VALUES (?,?)', (KEY, new["template"]))
            else:
                db.execute('UPDATE settings SET value=? WHERE "key"=?', (new["template"], KEY))
            db.execute("UPDATE inbounds SET sniffing=? WHERE id=?", (new["sniff"], new["id"]))
            require(values(db, old["port"]) == new, "Panel update did not persist. Transaction cancelled.")


def run(*cmd, timeout=45, show=False, cwd=None, check=True):
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True, errors="replace",
                       env=ENV, cwd=cwd, timeout=timeout)
    if show:
        detail("APT", cmd[1], "exit", p.returncode)
    if check and p.returncode:
        raise Stop(f"{Path(cmd[0]).name} failed (exit {p.returncode}). Check the service logs and prerequisites.")
    return p


def active(unit):
    return run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0


def service(action, unit):
    p = run("systemctl", action, unit, timeout=370, check=False)
    require(not p.returncode, f"Could not {action} {unit}. See journalctl -u {unit} -n 25.")


def preflight(panel):
    require(os.geteuid() == 0, f"Run with sudo /usr/bin/python3 -I {Path(__file__).name}")
    require(Path("/run/systemd/system").is_dir(), "Requires native systemd. For containers use export.")
    require(re.search('^ID="?(ubuntu|debian)"?$', Path("/etc/os-release").read_text(), re.M),
            "Automated installation supports Ubuntu and Debian. Use export elsewhere.")
    require(shutil.which("ss", path=ENV["PATH"]), "Install iproute2 first with sudo apt-get install iproute2.")
    if panel:
        require(active(PANEL) and CONFIG.is_file(), "Start the native x-ui service and configure VLESS first.")


def validate_xray(c):
    candidates = [p for p in BIN.glob("xray-linux-*") if p.is_file() and os.access(p, os.X_OK)]
    require(len(candidates) == 1, "Need one executable xray-linux-* in the 3X-UI bin directory.")
    with tempfile.TemporaryDirectory(dir="/run") as d:
        f = Path(d) / "preview.json"
        # Do not open the live log files during the syntax check.
        atomic(f, js(dict(c, log={"loglevel":"warning", "access":"none"})))
        p = run(str(candidates[0]), "run", "-test", "-c", str(f), cwd=BIN, check=False)
        require(not p.returncode, "Xray rejected the proposed configuration. Check the current panel and geo assets.")


def listeners(required):
    lines = run("ss", "-H", "-ltnp", "sport = :9050").stdout.strip().splitlines()
    if not lines and not required:
        return
    require(len(lines) == 1 and SOCKS in lines[0].split() and '"tor",' in lines[0] and active(TOR),
            "Expected only Tor at 127.0.0.1:9050. Inspect sudo ss -ltnp 'sport = :9050' before retrying.")
    pid = run("systemctl", "show", "--property=MainPID", "--value", TOR).stdout.strip()
    require(pid.isdigit() and f"pid={pid}," in lines[0], "Another process owns port 9050. Review the listener.")


def tor_text(old):
    # The packaged torrc has comments only. Preserve it and reject custom instances.
    options = [" ".join(s.partition("#")[0].lower().split()) for s in old.splitlines()]
    options = [s for s in options if s]
    if sorted(options) == sorted(s.lower() for s in TOR_OPTIONS):
        return old
    require(not options, "Custom torrc detected. Use a clean host or review the configuration manually.")
    return old.rstrip() + "\n\n# OnionPilot | local Singapore client\n" + "\n".join(TOR_OPTIONS) + "\n"


def existing_tor():
    require(not TORRC.is_symlink(), "Refusing to edit a linked torrc.")
    old = TORRC.read_text() if TORRC.exists() else ""
    tor_text(old)
    listeners(False)
    return old


def missing_packages():
    missing = []
    for package in ("tor", "tor-geoipdb", "ca-certificates", "curl"):
        status = run("dpkg-query", "-W", "-f=${Status}", package, check=False)
        if not status.stdout.strip().endswith(" ok installed"):
            missing.append(package)
    return missing


def geoip(address, folder=None):
    ip = ipaddress.ip_address(address)
    path = (folder or GEO) / ("geoip" if ip.version == 4 else "geoip6")
    n = int(ip)
    with path.open(encoding="utf-8") as lines:
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            a, b, cc = line.strip().split(",")[:3]
            conv = int if ip.version == 4 else lambda x: int(ipaddress.ip_address(x))
            if conv(a) <= n <= conv(b):
                return cc.upper()
    return "??"


def probe(seconds=105, quiet=False):
    listeners(True)
    if not quiet:
        detail("Checking the Tor exit with check.torproject.org. Allow up to two minutes.", flush=True)
    deadline = time.monotonic() + seconds
    while True:
        p = run("curl", "-q", "--silent", "--show-error", "--fail", "--noproxy", "",
                "--socks5-hostname", SOCKS, "--connect-timeout", "10", "--max-time", "18", PROBE,
                check=False, timeout=24)
        if p.returncode == 0:
            data = json.loads(p.stdout)
            require(data.get("IsTor") is True, "The Tor Project did not recognize this exit.")
            cc = geoip(data["IP"])
            require(cc == "SG", f"Local Tor GeoIP returned {cc}. SG could not be confirmed.")
            if not quiet:
                detail("PASS   Tor detected  |  GeoIP SG  |  private listener 127.0.0.1:9050")
            return
        if time.monotonic() >= deadline:
            raise Stop("Tor exit test timed out. Check the network, system clock and journalctl -u tor@default.")
        if not quiet:
            detail("Waiting for a Singapore circuit...", flush=True)
        time.sleep(3)


def ready_tor(j, save, packages):
    if packages:
        detail("Installing from this server's APT repositories...", flush=True)
        run("apt-get", "update", show=True, timeout=600)
        run("apt-get", "install", "--no-remove", "-y", *packages, show=True, timeout=900)
        if "tor" in packages and TORRC.is_file() and not TORRC.is_symlink():
            stock = TORRC.read_text()
            j["tor"] = [stock, stock]
            save()
    require(TORRC.is_file(), "Missing /etc/tor/torrc. Repair the Tor package before continuing.")
    old = existing_tor()
    new = tor_text(old)
    require((GEO / "geoip").is_file(), "Install tor-geoipdb first.")
    if new != old or not active(TOR) or not j["enabled"]:
        j["tor"] = [old, new]
        save()
        if old != new:
            atomic(TORRC, new, preserve=True)
        valid = run("tor", "--verify-config", "-f", str(TORRC), check=False)
        require(not valid.returncode, "Tor rejected the new configuration.")
        if not j["enabled"]:
            service("enable", MASTER)
        service("restart", TOR)
    probe()


def live_status(c, port, expected=None):
    """Check effective generated settings, including panels that strip UI flags."""
    found = [i for i in c["inbounds"] if str(i.get("port")) == str(port) and i.get("protocol") == "vless"]
    require(len(found) == 1, f"No unique VLESS inbound at {port}. Check --port.")
    b = found[0]
    s = b.get("sniffing") or {}
    require(s.get("enabled") and s.get("routeOnly") and not s.get("metadataOnly")
            and set(TARGETS) <= set(s.get("destOverride") or []),
            "Check inbound Sniffing. Enable HTTP, TLS, QUIC and Route Only. Disable Metadata Only.")
    require(inspect_defaults(c), "Missing tor-singapore SOCKS outbound.")
    matches = []
    for network, target in (("tcp", TAG), ("udp", "blocked")):
        rs = [r for r in c["routing"]["rules"] if r.get("outboundTag") == target and
              r.get("network") == network and r.get("enabled", True) and
              (not r.get("inboundTag") or b["tag"] in r["inboundTag"]) and
              (str(r.get("port")) == "443" if network == "udp" else not r.get("port")) and
              ("domain:" + CHECK) in (r.get("domain") or [])]
        require(len(rs) == 1, f"Expected one {network.upper()} rule containing the Tor test domain.")
        if expected is not None:
            require(rs[0].get("inboundTag") == [b["tag"]], "Inbound scope did not persist.")
        matches.append(set(rs[0]["domain"]))
    require(matches[0] == matches[1] and (expected is None or set(expected) == matches[0]),
            "The live lists differ from the expected domain set.")
    return len(matches[0])


def wait_panel(port, expected):
    last = "Waiting for Xray"
    for _ in range(25):
        time.sleep(1)
        try:
            require(active(PANEL), "Panel did not start.")
            num = live_status(load(CONFIG), port, expected)
            lines = run("ss", "-H", "-ltnp", f"sport = :{port}").stdout
            require('"xray' in lines, f"Xray is not listening on TCP port {port}.")
            detail(f"PASS   VLESS {port}  |  {num} {'domain' if num == 1 else 'domains'}  |  TCP to SG  |  UDP/443 blocked")
            return
        except (Stop, FileNotFoundError, json.JSONDecodeError) as exc:
            last = str(exc)
    raise Stop("Panel verification failed. " + last)


def confirm(args, prompt):
    if args.yes:
        return
    require(input(prompt + " [y/N] ").strip().lower() in ("y", "yes"), "Cancelled. No changes requested.")


def restore(folder):
    f = folder / "state.json"
    j = load(f)
    if j.get("panel"):
        old, new = j["panel"]
        with contextlib.closing(connect()) as db:
            require(values(db, old["port"]) in (old, new),
                    "Panel settings changed since install. Review the private backup instead of overwriting edits.")
    if j.get("tor"):
        prior, current = j["tor"]
        require(not TORRC.is_symlink() and TORRC.read_text() in (prior, current),
                "torrc was changed separately. Review the private backup before restoring.")
    if j.get("panel"):
        try:
            service("stop", PANEL)
            change(new, old)
        finally:
            service("start", PANEL)
    if j.get("tor"):
        if prior != current:
            atomic(TORRC, prior, preserve=True)
        if not j["enabled"]:
            service("disable", MASTER)
        service("restart" if j["active"] else "stop", TOR)
    j["phase"] = "restored"
    atomic(f, js(j))
    detail("Restored the recorded settings. Packages remain installed. Recheck your client.")


def journals():
    return [(p, load(p / "state.json")["phase"]) for p in sorted(STATE.glob("run-*"), reverse=True)
            if (p / "state.json").is_file()]


def install(args, ds, panel=True):
    port = args.port
    detail("1/4   Inspecting this server", flush=True)
    existing_tor()
    packages = missing_packages()
    if panel:
        before, after, proposed = prepare(port, ds, getattr(args, "adopting", False))
        require(getattr(args, "snapshot", before) == before,
                "Panel changed since you opened this screen. Reopen it and try again.")
        prior = json.loads(before["template"] or "{}").get("routing", {}).get("rules", [])
        for rule in prior:
            if rule.get("ruleTag") == "onionpilot-sg-tcp":
                previous = set(rule["domain"])
                added, removed = set(ds) - previous, previous - set(ds)
                detail(f"      List update adds {len(added)} and removes {len(removed)} entries.")
                require(not removed or getattr(args, "domains", None) or getattr(args, "editing", False) or DEFAULT_HOSTS,
                        "Test mode would replace your installed list. Pass an explicit --domains file.")
        validate_xray(proposed)
        detail(f"      All clients on local VLESS TCP {port}  |  {len(ds)} {'domain' if len(ds) == 1 else 'domains'} including the test")
        detail("      Add route-only HTTP/TLS/QUIC sniffing. Earlier rules keep priority.")
        detail("      Listed TCP via SG. Block listed UDP/443. Unmatched traffic keeps the first outbound.")
        detail("      The panel will briefly restart if changed. Pause other administration.")
        detail("      Keep an independent SSH session. Existing connections may drop.")
    else:
        detail("      Tor only. No changes to the panel or client routing.")
    detail("      Tor on 127.0.0.1:9050 only. No public firewall changes.")
    detail("      APT packages needed:", ", ".join(packages) or "none")
    detail("      The exit test contacts the Tor Project over Tor.")
    if args.command == "plan":
        detail("Preview finished. No settings applied. Choose install to continue.")
        return
    require(all(phase != "pending" for _, phase in journals()), "Interrupted run found. Run rollback before installing again.")
    if not args.yes:
        prompt = (f"VLESS {port}  /  {len(ds)} listed  /  3X-UI may restart briefly."
                  if panel else "Set up Tor only on this server.")
        print("  " + prompt)
        confirm(args, "  Continue?")
    print("  " + ("Saving..." if getattr(args, "editing", False) else "Installing..."), flush=True)
    folder = STATE / datetime.datetime.now(datetime.timezone.utc).strftime("run-%Y%m%dT%H%M%S%fZ")
    folder.mkdir(mode=0o700)
    j = dict(phase="pending", active=active(TOR),
             enabled=run("systemctl", "is-enabled", MASTER, check=False).stdout.strip()=="enabled")

    def save():
        atomic(folder / "state.json", js(j))

    save()
    detail("Private recovery directory:", folder, flush=True)
    try:
        detail("2/4   Preparing local Tor")
        ready_tor(j, save, packages)
        show_up()
        if panel and before != after:
            require(active(PANEL), "Panel became inactive during setup. Investigate before retrying.")
            detail("3/4   Saving the panel database and applying the two rules", flush=True)
            j["panel"] = [before, after]
            save()
            try:
                service("stop", PANEL)
                change(before, after, folder / "panel-before.db")
            finally:
                service("start", PANEL)
        else:
            detail("3/4   No panel changes needed")
        detail("4/4   Verifying the installation")
        if panel:
            wait_panel(port, ds)
        j["phase"] = "applied" if j.get("panel") or j.get("tor") else "unchanged"
        save()
    except BaseException:
        detail("Setup did not finish. Checking recorded changes for rollback.", flush=True)
        try:
            restore(folder)
        except BaseException as e:
            detail("Recovery needs attention:", type(e).__name__, "See", folder, "and run rollback.")
            print("  Recovery needs attention. See Logs before retrying.", file=sys.stderr)
        else:
            print("  Rollback finished. Check Status before retrying.", file=sys.stderr)
        raise
    if panel:
        print("  " + ("Saved" if getattr(args, "editing", False) else "3X-UI ready"))
    detail("Finished.", j["phase"])


def export(ds, target, tag=None):
    if tag is not None:
        require(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,120}", tag), "Enter a valid Xray inbound tag.")
    target.mkdir(mode=0o700, exist_ok=False)
    for name, value in [("outbound.json", outbound()), ("rules.json", pair(ds, tag)),
                        ("sniffing.json", sniff({}))]:
        atomic(target / name, json.dumps(value, indent=2)+"\n")
    print(f"  Saved JSON in {target}")
    if tag:
        print(f"  Both rules use inbound tag {tag}. Verify it before import.")


def title(columns):
    """Keep the signature on the artwork when there is enough room."""
    width = max(map(len, BANNER.splitlines()))
    if columns < width:
        return NAME + "\n" + CREDIT
    joiner = "    " if len(BANNER.splitlines()[-1]) + 4 + len(CREDIT) <= columns else "\n"
    return BANNER + joiner + CREDIT


def ports(report=True):
    with contextlib.closing(connect()) as db:
        columns = {r[1] for r in db.execute("PRAGMA table_info(inbounds)")}
        remote = "coalesce(node_id,0)" if "node_id" in columns else "0"
        rows = db.execute("SELECT port,enable,protocol," + remote + " FROM inbounds").fetchall()
    eligible = [int(p) for p, en, proto, node in rows if en == 1 and not node and str(proto).lower() == "vless"]
    if report:
        detail(f"  Database: {len(rows)} inbounds | local enabled VLESS ports:", sorted(eligible))
    return eligible


def audit(port):
    detail("  Local panel audit • no settings changed")
    available = ports()
    live = load(CONFIG)
    detail("  Generated Xray configuration:", len(live["inbounds"]), "inbounds,",
          len(live["outbounds"]), "outbounds,", len(live["routing"]["rules"]), "rules")
    detail("  Generated VLESS ports:", [int(b["port"]) for b in live["inbounds"] if b.get("protocol")=="vless" and str(b.get("port")).isdigit()])
    require(available.count(port)==1, "Select a unique local VLESS port. Check Inbounds and the server identity.")
    with contextlib.closing(connect()) as db:
        require(db.execute("PRAGMA quick_check").fetchone()==("ok",), "SQLite quick check failed.")
        row = values(db, port)
    b = inbound(live,row)
    detail("  PASS  SQLite and Xray agree on port, tag and VLESS protocol.")
    detail("  Route-only sniffing:", "ready" if b.get("sniffing") == sniff(b.get("sniffing")) else "review during preview")
    for name, cfg in [("Generated",live),("Template",template(row,live))]:
        exists = inspect_defaults(cfg)
        rules = cfg["routing"]["rules"]
        detail(" ",name,"| direct first | blocked present | SG SOCKS", "present" if exists else "absent",
              "| SG rules",sum(r.get("outboundTag")==TAG for r in rules))
    validate_xray(live)
    existing_tor()
    detail("  PASS  Xray syntax and Tor preflight. Run plan to check proposed changes.")


def append_domains(port, ds, row=None):
    result = list(dict.fromkeys((managed(row or get_row(port)) or []) + ds))
    require(len(result) <= 5000, "Use 5000 or fewer distinct entries.")
    return result


FULL = False
LOGGING = False
LOG_FAILED = False
ERRORS = (Stop, OSError, ValueError, KeyError, IndexError, TypeError, AttributeError,
          sqlite3.Error, subprocess.TimeoutExpired, termios.error)


def state_dir(create=False):
    if create:
        STATE.mkdir(mode=0o700, exist_ok=True)
    if STATE.exists() or STATE.is_symlink():
        st = STATE.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077,
                "Use a private root-owned recovery directory with mode 0700.")


def detail(*parts, **kwargs):
    """Only fixed diagnostics, counts and service outcomes belong here."""
    global LOG_FAILED
    if not LOGGING:
        print(*parts, **kwargs)
        return
    if LOG_FAILED:
        return
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    msg = " ".join(str(p) for p in parts).strip().replace("\n", " ")
    path = STATE / "events.log"
    try:
        if path.exists() and path.lstat().st_size > 131072:
            os.replace(path, STATE / "previous.log")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf8") as f:
            f.write(stamp + "  " + msg + "\n")
    except OSError:
        LOG_FAILED = True
        print("  Could not write activity log.", file=sys.stderr)


def view_log():
    state_dir()
    history = []
    for name in ("previous.log", "events.log"):
        p = STATE / name
        if p.is_file() and not p.is_symlink():
            history.extend(p.read_text(errors="replace").splitlines())
    if not history:
        print("  No activity yet.")
        return
    if not FULL:
        print("\n".join(history[-100:]))
        return
    end = len(history)
    while True:
        clear()
        width, height = shutil.get_terminal_size()
        print(accent("  Activity log   /   UTC") + "\n")
        page = []
        rows = 0
        while end > 0:
            line = "".join(c for c in history[end-1] if c.isprintable())
            count = 1 + len(line) // max(width, 1)
            if page and rows + count > height - 6:
                break
            rows += count
            page.append(line)
            end -= 1
        print("\n".join(reversed(page)))
        if not end or input("\n  P for previous page · Enter to finish  ").lower() != "p":
            return


def explain(e):
    if isinstance(e, Stop):
        return str(e)
    if isinstance(e, BlockingIOError):
        return "Another setup is running."
    if isinstance(e, FileExistsError):
        return "Export folder exists. Choose a new folder with --output."
    if isinstance(e, FileNotFoundError):
        return "Required file or command missing. Check the server paths in the guide."
    if isinstance(e, sqlite3.Error):
        return "Panel database unavailable or unsupported. Check the SQLite schema."
    if isinstance(e, subprocess.TimeoutExpired):
        return "Command timed out. Check the service and package logs."
    return type(e).__name__ + ". Check the panel schema, paths and permissions."


def accent(text, color=117):
    enabled = sys.stdout.isatty() and os.getenv("TERM") != "dumb" and "NO_COLOR" not in os.environ
    return f"\033[38;5;{color}m{text}\033[0m" if enabled else text


def show_up():
    print(accent("  Tor UP", 121) + "  ·  Singapore", flush=True)


def clear():
    if FULL:
        print("\033[2J\033[H", end="", flush=True)


def display():
    clear()
    w, h = shutil.get_terminal_size()
    print()
    if w >= 47 and h >= 24:
        for i, line in enumerate(title(w - 2).splitlines()):
            print("  " + accent(line, 147 if i < 5 else 116))
        print()
    else:
        print(accent("  " + CREDIT, 147))
    print(accent(f"  {NAME}   /   Singapore   /   {VERSION}", 153) + "\n")


def manual_pair(c, tag, convert=False):
    """Accept only the exact plain, enabled manual pair with a matching scope."""
    require(inspect_defaults(c), "Check the existing Tor outbound first.")
    rules = c["routing"]["rules"]
    tcp = [r for r in rules if r.get("outboundTag") == TAG]
    require(len(tcp) == 1, "Expected exactly one manual Tor rule.")
    ds = tcp[0].get("domain")
    require(isinstance(ds, list) and "domain:" + CHECK in ds and
            len(ds) == len(set(ds)) and set(domains(None, ",".join(ds))) == set(ds),
            "Only plain domain lists including the Tor check can be adopted.")
    scope = tcp[0].get("inboundTag")
    require(scope in (None, [tag]), "Manual route belongs to another inbound.")
    original = pair(ds, tag if scope else None)
    modified = pair(ds, tag)
    for plain, managed in zip(original, modified):
        plain.pop("ruleTag")
        found = []
        for row in rules:
            normalized = {"enabled": True, "type": "field", **row}
            if "port" in normalized:
                normalized["port"] = str(normalized["port"])
            if normalized == plain:
                found.append(row)
        require(len(found) == 1, "Manual rules must be an enabled, matching TCP and UDP/443 pair. Review the guide.")
        if convert:
            found[0].update(managed)
    return ds


def get_row(port):
    with contextlib.closing(connect()) as db:
        return values(db, port)


def managed(row):
    rules = json.loads(row["template"] or "{}").get("routing", {}).get("rules", [])
    matches = [r for r in rules if r.get("ruleTag") == "onionpilot-sg-tcp"]
    if not matches:
        return None
    require(len(matches) == 1 and matches[0].get("inboundTag") == [row["tag"]],
            "This server already manages another inbound. Check the selected port.")
    ds = matches[0]["domain"]
    require(isinstance(ds, list) and "domain:" + CHECK in ds and
            set(domains(None, ",".join(ds))) == set(ds), "Review the existing managed domain list.")
    return ds


def adoption(row):
    c = json.loads(row["template"] or "{}")
    live = load(CONFIG)
    ds = manual_pair(c, row["tag"])
    require(manual_pair(live, row["tag"]) == ds, "Live and saved manual rules differ.")
    for cfg in (c, live):
        r = next(r for r in cfg["routing"]["rules"] if r.get("outboundTag") == TAG)
        if not r.get("inboundTag"):
            with contextlib.closing(connect()) as db:
                count = db.execute("SELECT count(*) FROM inbounds").fetchone()[0]
            require(count == 1 and all(b.get("tag") in ("api", row["tag"]) for b in live["inbounds"]),
                    "Global manual routes cover multiple inbounds. Keep them manual.")
    return ds


def apply_line(current, text):
    """Stage one edit. A malformed paste changes nothing."""
    text = text.strip()
    if not text:
        return current, ""
    removing = text.startswith("-")
    raw = text[1:].strip() if removing else text
    require(raw and all(d.strip() for d in raw.split(",")), "Enter a hostname.")
    entries = domains(None, raw)[1:]
    if removing:
        require(not any(d.strip().lower().removeprefix("domain:").removesuffix(".") == CHECK
                        for d in raw.split(",")), "The Tor check is pinned.")
        names = set(entries)
        require(names <= set(current), "A domain to remove is missing.")
        return [d for d in current if d not in names], "Removed"
    result = list(dict.fromkeys(current + entries))
    require(len(result) <= 5000, "Use 5000 or fewer distinct entries.")
    return result, "Added" if len(result) > len(current) else "Already listed"


@contextlib.contextmanager
def keys():
    """Keep ISIG for Ctrl+C and suspend XON/XOFF while the editor is active."""
    tty = sys.stdin.isatty()
    if not tty:
        yield
        return
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    raw = copy.deepcopy(saved)
    raw[0] &= ~(termios.IXON | termios.IXOFF)
    raw[3] &= ~(termios.ICANON | termios.ECHO | termios.ECHONL)
    raw[6][termios.VSUSP] = b"\x00"
    raw[6][termios.VMIN] = 1
    raw[6][termios.VTIME] = 0
    try:
        termios.tcsetattr(fd, termios.TCSANOW, raw)
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def editor(initial, label):
    current = ["domain:" + CHECK] + [name for name in initial if name != "domain:" + CHECK]
    message = ""
    offset = 0
    buf = ""
    bad = False
    with keys():
        while True:
            clear()
            print("\n" + accent("  Domains", 147) + "   /   " + label + "\n")
            print("  Enter adds a domain    Ctrl+S saves    Ctrl+C cancels")
            print("  -name removes    :list pages    :save also saves\n")
            print(accent(f"  {len(current)} listed   ·   {CHECK} pinned", 153))
            count = max(1, min(9, shutil.get_terminal_size().lines - 14))
            end = len(current) - offset
            for d in current[max(1, end - count):end]:
                print("    " + d[7:])
            print("\n  " + accent(message, 223) + "\n")
            print("  Domain > " + buf, end="", flush=True)
            while True:
                ch = sys.stdin.read(1)
                if ch in ("", "\x03", "\x04"):
                    raise KeyboardInterrupt
                if ch in ("\n", "\r", "\x13"):
                    print()
                    break
                if ch in ("\x7f", "\b"):
                    if buf:
                        buf = buf[:-1]
                        print("\b \b", end="", flush=True)
                elif ch == "\x15":
                    print("\b \b" * len(buf), end="", flush=True)
                    buf, bad = "", False
                elif ch.isascii() and ch.isprintable() and len(buf) < 4096:
                    buf += ch
                    print(ch, end="", flush=True)
                else:
                    bad = True
            text, buf = buf.strip(), ""
            if bad:
                message, bad = "Use ASCII hostnames, up to 4096 characters per line.", False
                continue
            if text == ":cancel":
                raise KeyboardInterrupt
            if text == ":list":
                offset = offset + count if offset + count < len(current) - 1 else 0
                message = "Older entries · :list for next page" if offset else "Latest entries"
                continue
            offset = 0
            try:
                if text != ":save":
                    current, message = apply_line(current, text)
                if ch == "\x13" or text == ":save":
                    return current
            except Stop as e:
                message = str(e)


def choose_port():
    choices = sorted(ports(report=False))
    require(choices, "Create an enabled local VLESS inbound in 3X-UI first.")
    if len(choices) == 1:
        return choices[0]
    print("  VLESS ports   " + ", ".join(map(str, choices)))
    value = input("\n  Choose port  ").strip()
    require(value.isdecimal() and choices.count(int(value)) == 1, "Choose one unique local port.")
    return int(value)


def status(port, expected=None):
    preflight(True)
    print("  Checking...", flush=True)
    require(TORRC.is_file() and tor_text(existing_tor()) == TORRC.read_text(),
            "Expected ExitNodes {sg} in torrc.")
    probe(45, quiet=True)
    show_up()
    n = live_status(load(CONFIG), port, expected)
    require('"xray' in run("ss", "-H", "-ltnp", f"sport = :{port}").stdout,
            "Xray is not listening on the selected port.")
    print(f"  VLESS {port}  ·  {n} listed")


def perform(args):
    cmd = args.command
    if cmd == "rollback":
        last = next((p for p, phase in journals() if phase in ("applied", "pending")), None)
        require(last, "No changes to roll back.")
        print("  " + last.name)
        confirm(args, "  Restore this change? Services may restart.")
        restore(last)
        print("  Restored")
        return
    if cmd == "tor":
        return install(args, [], False)
    audit(args.port)
    row = get_row(args.port)
    require(getattr(args, "snapshot", row) == row,
            "Panel changed while you were editing. Open Domains again.")
    args.snapshot = row
    preview_manual = (cmd == "plan" and not (args.hosts or args.domains) and not managed(row)
                      and any(r.get("outboundTag") == TAG for r in load(CONFIG)["routing"]["rules"]))
    if cmd == "adopt" or preview_manual:
        ds = adoption(row)
        args.adopting = True
        print(f"  Keep {len(ds)} entries and scope both manual rules to VLESS {args.port}.")
    elif cmd == "domains":
        ds = args.staged
        args.editing = True
        args.yes = True
    else:
        ds = domains(args.domains, args.hosts)
        if not args.domains:
            ds = append_domains(args.port, ds, row)
    install(args, ds)


def execute(args):
    global LOGGING, LOG_FAILED
    cmd = args.command
    require(1 <= args.port <= 65535 and args.port != 9050, "Choose a valid inbound port other than 9050.")
    require(args.hosts is None or args.hosts.strip(), "Empty domain input.")
    require(cmd in ("install", "plan", "export") or (cmd == "check" and args.hosts is None) or not (args.domains or args.hosts),
            "Use domain options with plan, install or export.")
    if cmd == "outbound":
        print(json.dumps(outbound(), indent=2))
        return
    if cmd == "logs":
        return view_log()
    if cmd == "export":
        ds = args.staged if hasattr(args, "staged") else domains(args.domains, args.hosts)
        return export(ds, args.output, args.tag)
    if cmd == "audit":
        preflight(True)
        return audit(args.port)
    if cmd == "plan":
        preflight(True)
        return perform(args)
    if cmd == "check":
        return status(args.port, domains(args.domains) if args.domains else None)
    preflight(cmd not in ("tor", "rollback"))
    if cmd == "domains":
        require(sys.stdin.isatty(), "Use a terminal for Domains or use install --hosts.")
        args.snapshot = get_row(args.port)
        old = managed(args.snapshot)
        require(old, "Run Install first. For existing manual rules see the adoption guide.")
        args.staged = editor(old, f"VLESS {args.port} · Save may restart 3X-UI")
        clear()
        if args.staged == old:
            print("  No changes")
            return
    state_dir(True)
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        LOGGING, LOG_FAILED = True, False
        try:
            detail("Action", cmd)
            perform(args)
        except BaseException as e:
            detail("Stopped", explain(e) if isinstance(e, ERRORS) else type(e).__name__)
            raise
        finally:
            LOGGING = False


def menu(args):
    display()
    if shutil.get_terminal_size().columns >= 47:
        print("  1   Install           2   Domains")
        print("  3   Status            4   View log\n")
        print("  5   Audit             6   Roll back")
        print("  7   Export JSON       8   Tor only\n")
        print("  0   Exit")
    else:
        print("  1 Install\n  2 Domains\n  3 Status\n  4 View log\n  5 Audit\n  6 Roll back\n  7 Export JSON\n  8 Tor only\n  0 Exit")
    choice = input(accent("\n  Choose  ›  ")).strip()
    if choice in ("0", "q", "Q"):
        return False
    commands = {"1": "install", "2": "domains", "3": "check", "4": "logs",
                "5": "audit", "6": "rollback", "7": "export", "8": "tor"}
    require(choice in commands, "Choose a number from 0 to 8.")
    args.command, args.yes = commands[choice], False
    clear()
    print("\n" + accent("  OnionPilot   /   " + {"check":"Status", "logs":"View log",
          "tor":"Tor only", "rollback":"Roll back"}.get(args.command, args.command.title()), 147) + "\n")
    if args.command in ("install", "domains", "check", "audit"):
        preflight(True)
        args.port = choose_port()
        if args.command == "install":
            row = get_row(args.port)
            args.snapshot = row
            if not managed(row) and any(r.get("outboundTag") == TAG for r in
                                        load(CONFIG)["routing"]["rules"]):
                args.command = "adopt"
    if args.command == "export":
        args.tag = input("  Inbound tag [" + args.tag + "]  ").strip() or args.tag
        args.staged = editor(domains(None), "Export only · No server changes")
        clear()
    execute(args)
    return True


def main():
    global FULL
    require(sys.version_info >= (3, 9), "Python 3.9+ is required.")
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="OnionPilot | Singapore routing for selected domains on 3X-UI")
    ap.add_argument("command", nargs="?", choices=("plan", "install", "domains", "adopt", "check", "logs",
                    "rollback", "export", "tor", "audit", "outbound"), help="omit to open the menu")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--hosts", help="comma-separated domain names to add")
    group.add_argument("--domains", type=Path, help="text file replacing the managed list")
    ap.add_argument("--plain", action="store_true", help="avoid alternate screen and colour")
    ap.add_argument("--port", type=int, default=443, help="local VLESS TCP port (default 443)")
    ap.add_argument("--tag", default="in-443-tcp", help="inbound tag for JSON export")
    ap.add_argument("--output", type=Path, default=Path("onionpilot-export"), help="new directory for export")
    ap.add_argument("--yes", action="store_true", help="skip confirmation for the named command")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args()
    if args.plain:
        os.environ["NO_COLOR"] = "1"
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    FULL = (interactive and not args.plain and os.getenv("TERM") != "dumb"
            and args.command in (None, "domains"))
    if FULL:
        print("\033[?1049h", end="", flush=True)
    try:
        if args.command:
            return execute(args)
        require(not (args.domains or args.hosts or args.yes), "Name a command to use setup flags.")
        while True:
            try:
                if not menu(copy.copy(args)):
                    return
            except KeyboardInterrupt:
                if not interactive:
                    raise
                print("\n  Cancelled")
            except ERRORS as e:
                if not interactive:
                    raise
                print("\n  " + accent("Stopped", 215) + "   " + explain(e))
            if not interactive:
                return
            input("\n  Enter to return  ")
    finally:
        if FULL:
            print("\033[?1049l", end="", flush=True)


def interrupted(signum, frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n  Cancelled", file=sys.stderr)
        sys.exit(130)
    except ERRORS as e:
        sys.exit("Stopped   " + explain(e))
