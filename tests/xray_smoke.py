"""Offline integration check using an existing Xray binary. Only loopback sockets are used."""
import argparse
import contextlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onionpilot as app


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(stack, port, command, dest):
    sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), 3))
    sock.sendall(bytes([5, 1, 0]))
    assert sock.recv(2, socket.MSG_WAITALL) == bytes([5, 0])
    sock.sendall(bytes([5, command, 0]) + dest)
    reply = sock.recv(10, socket.MSG_WAITALL)
    assert reply[:2] == bytes([5, 0])
    return sock, int.from_bytes(reply[-2:], "big")


def check(exe, entries):
    with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as resources:
        directory = Path(temp)
        log = directory / "access.log"
        cfg = directory / "offline.json"
        port, other = free_port(), free_port()
        while port == other:
            other = free_port()
        c = {
            "inbounds": [
                dict(listen="127.0.0.1", port=p, protocol="socks", tag=t,
                     settings=dict(udp=True, auth="noauth", ip="127.0.0.1"))
                for p, t in [(port, "selected"), (other, "unselected")]
            ],
            "outbounds": [dict(protocol="freedom", tag="direct"), dict(protocol="blackhole", tag="blocked")],
            "routing": {"domainStrategy": "AsIs", "rules": []},
            "log": {"access": str(log), "loglevel": "warning"},
        }
        app.routes(c, entries, "selected")
        for ob in c["outbounds"]:
            ob.pop("settings", None)
            ob["protocol"] = "blackhole"
        cfg.write_text(json.dumps(c))
        proc = subprocess.Popen([str(exe.resolve()), "run", "-c", str(cfg)])
        resources.callback(proc.wait, timeout=5)
        resources.callback(proc.terminate)
        time.sleep(.5)
        names = [d[7:] for d in entries]
        probes = [(port, name, app.TAG, "blocked") for name in names]
        probes.extend([(port, "sub." + names[0], app.TAG, "blocked"),
                       (port, "control.invalid", "direct", "direct"),
                       (other, names[0], "direct", "direct")])
        for i, (p, name, tcp, udp) in enumerate(probes):
            source = "selected" if p == port else "unselected"
            addr = bytes([3, len(name)]) + name.encode() + bytes([1, 187])
            sock, _ = request(resources, p, 1, addr)
            sock.sendall(b"local")
            control, udpport = request(resources, p, 3, bytes([1, 0, 0, 0, 0, 0, 0]))
            u = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            u.sendto(bytes(3) + addr + b"local", ("127.0.0.1", udpport))
            # Observe both routing decisions before moving to the next name.
            # Ignore neither missing entries nor contradictory tags.
            expected = {"tcp": tcp, "udp": udp}
            deadline = time.monotonic() + 4
            while expected:
                time.sleep(.01)
                lines = log.read_text().splitlines() if log.is_file() else []
                for proto, tag in list(expected.items()):
                    records = [line for line in lines if f"{proto}:{name}:443 " in line
                               and f"[{source} " in line and "]" in line]
                    if records:
                        assert all(f" {tag}]" in line for line in records), (source, proto, i, tag, "wrong outbound")
                        del expected[proto]
                if expected and time.monotonic() > deadline:
                    raise AssertionError((source, i, expected, "missing route event"))
            sock.close()
            control.close()
        print(f"PASS {len(names)} TCP and {len(names)} UDP entries, subdomain, unlisted and separate inbound.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("xray", type=Path)
    parser.add_argument("--domains", type=Path)
    args = parser.parse_args()
    check(args.xray, app.domains(args.domains))
