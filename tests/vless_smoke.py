"""Loopback only. Real Xray, VLESS/TLS, two separate SOCKS/HTTP test sinks."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onionpilot as app

LOCAL = "127.0.0.1"


def exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise EOFError("Connection closed early")
        data += chunk
    return data


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(5)
        version, n = exact(s, 2)
        assert version == 5 and 0 in exact(s, n)
        s.sendall(b"\x05\x00")
        assert exact(s, 4) == b"\x05\x01\x00\x01"
        assert exact(s, 4) == socket.inet_aton(LOCAL)
        assert int.from_bytes(exact(s, 2), "big") == self.server.origin
        s.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        data = b""
        while b"\r\n\r\n" not in data:
            data += exact(s, 1)
            assert len(data) < 4096
        body = self.server.role.encode()
        s.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                  + str(len(body)).encode() + b"\r\n\r\n" + body)


def serve(stack, role):
    server = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), Handler))
    server.role = role
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server


def check(xray):
    with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
        direct = serve(stack, "direct")
        socks = serve(stack, "selected")
        origin = socks.origin = direct.origin = 80
        cert, key, cfg = [str(Path(d) / name) for name in ("cert.pem", "key.pem", "xray.json")]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cert, "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1"],
                       check=True, stderr=subprocess.PIPE)
        ctx = ssl.create_default_context(cafile=cert)
        user = uuid.uuid4()
        with socket.socket() as s:
            s.bind((LOCAL, 0))
            port = s.getsockname()[1]
        c = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": LOCAL, "port": port, "tag": "in-443-tcp",
                          "protocol": "vless", "sniffing": app.sniff({}),
                          "settings": {"clients": [{"id": str(user)}], "decryption": "none"},
                          "streamSettings": {"network": "raw", "security": "tls",
                                             "tlsSettings": {"certificates": [
                                                 {"certificateFile": cert, "keyFile": key}]}}}],
            "outbounds": [{"protocol": "freedom", "tag": "direct"},
                          {"protocol": "blackhole", "tag": "blocked"}],
            "routing": {"rules": [], "domainStrategy": "AsIs"},
        }
        app.routes(c, app.domains(None, "example.test"), "in-443-tcp")
        c["outbounds"][-1]["settings"]["servers"][0]["port"] = socks.server_address[1]
        # Two isolated test sinks. Xray protects local destinations on freedom.
        c["outbounds"][0] = {"protocol": "socks", "tag": "direct", "settings": {
            "servers": [{"address": LOCAL, "port": direct.server_address[1]}]}}
        Path(cfg).write_text(json.dumps(c))
        proc = subprocess.Popen([str(Path(xray).resolve()), "run", "-c", cfg])
        stack.callback(proc.wait, timeout=5)
        stack.callback(proc.terminate)
        time.sleep(.6)
        for name, expect in [("example.test", b"selected"), ("sub.example.test", b"selected"),
                             ("unlisted.test", b"direct")]:
            with socket.create_connection((LOCAL, port), 5) as tcp, ctx.wrap_socket(tcp, server_hostname=LOCAL) as tls:
                header = b"\x00" + user.bytes + b"\x00\x01" + origin.to_bytes(2, "big") + b"\x01" + socket.inet_aton(LOCAL)
                tls.sendall(header + b"GET / HTTP/1.1\r\nHost: " + name.encode() + b"\r\nConnection: close\r\n\r\n")
                assert exact(tls, 2) == bytes(2)
                data = b""
                while b"\r\n\r\n" not in data:
                    data += exact(tls, 1)
                assert b"200 OK" in data and exact(tls, len(expect)) == expect
                print("PASS VLESS over TLS  ", name, " -> ", expect.decode())


if __name__ == "__main__":
    check(sys.argv[1])
