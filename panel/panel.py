#!/usr/bin/env python3
"""DNSTT Panel — web UI + generator config untuk server DNSTT sendiri.

Python stdlib saja (+ segno vendored untuk QR). Konfigurasi dibaca dari
config.json di folder yang sama (chmod 600): domain, uuid, panel_port.
Panel terbuka tanpa login (keputusan pemilik server); siapa pun yang
tahu URL panel bisa membuat config dan memakai server ini.
"""
import io
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
import segno  # noqa: E402  (vendored, BSD-3)

with open(os.path.join(BASE, "config.json")) as f:
    CFG = json.load(f)

DOMAIN = CFG["domain"]
UUID = CFG["uuid"]
SERVER_PORT = int(CFG.get("server_port", 53))
PANEL_PORT = int(CFG.get("panel_port", 2053))

# 40 QType yang didukung core fork + d2xray (nama, nomor, kapasitas byte
# payload downstream per jawaban) — sama persis dengan registry DnsttQTypes.
QTYPES = [
    ("NS", 2, 156), ("MD", 3, 156), ("MF", 4, 156), ("CNAME", 5, 156),
    ("SOA", 6, 156), ("MB", 7, 156), ("MG", 8, 156), ("MR", 9, 156),
    ("NULL", 10, 938), ("WKS", 11, 933), ("PTR", 12, 156),
    ("HINFO", 13, 318), ("MINFO", 14, 312), ("MX", 15, 156),
    ("TXT", 16, 934), ("RP", 17, 312), ("AFSDB", 18, 156),
    ("RT", 21, 156), ("PX", 26, 312), ("SRV", 33, 156),
    ("NAPTR", 35, 318), ("KX", 36, 156), ("CERT", 37, 933),
    ("DNAME", 39, 156), ("DS", 43, 934), ("SSHFP", 44, 936),
    ("IPSECKEY", 45, 935), ("RRSIG", 46, 919), ("NSEC", 47, 156),
    ("DNSKEY", 48, 934), ("DHCID", 49, 938), ("TLSA", 52, 935),
    ("SMIMEA", 53, 935), ("HIP", 55, 255), ("CDS", 59, 934),
    ("CDNSKEY", 60, 934), ("OPENPGPKEY", 61, 938), ("SPF", 99, 934),
    ("URI", 256, 159), ("CAA", 257, 581),
]


class Handler(BaseHTTPRequestHandler):
    server_version = "dnstt-panel"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # jangan log query (memuat link/UUID)
        path = fmt % args
        sys.stderr.write("%s %s\n" % (self.address_string(), path.split("?")[0]))

    # ---------- helpers ----------
    def send_body(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    # ---------- routes ----------
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            with open(os.path.join(BASE, "ui.html"), "rb") as f:
                self.send_body(200, f.read())
        elif u.path == "/api/info":
            info = {
                "domain": DOMAIN,
                "server_port": SERVER_PORT,
                "uuid": UUID,
                "qtypes": [{"name": n, "type": t, "capacity": c} for n, t, c in QTYPES],
            }
            self.send_body(200, json.dumps(info), "application/json")
        elif u.path == "/qr":
            text = parse_qs(u.query).get("text", [""])[0]
            if not text.startswith("vless://") or len(text) > 600:
                return self.send_body(400, "text tidak valid", "text/plain")
            buf = io.BytesIO()
            segno.make(text, error="m").save(buf, kind="svg", scale=6, border=2,
                                              dark="#111", light="#fff")
            self.send_body(200, buf.getvalue(), "image/svg+xml")
        elif u.path == "/health":
            self.send_body(200, "ok", "text/plain")
        else:
            self.send_body(404, "tidak ditemukan", "text/plain")

    def do_POST(self):
        self.send_body(404, "tidak ditemukan", "text/plain")


def main():
    srv = ThreadingHTTPServer(("0.0.0.0", PANEL_PORT), Handler)
    print("dnstt-panel dengar di port %d (domain %s)" % (PANEL_PORT, DOMAIN), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
