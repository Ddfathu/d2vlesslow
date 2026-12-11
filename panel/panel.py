#!/usr/bin/env python3
"""DNSTT Panel — web UI generator config + monitoring + switch mode.

Python stdlib saja (+ segno vendored untuk QR). Konfigurasi dibaca dari
config.json di folder yang sama (chmod 600): domain, uuid, panel_port.
Panel terbuka tanpa login (keputusan pemilik server); siapa pun yang
tahu URL panel bisa membuat config, memakai server ini, dan mengganti
mode tuning/ori. Switch mode hanya lewat POST dan selalu di-log.

Monitoring (/api/stats):
- Paket kebuang: Udp RcvbufErrors dari /proc/net/snmp (counter kernel).
- Pemakaian: counter iptables mangle (comment dnstt-acct-in/out) untuk
  UDP 53; total diakumulasi ke state.json biar tahan restart panel /
  counter reset. in = query masuk (upload dari HP), out = jawaban
  keluar (download ke HP).
- Koneksi aktif: jumlah socket TCP established milik proses server
  (stream tunnel ke internet) — perkiraan, jumlah HP tidak bisa
  diketahui pasti karena query datang lewat resolver operator.

Mode:
- tuning: buffer UDP kernel besar (rmem/wmem max 16 MiB, default
  1 MiB), SLOWDNS_KCP_WINDOW=512, NOTRACK UDP 53.
- ori: nilai sebelum tuning (max 4 MiB, default 212992), tanpa env
  KCP window (default fork), tanpa NOTRACK.
Switch menerapkan sysctl + drop-in systemd + mode file (dibaca
dnstt-notrack.sh), lalu restart dnstt-server dan verifikasi.
Panel jalan sebagai root; unit membatasi tulis lewat
ProtectSystem=full + ReadWritePaths sempit.
"""
import io
import json
import os
import subprocess
import sys
import threading
import time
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

STATE_PATH = os.path.join(BASE, "state.json")
MODE_PATH = os.path.join(BASE, "mode")
SYSCTL_CONF = "/etc/sysctl.d/99-d2vlesslow-udp.conf"
DROPIN_DIR = "/etc/systemd/system/dnstt-server.service.d"
DROPIN_PATH = os.path.join(DROPIN_DIR, "10-d2vlesslow-mode.conf")
ACCT_SCRIPT = "/usr/local/bin/dnstt-acct.sh"

MODES = {
    "tuning": {
        "sysctl": {
            "net.core.rmem_max": 16777216,
            "net.core.wmem_max": 16777216,
            "net.core.rmem_default": 1048576,
            "net.core.wmem_default": 1048576,
        },
        "kcp_window": "512",
        "notrack": True,
    },
    "ori": {
        "sysctl": {
            "net.core.rmem_max": 4194304,
            "net.core.wmem_max": 4194304,
            "net.core.rmem_default": 212992,
            "net.core.wmem_default": 212992,
        },
        "kcp_window": None,
        "notrack": False,
    },
}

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

LOCK = threading.Lock()
PANEL_START = time.time()


def run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


# ---------- state ----------
def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {}


STATE = load_state()
STATE.setdefault("mode", "tuning")
STATE.setdefault("total_in", 0)
STATE.setdefault("total_out", 0)
STATE.setdefault("last_acct_in", None)
STATE.setdefault("last_acct_out", None)
STATE.setdefault("drop_at_mode_switch", None)
STATE.setdefault("mode_switched_at", None)
STATE.setdefault("switches", [])
_last_save = [0.0]
_session = {"acct_in": None, "acct_out": None, "drop": None,
            "sample_t": None, "sample_in": None, "sample_out": None,
            "rate_in": 0.0, "rate_out": 0.0}


def save_state(force=False):
    now = time.time()
    if not force and now - _last_save[0] < 10:
        return
    _last_save[0] = now
    try:
        tmp = STATE_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(STATE, f)
        os.replace(tmp, STATE_PATH)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("gagal simpan state: %s\n" % e)


# ---------- pembacaan statistik ----------
def read_drop():
    """Udp RcvbufErrors dari /proc/net/snmp, None kalau gagal."""
    try:
        with open("/proc/net/snmp") as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            if line.startswith("Udp:") and "RcvbufErrors" in line:
                keys = line.split()[1:]
                vals = lines[i + 1].split()[1:]
                return int(vals[keys.index("RcvbufErrors")])
    except Exception:  # noqa: BLE001
        pass
    return None


def parse_acct(text, marker):
    """Ambil byte counter dari output iptables -L -n -v -x."""
    for line in text.splitlines():
        if marker in line:
            parts = line.split()
            try:
                return int(parts[1])
            except Exception:  # noqa: BLE001
                return None
    return None


def read_acct():
    """(bytes_in, bytes_out) UDP 53 dari rule accounting, None kalau absen."""
    rc1, out1, _ = run(["iptables", "-w", "5", "-t", "mangle", "-L",
                        "PREROUTING", "-n", "-v", "-x"])
    rc2, out2, _ = run(["iptables", "-w", "5", "-t", "mangle", "-L",
                        "POSTROUTING", "-n", "-v", "-x"])
    if rc1 != 0 or rc2 != 0:
        return None
    bin_ = parse_acct(out1, "dnstt-acct-in")
    bout = parse_acct(out2, "dnstt-acct-out")
    if bin_ is None or bout is None:
        return None
    return bin_, bout


def ensure_acct():
    if os.path.exists(ACCT_SCRIPT):
        run([ACCT_SCRIPT, "start"], timeout=15)


def server_info():
    """Status dnstt-server dari systemd + koneksi TCP established-nya."""
    info = {"active": False, "pid": 0, "uptime_s": None, "tcp_established": None}
    rc, out, _ = run(["systemctl", "show", "dnstt-server", "-p",
                      "ActiveState,MainPID,ActiveEnterTimestampMonotonic"])
    if rc != 0:
        return info
    props = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    info["active"] = props.get("ActiveState") == "active"
    try:
        info["pid"] = int(props.get("MainPID", "0"))
    except ValueError:
        info["pid"] = 0
    try:
        enter_us = int(props.get("ActiveEnterTimestampMonotonic", "0"))
        with open("/proc/uptime") as f:
            up = float(f.read().split()[0])
        if enter_us > 0:
            info["uptime_s"] = max(0, int(up - enter_us / 1e6))
    except Exception:  # noqa: BLE001
        pass
    if info["pid"] > 0:
        rc, out, _ = run(["ss", "-tnp", "state", "established"])
        if rc == 0:
            needle = "pid=%d," % info["pid"]
            info["tcp_established"] = sum(1 for ln in out.splitlines()
                                          if needle in ln)
    info["streams_1m"] = streams_last_minute()
    return info


_streams_cache = {"t": 0.0, "v": None}


def streams_last_minute():
    """Stream tunnel yang diterima server dalam 60 dtk terakhir
    (baris 'accepted' di journal) — indikator klien lagi aktif.
    Di-cache 10 dtk biar journalctl tidak dipanggil tiap poll."""
    now = time.time()
    if now - _streams_cache["t"] < 10:
        return _streams_cache["v"]
    rc, out, _ = run(["journalctl", "-u", "dnstt-server", "--since", "-60s",
                      "--no-pager", "-q"], timeout=8)
    v = None
    if rc == 0:
        v = sum(1 for ln in out.splitlines() if " accepted " in ln)
    _streams_cache["t"] = now
    _streams_cache["v"] = v
    return v


def read_sysctl():
    vals = {}
    for key in MODES["tuning"]["sysctl"]:
        try:
            with open("/proc/sys/" + key.replace(".", "/")) as f:
                vals[key] = int(f.read().strip())
        except Exception:  # noqa: BLE001
            vals[key] = None
    return vals


def collect_stats():
    now = time.time()
    drop = read_drop()
    acct = read_acct()
    if acct is None:
        ensure_acct()
        acct = read_acct()
    with LOCK:
        if _session["drop"] is None and drop is not None:
            _session["drop"] = drop
        sess_in = sess_out = None
        if acct is not None:
            bin_, bout = acct
            if _session["acct_in"] is None:
                _session["acct_in"], _session["acct_out"] = bin_, bout
            sess_in = bin_ - _session["acct_in"] if bin_ >= _session["acct_in"] else bin_
            sess_out = bout - _session["acct_out"] if bout >= _session["acct_out"] else bout
            # akumulasi total persisten (tahan counter reset)
            for key_total, key_last, raw in (
                    ("total_in", "last_acct_in", bin_),
                    ("total_out", "last_acct_out", bout)):
                last = STATE[key_last]
                if last is None:
                    STATE[key_last] = raw
                elif raw >= last:
                    STATE[key_total] += raw - last
                    STATE[key_last] = raw
                else:  # counter reset (reboot/rule dibuat ulang)
                    STATE[key_total] += raw
                    STATE[key_last] = raw
            # kecepatan dari sampel sebelumnya
            if _session["sample_t"] is not None and now > _session["sample_t"]:
                dt = now - _session["sample_t"]
                din = bin_ - _session["sample_in"]
                dout = bout - _session["sample_out"]
                if din >= 0:
                    _session["rate_in"] = din / dt
                if dout >= 0:
                    _session["rate_out"] = dout / dt
            _session["sample_t"] = now
            _session["sample_in"], _session["sample_out"] = bin_, bout
            save_state()
        stats = {
            "mode": STATE["mode"],
            "mode_switched_at": STATE["mode_switched_at"],
            "panel_uptime_s": int(now - PANEL_START),
            "drop_total": drop,
            "drop_since_panel": (drop - _session["drop"]
                                 if drop is not None and _session["drop"] is not None
                                 else None),
            "drop_since_mode": (drop - STATE["drop_at_mode_switch"]
                                if drop is not None
                                and STATE["drop_at_mode_switch"] is not None
                                else None),
            "traffic": {
                "acct_ok": acct is not None,
                "in_total": STATE["total_in"],
                "out_total": STATE["total_out"],
                "in_session": sess_in,
                "out_session": sess_out,
                "rate_in": round(_session["rate_in"], 1),
                "rate_out": round(_session["rate_out"], 1),
            },
            "sysctl": read_sysctl(),
        }
    stats["server"] = server_info()
    return stats


# ---------- switch mode ----------
def apply_mode(mode, from_ip):
    """Terapkan mode + restart server + verifikasi. Return (ok, pesan)."""
    if mode not in MODES:
        return False, "mode tidak dikenal: %s" % mode
    with LOCK:
        old = STATE["mode"]
        if mode == old and os.path.exists(MODE_PATH):
            return True, "sudah di mode %s, tidak ada perubahan" % mode
        cfg = MODES[mode]
        # 1) mode file (dibaca dnstt-notrack.sh saat server start/stop)
        with open(MODE_PATH, "w") as f:
            f.write(mode + "\n")
        # 2) sysctl: tulis file persist + terapkan live
        lines = ["%s = %d" % (k, v) for k, v in sorted(cfg["sysctl"].items())]
        try:
            os.makedirs(os.path.dirname(SYSCTL_CONF), exist_ok=True)
            with open(SYSCTL_CONF, "w") as f:
                f.write("\n".join(lines) + "\n")
        except Exception as e:  # noqa: BLE001
            sys.stderr.write("gagal tulis sysctl conf: %s\n" % e)
        for k, v in cfg["sysctl"].items():
            rc, _, err = run(["sysctl", "-w", "%s=%d" % (k, v)])
            if rc != 0:
                sys.stderr.write("sysctl %s gagal: %s\n" % (k, err.strip()))
        # 3) drop-in systemd buat env KCP window
        try:
            os.makedirs(DROPIN_DIR, exist_ok=True)
            with open(DROPIN_PATH, "w") as f:
                f.write("[Service]\n")
                if cfg["kcp_window"]:
                    f.write("Environment=SLOWDNS_KCP_WINDOW=%s\n" % cfg["kcp_window"])
                else:
                    f.write("Environment=\n")  # reset: tanpa env KCP (default fork)
        except Exception as e:  # noqa: BLE001
            return False, "gagal tulis drop-in systemd: %s" % e
        run(["systemctl", "daemon-reload"], timeout=20)
        # 4) catat state + log SEBELUM restart
        STATE["mode"] = mode
        STATE["drop_at_mode_switch"] = read_drop()
        STATE["mode_switched_at"] = int(time.time())
        STATE["switches"] = (STATE["switches"] + [{
            "ts": int(time.time()), "from": old, "to": mode, "ip": from_ip,
        }])[-20:]
        save_state(force=True)
        sys.stderr.write("MODE SWITCH %s -> %s dari %s\n" % (old, mode, from_ip))
        sys.stderr.flush()
        # 5) restart server (ExecStopPost/Pre mengurus NOTRACK sesuai mode)
        rc, _, err = run(["systemctl", "restart", "dnstt-server"], timeout=30)
        if rc != 0:
            return False, "restart dnstt-server gagal: %s" % err.strip()
        # 6) verifikasi: active + dengar UDP 53
        deadline = time.time() + 15
        while time.time() < deadline:
            rc, out, _ = run(["systemctl", "is-active", "dnstt-server"])
            active = out.strip() == "active"
            rc2, out2, _ = run(["ss", "-lunp"])
            listening = any(":53" in ln and "xray-custom" in ln
                            for ln in out2.splitlines())
            if active and listening:
                ensure_acct()
                return True, "mode %s aktif, server jalan + dengar UDP 53" % mode
            time.sleep(0.5)
        return False, ("mode %s diterapkan tapi server belum terverifikasi "
                       "active/dengar UDP 53 dalam 15 dtk" % mode)


class Handler(BaseHTTPRequestHandler):
    server_version = "dnstt-panel"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # jangan log query (memuat link/UUID)
        path = fmt % args
        sys.stderr.write("%s %s\n" % (self.address_string(), path.split("?")[0]))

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
        elif u.path == "/api/stats":
            self.send_body(200, json.dumps(collect_stats()), "application/json")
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
        u = urlparse(self.path)
        if u.path == "/api/mode":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(min(length, 4096)) if length > 0 else b"{}"
                mode = json.loads(body or b"{}").get("mode", "")
            except Exception:  # noqa: BLE001
                return self.send_body(400, json.dumps(
                    {"ok": False, "pesan": "body JSON tidak valid"}),
                    "application/json")
            ok, pesan = apply_mode(mode, self.client_address[0])
            self.send_body(200 if ok else 500, json.dumps(
                {"ok": ok, "mode": STATE["mode"], "pesan": pesan}),
                "application/json")
        else:
            self.send_body(404, "tidak ditemukan", "text/plain")


def main():
    # pastikan mode file + rule accounting ada sejak panel nyala
    try:
        if not os.path.exists(MODE_PATH):
            with open(MODE_PATH, "w") as f:
                f.write(STATE["mode"] + "\n")
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("gagal tulis mode file: %s\n" % e)
    ensure_acct()
    srv = ThreadingHTTPServer(("0.0.0.0", PANEL_PORT), Handler)
    print("dnstt-panel dengar di port %d (domain %s, mode %s)"
          % (PANEL_PORT, DOMAIN, STATE["mode"]), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
