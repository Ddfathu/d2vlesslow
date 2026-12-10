#!/bin/bash
# ============================================================
# DNSTT Panel + Server — installer
# Server DNSTT (fork xray-custom, VLESS over DNSTT, 40 QType)
# + Panel web generator config (Python stdlib, port 2053).
#
# Cara pakai (sebagai root di Ubuntu/Debian):
#   DOMAIN=slow.contoh.com ./install.sh
# Variabel opsional:
#   UUID=...            (kosong = dibuatkan acak)
#   PANEL_PORT=2053
# ============================================================
set -euo pipefail
cd "$(dirname "$0")"

if [ "$(id -u)" != "0" ]; then echo "Jalankan sebagai root (sudo ./install.sh)"; exit 1; fi

DOMAIN="${DOMAIN:-}"
if [ -z "$DOMAIN" ]; then
  read -rp "Domain tunnel (NS), contoh slow.contoh.com: " DOMAIN
fi
[ -n "$DOMAIN" ] || { echo "DOMAIN wajib diisi"; exit 1; }
PANEL_PORT="${PANEL_PORT:-2053}"
UUID="${UUID:-$(cat /proc/sys/kernel/random/uuid)}"

echo "== Cek dependensi =="
need=()
command -v python3  >/dev/null || need+=(python3)
command -v iptables >/dev/null || need+=(iptables)
command -v ip       >/dev/null || need+=(iproute2)
if [ ${#need[@]} -gt 0 ]; then
  apt-get update -qq && apt-get install -y -qq "${need[@]}"
fi

echo "== Pasang binary server =="
install -m 0755 xray-custom /usr/local/bin/xray-custom
install -m 0755 dnstt-notrack.sh /usr/local/bin/dnstt-notrack.sh

echo "== Config server DNSTT =="
mkdir -p /usr/local/etc/dnstt-server
if [ -f /usr/local/etc/dnstt-server/config.json ]; then
  cp /usr/local/etc/dnstt-server/config.json \
     "/usr/local/etc/dnstt-server/config.json.bak-$(date +%Y%m%d-%H%M%S)"
  echo "(config lama di-backup)"
fi
sed -e "s/__DOMAIN__/$DOMAIN/g" -e "s/__UUID__/$UUID/g" \
  server-config.template.json > /usr/local/etc/dnstt-server/config.json

echo "== Pasang panel =="
mkdir -p /opt/dnstt-panel
cp -r panel/panel.py panel/ui.html panel/segno /opt/dnstt-panel/
sed -e "s/__DOMAIN__/$DOMAIN/g" -e "s/__UUID__/$UUID/g" \
    -e "s/__PANEL_PORT__/$PANEL_PORT/g" \
  panel-config.template.json > /opt/dnstt-panel/config.json
chmod 600 /opt/dnstt-panel/config.json

echo "== Service systemd =="
install -m 0644 dnstt-server.service /etc/systemd/system/dnstt-server.service
sed "s/__PANEL_PORT__/$PANEL_PORT/g" dnstt-panel.service \
  > /etc/systemd/system/dnstt-panel.service
systemctl daemon-reload
systemctl enable --now dnstt-server dnstt-panel
sleep 2
systemctl --no-pager --lines=0 status dnstt-server dnstt-panel | grep -E "●|Active:"

IP="$(curl -s --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')"
cat <<EOF

============================================================
BERES. Info server kamu:

  Panel     : http://$IP:$PANEL_PORT/
  Domain    : $DOMAIN
  UUID      : $UUID

JANGAN LUPA delegasi DNS di zona domain induk kamu:
  A   ns1   ->  $IP        (DNS only / awan abu-abu)
  NS  ${DOMAIN%%.*}  ->  ns1.<domain-induk>

Tanpa delegasi itu, query dari resolver operator tidak akan
sampai ke server ini. Buka port UDP 53 + TCP $PANEL_PORT di
firewall/security group kalau belum terbuka.
============================================================
EOF
