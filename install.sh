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
install -m 0755 dnstt-acct.sh /usr/local/bin/dnstt-acct.sh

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
# Mode awal: Tuning (buffer besar + KCP window 512 + NOTRACK).
# Panel bisa menggantinya (Mode Ori / Custom) dari Pengaturan
# Speed di UI; file notrack yang dibaca dnstt-notrack.sh,
# drop-in di bawah yang mengatur env KCP window.
echo tuning > /opt/dnstt-panel/mode
echo on > /opt/dnstt-panel/notrack
mkdir -p /etc/systemd/system/dnstt-server.service.d
printf '[Service]\nEnvironment=SLOWDNS_KCP_WINDOW=512\n' \
  > /etc/systemd/system/dnstt-server.service.d/10-d2vlesslow-mode.conf

echo "== Bebaskan UDP 53 =="
# Server DNSTT wajib pegang UDP 53. Kalau sudah ada layanan DNS lain
# yang memakainya (systemd-resolved stub, dnsmasq, bind9/named,
# slowdns lama, atau proses lain), matikan otomatis di sini.
# TCP 53 TIDAK disentuh — dropbear/SSH di TCP 53 tetap hidup,
# DNSTT hanya butuh UDP-nya.
# === BEGIN bebas-udp53 ===
D2VLESSLOW_ROOT="${D2VLESSLOW_ROOT:-}"   # prefix path, buat pengujian
STOPPED53=()

udp53_listeners() {
  # Cetak "PID nama" per proses yang mendengarkan UDP 53.
  # Kosong = port bebas. Hanya UDP yang dilihat, TCP diabaikan.
  if command -v ss >/dev/null 2>&1; then
    { ss -lunpH 2>/dev/null || ss -lunp 2>/dev/null || true; } | awk '
      $4 ~ /:53$/ {
        if (match($0, /users:\(\("[^"]+",pid=[0-9]+/)) {
          s = substr($0, RSTART, RLENGTH)
          sub(/users:\(\("/, "", s); sub(/",pid=/, " ", s)
          split(s, a, " "); print a[2], a[1]
        } else { print 0, "?" }
      }' | sort -u
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lunp 2>/dev/null | awk '
      $4 ~ /:53$/ { split($NF, a, "/"); print a[1], a[2] }' | sort -u
  fi
}

bebaskan_udp53() {
  local listeners pid name svc resolv
  listeners="$(udp53_listeners)"
  if [ -z "$listeners" ]; then
    echo "UDP 53 bebas."
    return 0
  fi
  echo "UDP 53 lagi dipakai:"
  while read -r pid name; do echo "  - $name (PID $pid)"; done <<< "$listeners"

  # Server kita sendiri dari instalasi sebelumnya: stop dulu,
  # nanti dinyalakan lagi di bawah dengan config baru.
  if grep -qw xray-custom <<< "$listeners"; then
    systemctl stop dnstt-server 2>/dev/null || true
    echo "dnstt-server lama dihentikan sementara (dinyalakan lagi di bawah)."
  fi

  # systemd-resolved: matikan stub listener-nya saja, layanannya
  # tetap jalan buat resolusi DNS sistem.
  if grep -qw systemd-resolve <<< "$listeners"; then
    mkdir -p "$D2VLESSLOW_ROOT/etc/systemd/resolved.conf.d"
    printf '[Resolve]\nDNSStubListener=no\n' \
      > "$D2VLESSLOW_ROOT/etc/systemd/resolved.conf.d/d2vlesslow.conf"
    systemctl restart systemd-resolved 2>/dev/null || true
    # /etc/resolv.conf jangan sampai menunjuk stub 127.0.0.53 yang
    # sudah mati — arahkan ke resolv.conf asli dari resolved.
    resolv="$D2VLESSLOW_ROOT/etc/resolv.conf"
    if [ -L "$resolv" ]; then
      case "$(readlink "$resolv")" in
        *stub-resolv.conf)
          ln -sf /run/systemd/resolve/resolv.conf "$resolv" ;;
      esac
    elif [ -f "$resolv" ] && grep -q '127\.0\.0\.53' "$resolv"; then
      if [ -e "$D2VLESSLOW_ROOT/run/systemd/resolve/resolv.conf" ]; then
        ln -sf /run/systemd/resolve/resolv.conf "$resolv"
      else
        printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$resolv"
        echo "resolv.conf diarahkan ke DNS publik (1.1.1.1/8.8.8.8)."
      fi
    fi
    STOPPED53+=("systemd-resolved (stub listener dimatikan)")
  fi

  # Layanan DNS dikenal lainnya: stop + disable biar tidak
  # bangun lagi sesudah reboot.
  for svc in dnsmasq slowdns; do
    if grep -qw "$svc" <<< "$listeners"; then
      systemctl stop "$svc" 2>/dev/null || true
      systemctl disable "$svc" 2>/dev/null || true
      STOPPED53+=("$svc (stop + disable)")
    fi
  done
  if grep -qw named <<< "$listeners"; then
    systemctl stop bind9 2>/dev/null || systemctl stop named 2>/dev/null || true
    systemctl disable bind9 2>/dev/null || systemctl disable named 2>/dev/null || true
    STOPPED53+=("bind9/named (stop + disable)")
  fi

  # Masih ada yang pegang? Proses tidak dikenal: beri peringatan
  # jelas, lalu matikan (sesuai permintaan: otomatis).
  listeners="$(udp53_listeners)"
  if [ -n "$listeners" ]; then
    while read -r pid name; do
      [ "$pid" != "0" ] && [ -n "$pid" ] || continue
      echo "PERINGATAN: UDP 53 masih dipegang proses '$name' (PID $pid) yang tidak dikenal — dimatikan otomatis."
      kill "$pid" 2>/dev/null || true
      STOPPED53+=("$name PID $pid (dimatikan paksa)")
    done <<< "$listeners"
    sleep 1
    listeners="$(udp53_listeners)"
    if [ -n "$listeners" ]; then
      while read -r pid name; do
        [ "$pid" != "0" ] && [ -n "$pid" ] || continue
        kill -9 "$pid" 2>/dev/null || true
      done <<< "$listeners"
      sleep 1
    fi
  fi

  listeners="$(udp53_listeners)"
  if [ -n "$listeners" ]; then
    echo "GAGAL membebaskan UDP 53, masih dipakai: $listeners"
    echo "Matikan manual proses di atas, lalu jalankan installer lagi."
    exit 1
  fi
  echo "UDP 53 sekarang bebas."
  if [ "${#STOPPED53[@]}" -gt 0 ]; then
    echo "Yang dimatikan installer:"
    printf '  - %s\n' "${STOPPED53[@]}"
  fi
}
bebaskan_udp53
# === END bebas-udp53 ===

echo "== Tuning buffer UDP =="
# Buffer UDP bawaan kernel sering kekecilan buat DNSTT: datagram
# yang datang beruntun dari resolver operator bisa dibuang kernel
# (RcvbufErrors) sebelum sempat dibaca server. Naikkan batas +
# default-nya SEBELUM dnstt-server jalan, biar socket server
# langsung kebagian buffer besar sejak start pertama.
# Hanya menaikkan: nilai yang sudah lebih tinggi tidak diturunkan.
# === BEGIN tuning-buffer-udp ===
tuning_buffer_udp() {
  local conf="${D2VLESSLOW_ROOT:-}/etc/sysctl.d/99-d2vlesslow-udp.conf"
  local pair key target cur final
  local -a lines=()
  if ! command -v sysctl >/dev/null 2>&1; then
    echo "PERINGATAN: sysctl tidak ditemukan — tuning buffer UDP dilewati, instalasi lanjut."
    return 0
  fi
  for pair in \
    "net.core.rmem_max 16777216" \
    "net.core.wmem_max 16777216" \
    "net.core.rmem_default 1048576" \
    "net.core.wmem_default 1048576"
  do
    key="${pair%% *}"; target="${pair##* }"
    cur="$(sysctl -n "$key" 2>/dev/null || true)"
    final="$target"
    if [[ "$cur" =~ ^[0-9]+$ ]] && [ "$cur" -gt "$target" ]; then
      final="$cur"
    fi
    lines+=("$key = $final")
    echo "  $key = $final (sebelumnya: ${cur:-tidak diketahui})"
  done
  if ! mkdir -p "$(dirname "$conf")" 2>/dev/null \
     || ! printf '%s\n' "${lines[@]}" > "$conf" 2>/dev/null; then
    echo "PERINGATAN: gagal menulis $conf — tuning buffer UDP dilewati, instalasi lanjut."
    return 0
  fi
  if sysctl -p "$conf" >/dev/null 2>&1; then
    echo "Buffer UDP dinaikkan + disimpan di $conf (bertahan sesudah reboot)."
  else
    echo "PERINGATAN: sysctl -p $conf gagal — file tetap disimpan buat reboot berikutnya, instalasi lanjut."
  fi
  return 0
}
tuning_buffer_udp
# === END tuning-buffer-udp ===

echo "== Accounting trafik UDP 53 (monitoring panel) =="
# Rule counter mangle buat statistik pemakaian di panel. Idempotent,
# tidak mengganggu NOTRACK, jalan di Mode Ori maupun Tuning.
# (Juga dipasang ulang tiap dnstt-server start lewat ExecStartPre.)
/usr/local/bin/dnstt-acct.sh start || \
  echo "PERINGATAN: gagal pasang rule accounting — monitoring pemakaian mungkin kosong, instalasi lanjut."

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
