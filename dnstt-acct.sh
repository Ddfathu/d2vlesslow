#!/bin/bash
# Accounting trafik UDP 53 buat monitoring panel: dua rule counter
# di tabel mangle (comment dnstt-acct-in/out). Rule ini TIDAK
# mengganggu NOTRACK (tabel raw) dan tetap jalan di Mode Ori maupun
# Mode Tuning. Target RETURN = cuma menghitung, paket lanjut normal.
#   in  (PREROUTING, dport 53) = query masuk  = upload dari HP
#   out (POSTROUTING, sport 53) = jawaban keluar = download ke HP
# Interface + IP utama dideteksi otomatis dari default route,
# sama seperti dnstt-notrack.sh.
action="${1:-start}"

delete_marker() {
  # Hapus semua rule ber-comment marker di satu chain mangle.
  local chain="$1" marker="$2" line
  iptables -w 5 -t mangle -S "$chain" 2>/dev/null \
    | grep -- "--comment $marker" \
    | while read -r line; do
        # shellcheck disable=SC2086
        eval "iptables -w 5 -t mangle ${line/#-A/-D}" 2>/dev/null || true
      done
}

if [ "$action" = stop ]; then
  delete_marker PREROUTING dnstt-acct-in
  delete_marker POSTROUTING dnstt-acct-out
  exit 0
fi

route="$(ip -o route get 1.1.1.1 2>/dev/null)" || exit 0
iface="$(echo "$route" | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
src="$(echo "$route" | sed -n 's/.* src \([^ ]*\).*/\1/p')"
[ -n "${iface:-}" ] && [ -n "${src:-}" ] || exit 0

rule() {
  local chain="$1"; shift
  iptables -w 5 -t mangle -C "$chain" "$@" 2>/dev/null \
    || iptables -w 5 -t mangle -A "$chain" "$@"
}
rule PREROUTING -i "$iface" -d "$src" -p udp --dport 53 \
  -m comment --comment dnstt-acct-in -j RETURN
rule POSTROUTING -s "$src" -p udp --sport 53 \
  -m comment --comment dnstt-acct-out -j RETURN
exit 0
