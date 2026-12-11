#!/bin/bash
# Bypass conntrack untuk UDP 53 (perilaku stock slowdns): query DNSTT
# datang dari resolver mana saja dengan laju tinggi; tanpa NOTRACK,
# tabel conntrack cepat penuh dan paket mulai dibuang.
# Interface + IP utama dideteksi otomatis dari default route.
#
# Hidup/mati NOTRACK dibaca dari /opt/dnstt-panel/notrack
# (on/off, ditulis panel Pengaturan Speed). Instalasi lama yang
# belum punya file itu: jatuh ke /opt/dnstt-panel/mode
# (ori = mati, selain itu hidup).
action="${1:-start}"
marker="dnstt-server"
notrack="$(cat /opt/dnstt-panel/notrack 2>/dev/null || true)"
if [ -z "$notrack" ]; then
  mode="$(cat /opt/dnstt-panel/mode 2>/dev/null || echo tuning)"
  [ "$mode" = ori ] && notrack=off || notrack=on
fi

delete_marker() {
  # Hapus SEMUA rule ber-comment marker di satu chain raw, termasuk
  # sisa dari interface/IP lama.
  local chain="$1" line
  iptables -w 5 -t raw -S "$chain" 2>/dev/null \
    | grep -- "--comment $marker" \
    | while read -r line; do
        # shellcheck disable=SC2086
        eval "iptables -w 5 -t raw ${line/#-A/-D}" 2>/dev/null || true
      done
}

if [ "$action" = stop ] || [ "$notrack" = off ]; then
  delete_marker PREROUTING
  delete_marker OUTPUT
  exit 0
fi

route="$(ip -o route get 1.1.1.1 2>/dev/null)" || exit 0
iface="$(echo "$route" | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
src="$(echo "$route" | sed -n 's/.* src \([^ ]*\).*/\1/p')"
[ -n "${iface:-}" ] && [ -n "${src:-}" ] || exit 0

rule() {
  local chain="$1"; shift
  if ! iptables -w 5 -t raw -C "$chain" "$@" 2>/dev/null; then
    iptables -w 5 -t raw -I "$chain" 1 "$@"
  fi
}
rule PREROUTING -i "$iface" -d "$src" -p udp --dport 53 \
  -m comment --comment "$marker" -j CT --notrack
rule OUTPUT -s "$src" -p udp --sport 53 \
  -m comment --comment "$marker" -j CT --notrack
exit 0
