#!/bin/bash
# Bypass conntrack untuk UDP 53 (perilaku stock slowdns): query DNSTT
# datang dari resolver mana saja dengan laju tinggi; tanpa NOTRACK,
# tabel conntrack cepat penuh dan paket mulai dibuang.
# Interface + IP utama dideteksi otomatis dari default route.
action="${1:-start}"
marker="dnstt-server"

route="$(ip -o route get 1.1.1.1 2>/dev/null)" || exit 0
iface="$(echo "$route" | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
src="$(echo "$route" | sed -n 's/.* src \([^ ]*\).*/\1/p')"
[ -n "${iface:-}" ] && [ -n "${src:-}" ] || exit 0

rule() {
  local act="$1" chain="$2"; shift 2
  if iptables -w 5 -t raw -C "$chain" "$@" 2>/dev/null; then
    [ "$act" = start ] || iptables -w 5 -t raw -D "$chain" "$@"
  else
    [ "$act" = stop ] || iptables -w 5 -t raw -I "$chain" 1 "$@"
  fi
}
rule "$action" PREROUTING -i "$iface" -d "$src" -p udp --dport 53 \
  -m comment --comment "$marker" -j CT --notrack
rule "$action" OUTPUT -s "$src" -p udp --sport 53 \
  -m comment --comment "$marker" -j CT --notrack
exit 0
