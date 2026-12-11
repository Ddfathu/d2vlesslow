# DNSTT Panel + Server

Server DNSTT sendiri (VLESS over DNSTT, core fork `xray-custom`, 40 QType)
plus panel web buat generator config yang tinggal dipasang ke APK kamu.

## Isi paket

| File | Fungsi |
|---|---|
| `xray-custom` | Binary server DNSTT (fork core, linux/amd64) |
| `install.sh` | Installer: server + panel + service systemd |
| `server-config.template.json` | Template config server (placeholder domain/UUID) |
| `panel-config.template.json` | Template config panel |
| `panel/` | Panel web (Python stdlib + segno vendored buat QR) |
| `dnstt-server.service` / `dnstt-panel.service` | Unit systemd |
| `dnstt-notrack.sh` | Bypass conntrack UDP 53 (anti tabel penuh) |

## Instalasi

Butuh VPS Ubuntu/Debian + domain yang zona DNS-nya kamu pegang.

```bash
unzip dnstt-panel.zip && cd dnstt-panel
sudo DOMAIN=slow.contoh.com ./install.sh
```

Installer akan:

1. Memasang binary ke `/usr/local/bin/xray-custom`
2. Membuat config server di `/usr/local/etc/dnstt-server/config.json`
   (UUID dibuatkan acak kalau tidak diisi lewat `UUID=...`)
3. Memasang panel di `/opt/dnstt-panel/` (config `chmod 600`)
4. **Membebaskan UDP 53 otomatis**: kalau port itu lagi dipakai
   layanan DNS lain, installer mematikannya sebelum server jalan —
   stub listener `systemd-resolved` dimatikan (drop-in
   `DNSStubListener=no`, `/etc/resolv.conf` diarahkan ulang biar
   resolusi sistem tetap jalan), `dnsmasq`/`bind9`/`named`/`slowdns`
   lama di-stop + disable, dan proses lain yang masih memegang
   UDP 53 dimatikan paksa sesudah peringatan jelas di output.
   **TCP 53 tidak disentuh** — dropbear/SSH di TCP 53 tetap hidup,
   DNSTT hanya butuh UDP-nya.
5. **Menaikkan buffer UDP kernel** (`net.core.rmem_max`/`wmem_max`
   ke 16 MiB, `rmem_default`/`wmem_default` ke 1 MiB) lewat
   `/etc/sysctl.d/99-d2vlesslow-udp.conf`, biar datagram DNSTT yang
   datang beruntun tidak dibuang kernel (`RcvbufErrors`) — hanya
   menaikkan, nilai yang sudah lebih tinggi tidak diturunkan, dan
   kalau `sysctl` tidak ada installer cukup memberi peringatan lalu
   lanjut.
6. Menyalakan service `dnstt-server` (UDP 53) dan `dnstt-panel`
   (TCP 2053, bisa diganti lewat `PANEL_PORT=...`)
7. Menampilkan URL panel + UUID server

## Delegasi DNS (wajib)

Server DNSTT dijangkau lewat resolver operator yang merekursi ke
domain tunnel kamu. Di zona domain induk (mis. `contoh.com`) buat:

```
A   ns1   ->  <IP VPS>          (DNS only, JANGAN proxied/awan oranye)
NS  slow  ->  ns1.contoh.com
```

Sesuaikan nama subdomain-nya dengan `DOMAIN` yang kamu pakai
(`slow.contoh.com` → record NS bernama `slow`).

Kenapa wajib: banyak operator memblokir/mengintersep UDP 53 langsung
ke IP sembarang, jadi client harus bertanya ke resolver operator dulu,
lalu resolver itu yang merekursi ke server kamu lewat delegasi NS ini.

Juga pastikan firewall/security group membuka **UDP 53** dan
**TCP 2053** (port panel).

## Pakai panel

Buka `http://<IP VPS>:2053/` — panel terbuka, tanpa login.
Pilih QType (40 pilihan; SPF/TXT/NULL/DNSKEY kapasitasnya paling
besar, tipe eksotis kadang lolos saringan operator), resolver
(DNS Operator disarankan), dan nama config. Panel menghasilkan:

- **Link `vless://...type=dnstt...`** — impor ke aplikasi kamu
- **QR code** dari link yang sama — scan dari aplikasi
- **Config JSON Xray** — buat client fork core (SOCKS 127.0.0.1:10808)

Panel sengaja terbuka tanpa password (biar tidak repot lupa).
Konsekuensinya: siapa pun yang tahu URL panel bisa membuat config
dan memakai server kamu — jangan sebarkan URL-nya sembarangan.

## Cek status

```bash
systemctl status dnstt-server dnstt-panel
journalctl -u dnstt-server -f
```

## Catatan

- Panel jalan di HTTP biasa. Kalau mau HTTPS, taruh di belakang
  reverse proxy / Cloudflare Tunnel.
- Binary `xray-custom` adalah core fork (bukan Xray resmi) —
  itu yang mendukung transport DNSTT 40 QType.
- QR digenerate pakai [segno](https://github.com/heuer/segno)
  (BSD-3, vendored di `panel/segno/`).
