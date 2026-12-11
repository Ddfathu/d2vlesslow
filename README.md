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
| `dnstt-notrack.sh` | Bypass conntrack UDP 53 (anti tabel penuh, Mode Tuning) |
| `dnstt-acct.sh` | Rule counter trafik UDP 53 buat monitoring panel |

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
6. Memasang rule accounting trafik UDP 53 (counter iptables buat
   statistik pemakaian di panel; tidak mengganggu NOTRACK)
7. Menyalakan service `dnstt-server` (UDP 53) dan `dnstt-panel`
   (TCP 2053, bisa diganti lewat `PANEL_PORT=...`), mode awal
   **Mode Tuning**
8. Menampilkan URL panel + UUID server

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

## Monitoring + Mode Ori/Tuning + Pengaturan Speed

Di bagian atas panel ada **Monitoring Server** (update otomatis
tiap 4 detik) buat mantau dari jauh:

- Status + uptime server, koneksi TCP aktif (perkiraan: socket TCP
  server ke internet alias stream tunnel; jumlah HP tidak bisa
  diketahui pasti karena query datang lewat resolver operator)
- Pemakaian tunnel: download ke HP, upload dari HP, total
  (MB/GB), dan kecepatan sekarang — dihitung dari counter
  iptables UDP 53, totalnya diakumulasi di
  `/opt/dnstt-panel/state.json` biar tahan restart
- Paket kebuang kernel (`RcvbufErrors`): total, nambah sejak
  panel nyala, dan nambah sejak ganti mode — kalau angkanya
  berhenti nambah, buffer-nya sudah cukup

Dua tombol mode di bawahnya:

- **Mode Tuning** (bawaan): buffer UDP kernel besar
  (rmem/wmem max 16 MiB, default 1 MiB), `SLOWDNS_KCP_WINDOW=512`,
  NOTRACK UDP 53 — anti paket kebuang.
- **Mode Ori**: setelan sebelum tuning (max 4 MiB, default
  212992), tanpa env KCP window, tanpa NOTRACK.

Ganti mode menerapkan sysctl + drop-in systemd lalu me-restart
`dnstt-server` sebentar (koneksi HP putus sesaat, nyambung lagi
sendiri) dan memverifikasi server dengar UDP 53 lagi. Mode
terpilih disimpan dan bertahan sesudah reboot.

Di bawahnya ada **Pengaturan Speed**: semua setelan server yang
bisa bikin kenceng/lemot, buat diutak-atik sendiri cari yang
paling pas. Yang angka pakai angka/slider, yang hidup/mati pakai
tombol:

| Pengaturan | Pilihan | Catatan |
|---|---|---|
| KCP Window | Default fork / 128–512 (langkah 32) | Satu-satunya knob di dalam core DNSTT. Besar = data meluncur banyak tapi antrian panjang; kecil = responsif |
| Buffer UDP Max | 1–32 MiB | `rmem/wmem_max`. Kecil = paket kebuang pas burst; besar = antrian/delay |
| Buffer UDP Default | 208 KiB–2 MiB | `rmem/wmem_default`, langsung kepakai socket server |
| NOTRACK UDP 53 | HIDUP/MATI | Bypass conntrack kernel |
| Log Server | warning / none | None hemat CPU log, tapi stream monitoring jadi 0 |
| Antrian Terima Kernel | 1000–30000 | `netdev_max_backlog` |
| Timeout Conntrack UDP | 30–300 detik | Cuma berpengaruh saat NOTRACK mati |

Kontrol selalu menampilkan nilai yang **benar-benar aktif**.
Pencet **Terapkan** buat memasang: panel menulis sysctl.d +
drop-in systemd + file mode/notrack (+ loglevel config server,
divalidasi `xray run -test` dulu), me-restart `dnstt-server`,
memverifikasi dengar UDP 53, dan rollback ke pengaturan
sebelumnya kalau gagal. Nilai custom bertahan sesudah reboot.
Kalau nilainya tidak cocok preset Ori maupun Tuning, label
modenya **Custom**. Catatan jujur: MTU/interval/pacing/nodelay
tidak ada knob-nya di core fork (sudah dibedah) — di atas itu
semua yang nyata bisa diatur.

Panel jalan sebagai root buat keperluan ini
(sysctl/systemctl/iptables/edit config), dengan
`ProtectSystem=full` + `ReadWritePaths` sempit di unit-nya.
Karena panel terbuka tanpa login, siapa pun yang tahu URL-nya
juga bisa ganti mode/pengaturan — POST-only dan selalu di-log
ke journal `dnstt-panel`.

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
