<div align="center">

<img src="https://api.iconify.design/fa6-solid/network-wired.svg?color=%23d1d5db" width="56" height="56" alt="mikrotik-reset-cli" />

# mikrotik-reset-cli

**Standalone Rust CLI & UI untuk reset password dan konfigurasi MikroTik RouterOS.**

![Rust](https://img.shields.io/badge/Rust-2021-374151?style=flat-square)
![Release](https://img.shields.io/badge/Download-.EXE-111827?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-4b5563?style=flat-square)

</div>

---

## Introduce

`mikrotik-reset-cli` adalah tool native berbasis **Rust** untuk reset password user, scan semua MikroTik di jaringan lokal (lintas port & switch), serta reset konfigurasi **MikroTik RouterOS** via API (`8728`) dan API-SSL (`8729`). Tersedia dalam bentuk **file `.exe` standalone** siap pakai tanpa perlu install Rust, Git, atau komponen tambahan.

---

## Download & Installing

### Cara 1: Download `.exe` Langsung (Tanpa Install Apapun)
1. Buka halaman **[GitHub Releases](https://github.com/kevinvyn1/mikrotik-reset-cli/releases/latest)**.
2. Download `mikrotik-reset-windows-x86_64.exe` (Windows), `mikrotik-reset-linux-x86_64` (Linux), atau `mikrotik-reset-macos-arm64` (macOS).
3. Jalankan langsung file `.exe` tersebut.

### Cara 2: Build dari Source
```bash
git clone https://github.com/kevinvyn1/mikrotik-reset-cli.git
cd mikrotik-reset-cli
cargo install --path .
```

---

## Features

| Fitur | Keterangan |
| --- | --- |
| **Desktop GUI (`egui`)** | Klik `.exe` atau jalankan `mikrotik-reset` untuk jendela GUI minimalis abu gelap & putih dengan animasi halus, custom dropdown, pulse/toast VFX, dan efek suara taktil (`SFX On/Off`). |
| **Forced Auto-Update** | Cek rilis GitHub terbaru otomatis; jika outdated, tampilkan UI update wajib, download delta chunk (`64 KB` yang berubah saja) via HTTP `Range`, dan restart otomatis. |
| **Quick Setup** | Auto-setup cepat: deteksi port WAN/LAN, pasang DHCP Client, Bridge LAN + DHCP Server dinamis, DNS, NAT Masquerade, dan ping test internet. |
| **Custom Setup** | Atur per-port IP (Statis / Dinamis + DHCP Server), Setup Hotspot, Password, DNS & NAT, Reset Config, dan Profil Lokal. |
| **Scan All** | Cari semua MikroTik lintas port & switch (`8728`/`8729`/`8291`), lalu langsung **Reset All** (2x konfirmasi) atau **Reset Salah Satu**. |
| **API & API-SSL** | Mendukung port `8728` dan `8729` (`--tls --insecure`), serta RouterOS v6 & v7. |
| **Batch & Dry-Run** | Eksekusi massal (`--hosts-file`), simulasi (`--dry-run`), export `.rsc`, dan audit log JSONL. |

### Contoh Cepat
```bash
mikrotik-reset
mikrotik-reset scan --host 192.168.88.1 --user admin
mikrotik-reset reset-password --host 192.168.88.1 --user admin --new-password passbaru
mikrotik-reset reset-all --host 192.168.88.1 --user admin --new-password passbaru
```

---

## Developer

- **GitHub**: [@kevinvyn1](https://github.com/kevinvyn1)
- **Repository**: [mikrotik-reset-cli](https://github.com/kevinvyn1/mikrotik-reset-cli)
- **License**: MIT
