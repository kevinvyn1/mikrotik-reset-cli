<div align="center">

```text
  __  __ _ _              _   _ _      ____                _   
 |  \/  (_) | ___ __ ___ | |_(_) | __ |  _ \ ___  ___  ___| |_ 
 | |\/| | | |/ / '__/ _ \| __| | |/ / | |_) / _ \/ __|/ _ \ __|
 | |  | | |   <| | | (_) | |_| |   <  |  _ <  __/\__ \  __/ |_ 
 |_|  |_|_|_|\_\_|  \___/ \__|_|_|\_\ |_| \_\___||___/\___|\__|
```

# mikrotik-reset-cli

**Fast, lightweight Rust CLI & Interactive UI for MikroTik RouterOS password & local configuration management.**

![Rust](https://img.shields.io/badge/Rust-2021-orange?logo=rust)
![License](https://img.shields.io/badge/License-MIT-blue)
![RouterOS](https://img.shields.io/badge/RouterOS-v6%20%7C%20v7-red)

</div>

---

## Introduce

`mikrotik-reset-cli` adalah tool berbasis **Rust** untuk mereset kata sandi user, mereset konfigurasi **MikroTik RouterOS** via RouterOS API (`8728`) maupun API-SSL (`8729`), serta mengelola profil konfigurasi lokal terenkripsi. Dilengkapi **Menu UI Interaktif** agar langsung bisa dieksekusi tanpa ribet, dan **CLI 1-baris** untuk automasi & batch multi-router.

---

## Installing

### 1. Install Rust & Cargo
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```
Pastikan sudah terpasang:
```bash
rustc --version
cargo --version
```

### 2. Clone & Install
```bash
git clone https://github.com/kevinvyn1/mikrotik-reset-cli.git
cd mikrotik-reset-cli
cargo install --path .
```

### 3. Jalankan
```bash
mikrotik-reset
```

---

## Features

| Fitur | Deskripsi |
| --- | --- |
| **Interactive Menu UI** | Jalankan `mikrotik-reset` tanpa argumen untuk mode menu cepat dengan nilai default. |
| **Scan Semua MikroTik Lokal** | Cari semua MikroTik di jaringan lokal (MNDP + `/ip/neighbor` + scan port API subnet lokal), termasuk yang tidak muncul di Winbox (`scan`). |
| **Reset All (Auto-Discovery + 2x Confirm)** | Deteksi semua jaringan MikroTik lokal (MNDP UDP `5678` + `/ip/neighbor` + scan subnet lokal) lalu reset semuanya dengan konfirmasi 2x (`[y/N]` + ketik `RESET`). |
| **API & API-SSL (TLS)** | Mendukung port `8728` (plaintext) dan `8729` (`--tls --insecure` untuk sertifikat self-signed). |
| **RouterOS v6 & v7** | Mendukung login modern (v6.43+/v7) dan legacy MD5 challenge (`< v6.43`). |
| **Batch Multi-Router** | Eksekusi massal ke banyak router sekaligus lewat `--hosts-file`. |
| **Dry-Run Mode** | Validasi koneksi, target user, dan script `--run-after-reset` sebelum eksekusi (`--dry-run`). |
| **Backup & Export `.rsc`** | Simpan backup biner (`--backup-name`) dan export script teks (`--export-rsc`) sebelum reset. |
| **Post-Reset Polling** | Pantau router hingga kembali online setelah reboot (`--wait-online`). |
| **Multi-Profile Terenkripsi** | Simpan banyak profil lokal (`--profile`) dengan enkripsi (`--encrypt-key`). |
| **Audit Log JSONL** | Catat setiap aktivitas reset ke file log (`--log-file`). |
| **CI/CD & Auto-Release** | GitHub Actions otomatis untuk `cargo test` dan build binary release lintas OS. |

### Contoh Penggunaan Cepat
```bash
# 1. Menu UI Interaktif
mikrotik-reset

# 2. Scan Semua MikroTik Lokal (termasuk yang tidak muncul di Winbox)
mikrotik-reset scan --host 192.168.88.1 --user admin

# 2. Reset Password User
mikrotik-reset reset-password --host 192.168.88.1 --user admin --new-password passbaru

# 3. Reset Konfigurasi + Export .rsc + Tunggu Online
mikrotik-reset reset-config --host 192.168.88.1 --user admin --export-rsc backup.rsc --wait-online 120 --yes

# 4. Reset All (auto-scan semua MikroTik lokal terhubung, dengan konfirmasi 2x)
mikrotik-reset reset-all --host 192.168.88.1 --user admin --new-password passbaru --log-file audit.jsonl

# 5. Simpan Profil Lokal Terenkripsi
mikrotik-reset save-local --profile kantor --host 192.168.88.1 --port 8729 --tls --user admin --encrypt-key mysecret
```

---

## Developer

- **GitHub**: [@kevinvyn1](https://github.com/kevinvyn1)
- **Repository**: [mikrotik-reset-cli](https://github.com/kevinvyn1/mikrotik-reset-cli)
- **License**: MIT
