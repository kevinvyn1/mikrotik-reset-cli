# mikrotik-reset-cli

Pure Rust (`std`-only, zero external dependencies) CLI tool untuk mereset kata sandi user dan konfigurasi lokal pada **MikroTik RouterOS** melalui RouterOS API (TCP port `8728`), serta mengelola file konfigurasi lokal CLI.

## Fitur
- **Pure Rust (`std` only)**: Tidak membutuhkan crate eksternal; cepat di-compile di mana saja.
- `reset-password`: Mengubah/mereset password user di MikroTik RouterOS (`/user/print` + `/user/set`).
- `reset-config`: Menjalankan `/system/reset-configuration` dengan opsi `--no-defaults`, `--keep-users`, `--skip-backup`, `--backup-name`, dan `--run-after-reset`.
- `reset-all`: Reset password user, reset konfigurasi RouterOS, dan hapus file konfigurasi lokal.
- `save-local` / `clear-local`: Simpan atau hapus file konfigurasi lokal (`mikrotik-reset.local.conf`).

## Cara Install dari Awal

### 1. Install Rust & Cargo
Pastikan `git` dan toolchain Rust (`rustc` & `cargo`) sudah terpasang:
- Unduh dan jalankan installer resmi dari [https://rustup.rs](https://rustup.rs) (atau via terminal Linux/macOS):
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```
- Muat ulang environment shell, lalu pastikan terpasang:
```bash
rustc --version
cargo --version
```

### 2. Clone Repository
```bash
git clone https://github.com/kevinvyn1/mikrotik-reset-cli.git
cd mikrotik-reset-cli
```

### 3. Build & Install
Install langsung ke Cargo bin (`~/.cargo/bin`) agar bisa dipanggil dari mana saja:
```bash
cargo install --path .
```
Atau build manual saja:
```bash
cargo build --release
```
Binary hasil build manual berada di `target/release/mikrotik-reset`.

### 4. Verifikasi
```bash
mikrotik-reset --help
```

## Contoh Penggunaan

### 1. Reset Password User MikroTik
```bash
mikrotik-reset reset-password --host 192.168.88.1 --user admin --password oldpass --target-user admin --new-password newpass
```

### 2. Reset Konfigurasi MikroTik
```bash
mikrotik-reset reset-config --host 192.168.88.1 --user admin --password currentpass --keep-users --backup-name pre-reset --yes
```

### 3. Reset Semua (Password + Config MikroTik + Config Lokal)
```bash
mikrotik-reset reset-all --host 192.168.88.1 --user admin --password currentpass --new-password newpass --keep-users --yes
```

### 4. Kelola Konfigurasi Lokal CLI
```bash
mikrotik-reset save-local --host 192.168.88.1 --port 8728 --user admin
mikrotik-reset clear-local
```

## Catatan
- Pastikan service `api` aktif di MikroTik (`/ip service enable api`, default port `8728`).
- Mendukung RouterOS v6.43+ dan v7.x (login API modern tanpa legacy MD5 challenge).
