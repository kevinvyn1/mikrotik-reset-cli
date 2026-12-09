# mikrotik-reset-cli

Rust CLI tool untuk mereset kata sandi user dan konfigurasi lokal pada **MikroTik RouterOS** melalui RouterOS API (`8728`) atau API-SSL (`8729`), serta mengelola profil konfigurasi lokal terenkripsi.

## Fitur
- **API & API-SSL (`--tls`, `--insecure`)**: Mendukung koneksi plaintext (`8728`) maupun TLS (`8729`) termasuk sertifikat self-signed MikroTik.
- **Kompatibel RouterOS v6 & v7**: Mendukung login modern (v6.43+/v7) maupun legacy MD5 challenge login (`< v6.43`).
- **Input Password Aman**: Mendukung `MIKROTIK_PASSWORD`, `MIKROTIK_NEW_PASSWORD`, dan `--password-stdin`.
- **Mode Batch (`--hosts-file`)**: Reset banyak router sekaligus dari daftar IP/host.
- **Dry-Run (`--dry-run`)**: Validasi koneksi, user target, dan script sebelum eksekusi reset.
- **Backup & Export (`.rsc`)**: Simpan backup biner (`--backup-name`) dan export script teks (`--export-rsc`) sebelum reset.
- **Post-Reset Polling (`--wait-online`)**: Menunggu router kembali online setelah reboot.
- **Multi-Profile & Enkripsi Lokal**: Simpan banyak profil (`--profile`) dengan opsi enkripsi (`--encrypt-key`).
- **Audit Log JSONL (`--log-file`)**: Catat setiap aktivitas reset ke file log lokal.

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

### 1. Reset Password via API-SSL + Env Password
```bash
export MIKROTIK_PASSWORD="oldpass"
mikrotik-reset reset-password --host 192.168.88.1 --tls --insecure --user admin --target-user admin --new-password "newpass" --log-file audit.jsonl
```

### 2. Dry-Run Sebelum Reset Konfigurasi
```bash
mikrotik-reset reset-config --host 192.168.88.1 --user admin --dry-run --run-after-reset init.rsc
```

### 3. Reset Konfigurasi + Export `.rsc` + Tunggu Online
```bash
mikrotik-reset reset-config --host 192.168.88.1 --user admin --export-rsc backup.rsc --backup-name pre-reset --wait-online 120 --yes
```

### 4. Batch Multi-Router
```bash
mikrotik-reset reset-password --hosts-file routers.txt --user admin --new-password "newpass" --log-file batch.jsonl
```

### 5. Simpan & Hapus Profil Lokal Terenkripsi
```bash
mikrotik-reset save-local --profile kantor --host 192.168.88.1 --port 8729 --tls --user admin --encrypt-key "my-secret"
mikrotik-reset clear-local
```
