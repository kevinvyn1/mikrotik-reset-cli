# mikrotik-reset-cli

Tool Rust untuk reset password & konfigurasi MikroTik RouterOS secara cepat (ada **Menu UI Interaktif** & **CLI 1-baris**).

## Pakai Cepat (Satset)

### Mode Menu UI (Paling Gampang)
Cukup jalankan tanpa argumen:
```bash
mikrotik-reset
```
Pilih menu `[1-5]`, tekan `Enter` untuk pakai nilai default, langsung jalan.

### Mode CLI 1-Baris
- **Reset password**:
  ```bash
  mikrotik-reset reset-password --host 192.168.88.1 --user admin --new-password passbaru
  ```
- **Reset konfigurasi**:
  ```bash
  mikrotik-reset reset-config --host 192.168.88.1 --user admin --keep-users --yes
  ```
- **Reset semua (password + config + hapus config lokal)**:
  ```bash
  mikrotik-reset reset-all --host 192.168.88.1 --user admin --new-password passbaru --yes
  ```
- **Pakai API-SSL (TLS) + simpan log**:
  ```bash
  mikrotik-reset reset-password --host 192.168.88.1 --tls --insecure --user admin --new-password passbaru --log-file audit.jsonl
  ```

> Jalankan `mikrotik-reset --help` untuk daftar lengkap opsi (`--hosts-file`, `--dry-run`, `--export-rsc`, `--wait-online`, `--profile`, `--encrypt-key`).

## Cara Install dari Awal

1. **Install Rust & Cargo**:
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```
2. **Clone & Install**:
   ```bash
   git clone https://github.com/kevinvyn1/mikrotik-reset-cli.git
   cd mikrotik-reset-cli
   cargo install --path .
   ```
3. **Jalankan**:
   ```bash
   mikrotik-reset
   ```
