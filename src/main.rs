mod local_config;
mod routeros_api;

use local_config::{
    default_config_path, load_local_config, reset_local_config, save_local_config, LocalConfig,
};
use routeros_api::RouterOsClient;
use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process;

fn print_help() {
    println!(
        "\
mikrotik-reset - Pure Rust CLI untuk reset kata sandi & konfigurasi lokal MikroTik RouterOS

USAGE:
  mikrotik-reset <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
  reset-password   Reset password user di MikroTik RouterOS via API
  reset-config     Reset konfigurasi RouterOS (/system/reset-configuration)
  reset-all        Reset password user + reset konfigurasi RouterOS + hapus config lokal
  save-local       Simpan host/port/user ke file konfigurasi lokal
  clear-local      Hapus file konfigurasi lokal

COMMON OPTIONS:
  --host <IP/HOST>         Alamat IP/hostname MikroTik (default dari config lokal / 192.168.88.1)
  --port <PORT>            Port RouterOS API (default: 8728)
  --user <USERNAME>        Username login API (default: admin)
  --password <PASSWORD>    Password login API saat ini (default: kosong)
  --timeout <SECS>         Timeout koneksi TCP dalam detik (default: 10)
  --config <PATH>          Path file konfigurasi lokal (default: mikrotik-reset.local.conf)
  -h, --help               Tampilkan bantuan ini

RESET-PASSWORD OPTIONS:
  --target-user <USER>     User MikroTik yang passwordnya akan di-reset (default: sama dengan --user)
  --new-password <PASS>    Password baru (wajib untuk reset-password / reset-all)

RESET-CONFIG OPTIONS:
  --no-defaults            Reset tanpa konfigurasi default MikroTik
  --keep-users             Pertahankan daftar user & password saat reset konfigurasi
  --skip-backup            Lewati backup otomatis oleh RouterOS saat reset
  --backup-name <NAME>     Simpan backup (/system/backup/save) sebelum reset
  --run-after-reset <FILE> Script .rsc yang dijalankan setelah reset
  --yes                    Konfirmasi langsung tanpa prompt interaktif
"
    );
}

struct CliArgs {
    subcommand: String,
    host: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    password: String,
    timeout: u64,
    config_path: PathBuf,
    target_user: Option<String>,
    new_password: Option<String>,
    no_defaults: bool,
    keep_users: bool,
    skip_backup: bool,
    backup_name: Option<String>,
    run_after_reset: Option<String>,
    yes: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = env::args().skip(1);
    let subcommand = match args.next() {
        Some(cmd) if cmd == "-h" || cmd == "--help" => {
            print_help();
            process::exit(0);
        }
        Some(cmd) => cmd,
        None => {
            print_help();
            process::exit(1);
        }
    };

    let mut parsed = CliArgs {
        subcommand,
        host: None,
        port: None,
        user: None,
        password: String::new(),
        timeout: 10,
        config_path: default_config_path(),
        target_user: None,
        new_password: None,
        no_defaults: false,
        keep_users: false,
        skip_backup: false,
        backup_name: None,
        run_after_reset: None,
        yes: false,
    };

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "-h" | "--help" => {
                print_help();
                process::exit(0);
            }
            "--host" => parsed.host = Some(next_val(&mut args, "--host")?),
            "--port" => {
                let raw = next_val(&mut args, "--port")?;
                let port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Port tidak valid: {raw}"))?;
                parsed.port = Some(port);
            }
            "--user" => parsed.user = Some(next_val(&mut args, "--user")?),
            "--password" => parsed.password = next_val(&mut args, "--password")?,
            "--timeout" => {
                let raw = next_val(&mut args, "--timeout")?;
                parsed.timeout = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Timeout tidak valid: {raw}"))?;
            }
            "--config" => parsed.config_path = PathBuf::from(next_val(&mut args, "--config")?),
            "--target-user" => parsed.target_user = Some(next_val(&mut args, "--target-user")?),
            "--new-password" => parsed.new_password = Some(next_val(&mut args, "--new-password")?),
            "--no-defaults" => parsed.no_defaults = true,
            "--keep-users" => parsed.keep_users = true,
            "--skip-backup" => parsed.skip_backup = true,
            "--backup-name" => parsed.backup_name = Some(next_val(&mut args, "--backup-name")?),
            "--run-after-reset" => {
                parsed.run_after_reset = Some(next_val(&mut args, "--run-after-reset")?)
            }
            "--yes" => parsed.yes = true,
            other => return Err(format!("Opsi tidak dikenal: {other}")),
        }
    }

    Ok(parsed)
}

fn next_val(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("Nilai untuk {flag} tidak diberikan"))
}

fn confirm_action(prompt: &str, auto_yes: bool) -> bool {
    if auto_yes {
        return true;
    }
    print!("{prompt} [y/N]: ");
    let _ = io::stdout().flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return false;
    }
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn run() -> Result<(), String> {
    let cli = parse_args()?;
    let local_cfg = load_local_config(&cli.config_path)
        .map_err(|e| format!("Gagal membaca config lokal: {e}"))?;

    let host = cli
        .host
        .clone()
        .or(local_cfg.host)
        .unwrap_or_else(|| "192.168.88.1".to_string());
    let port = cli.port.or(local_cfg.port).unwrap_or(8728);
    let user = cli
        .user
        .clone()
        .or(local_cfg.user)
        .unwrap_or_else(|| "admin".to_string());

    match cli.subcommand.as_str() {
        "save-local" => {
            let cfg = LocalConfig {
                host: Some(host.clone()),
                port: Some(port),
                user: Some(user.clone()),
            };
            save_local_config(&cli.config_path, &cfg)
                .map_err(|e| format!("Gagal menyimpan config lokal: {e}"))?;
            println!(
                "Konfigurasi lokal disimpan ke {} (host={host}, port={port}, user={user})",
                cli.config_path.display()
            );
            Ok(())
        }
        "clear-local" => {
            let removed = reset_local_config(&cli.config_path)
                .map_err(|e| format!("Gagal menghapus config lokal: {e}"))?;
            if removed {
                println!("Konfigurasi lokal {} berhasil dihapus.", cli.config_path.display());
            } else {
                println!("File konfigurasi lokal {} tidak ditemukan.", cli.config_path.display());
            }
            Ok(())
        }
        "reset-password" => {
            let new_pass = cli
                .new_password
                .as_deref()
                .ok_or_else(|| "--new-password wajib diisi untuk reset-password".to_string())?;
            let target_user = cli.target_user.as_deref().unwrap_or(&user);

            let mut client = connect_and_login(&host, port, &user, &cli.password, cli.timeout)?;
            client.reset_user_password(target_user, new_pass)?;
            println!("Password untuk user '{target_user}' di {host} berhasil di-reset.");
            Ok(())
        }
        "reset-config" => {
            if !confirm_action(
                &format!("PERINGATAN: Ini akan mereset konfigurasi MikroTik {host} dan me-reboot router. Lanjutkan?"),
                cli.yes,
            ) {
                println!("Dibatalkan.");
                return Ok(());
            }

            let mut client = connect_and_login(&host, port, &user, &cli.password, cli.timeout)?;
            if let Some(backup_name) = cli.backup_name.as_deref() {
                client.save_backup(backup_name)?;
                println!("Backup '{backup_name}' berhasil dibuat sebelum reset.");
            }
            client.reset_configuration(
                cli.no_defaults,
                cli.keep_users,
                cli.skip_backup,
                cli.run_after_reset.as_deref(),
            )?;
            println!("Perintah /system/reset-configuration terkirim ke {host}. Router sedang reboot.");
            Ok(())
        }
        "reset-all" => {
            let new_pass = cli
                .new_password
                .as_deref()
                .ok_or_else(|| "--new-password wajib diisi untuk reset-all".to_string())?;
            let target_user = cli.target_user.as_deref().unwrap_or(&user);

            if !confirm_action(
                &format!("PERINGATAN: Ini akan mereset password '{target_user}', mereset konfigurasi MikroTik {host}, dan menghapus config lokal. Lanjutkan?"),
                cli.yes,
            ) {
                println!("Dibatalkan.");
                return Ok(());
            }

            let mut client = connect_and_login(&host, port, &user, &cli.password, cli.timeout)?;
            if let Some(backup_name) = cli.backup_name.as_deref() {
                client.save_backup(backup_name)?;
                println!("Backup '{backup_name}' berhasil dibuat sebelum reset.");
            }
            client.reset_user_password(target_user, new_pass)?;
            println!("Password user '{target_user}' berhasil di-reset.");

            client.reset_configuration(
                cli.no_defaults,
                cli.keep_users,
                cli.skip_backup,
                cli.run_after_reset.as_deref(),
            )?;
            println!("Perintah /system/reset-configuration terkirim ke {host}.");

            if reset_local_config(&cli.config_path)
                .map_err(|e| format!("Gagal menghapus config lokal: {e}"))?
            {
                println!("Konfigurasi lokal {} berhasil dihapus.", cli.config_path.display());
            }
            Ok(())
        }
        other => Err(format!("Subcommand tidak dikenal: {other}. Gunakan --help untuk bantuan.")),
    }
}

fn connect_and_login(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    timeout: u64,
) -> Result<RouterOsClient, String> {
    let mut client = RouterOsClient::connect(host, port, timeout)
        .map_err(|e| format!("Gagal terhubung ke {host}:{port}: {e}"))?;
    client.login(user, password)?;
    Ok(client)
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}
