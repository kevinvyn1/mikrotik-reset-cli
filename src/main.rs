mod audit_log;
mod local_config;
mod md5;
mod routeros_api;

use audit_log::write_audit_log;
use local_config::{
    default_config_path, load_local_config, reset_local_config, save_local_config, LocalConfig,
};
use routeros_api::{wait_until_online, RouterOsClient};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process;

fn print_help() {
    println!(
        "\
mikrotik-reset - Rust CLI untuk reset kata sandi & konfigurasi lokal MikroTik RouterOS

USAGE:
  mikrotik-reset <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
  reset-password   Reset password user di MikroTik RouterOS via API
  reset-config     Reset konfigurasi RouterOS (/system/reset-configuration)
  reset-all        Reset password user + reset konfigurasi RouterOS + hapus config lokal
  save-local       Simpan host/port/user/tls ke profil konfigurasi lokal
  clear-local      Hapus file konfigurasi lokal

COMMON OPTIONS:
  --host <IP/HOST>         Alamat IP/hostname MikroTik (default dari config lokal / 192.168.88.1)
  --hosts-file <PATH>      File berisi daftar host/IP (satu per baris) untuk mode batch
  --port <PORT>            Port RouterOS API (default: 8728, atau 8729 jika --tls aktif)
  --tls                    Gunakan API-SSL (TLS)
  --insecure               Terima sertifikat TLS self-signed (umum pada MikroTik)
  --user <USERNAME>        Username login API (default: admin)
  --password <PASSWORD>    Password login API (alternatif aman: MIKROTIK_PASSWORD atau --password-stdin)
  --password-stdin         Baca password login API dari stdin
  --timeout <SECS>         Timeout koneksi TCP dalam detik (default: 10)
  --config <PATH>          Path file konfigurasi lokal (default: mikrotik-reset.local.conf)
  --profile <NAME>         Nama profil di file konfigurasi lokal (default: default)
  --encrypt-key <KEY>      Kunci enkripsi/dekripsi file konfigurasi lokal
  --log-file <PATH>        Simpan audit log JSONL ke file ini
  --dry-run                Simulasi & validasi koneksi/user/script tanpa mengeksekusi reset
  -h, --help               Tampilkan bantuan ini

RESET-PASSWORD OPTIONS:
  --target-user <USER>     User MikroTik yang passwordnya akan di-reset (default: sama dengan --user)
  --new-password <PASS>    Password baru (atau env MIKROTIK_NEW_PASSWORD)

RESET-CONFIG OPTIONS:
  --no-defaults            Reset tanpa konfigurasi default MikroTik
  --keep-users             Pertahankan daftar user & password saat reset konfigurasi
  --skip-backup            Lewati backup otomatis oleh RouterOS saat reset
  --backup-name <NAME>     Simpan backup biner (/system/backup/save) sebelum reset
  --export-rsc <PATH>      Export konfigurasi teks (/export) ke file lokal sebelum reset
  --run-after-reset <FILE> Script .rsc yang dijalankan setelah reset
  --wait-online [SECS]     Tunggu router kembali online setelah reboot (default 120s jika dipakai)
  --yes                    Konfirmasi langsung tanpa prompt interaktif
"
    );
}

struct CliArgs {
    subcommand: String,
    host: Option<String>,
    hosts_file: Option<PathBuf>,
    port: Option<u16>,
    tls: bool,
    insecure: bool,
    user: Option<String>,
    password: Option<String>,
    password_stdin: bool,
    timeout: u64,
    config_path: PathBuf,
    profile: String,
    encrypt_key: Option<String>,
    log_file: Option<PathBuf>,
    dry_run: bool,
    target_user: Option<String>,
    new_password: Option<String>,
    no_defaults: bool,
    keep_users: bool,
    skip_backup: bool,
    backup_name: Option<String>,
    export_rsc: Option<PathBuf>,
    run_after_reset: Option<String>,
    wait_online_secs: Option<u64>,
    yes: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = env::args().skip(1).peekable();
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
        hosts_file: None,
        port: None,
        tls: false,
        insecure: false,
        user: None,
        password: None,
        password_stdin: false,
        timeout: 10,
        config_path: default_config_path(),
        profile: "default".to_string(),
        encrypt_key: None,
        log_file: None,
        dry_run: false,
        target_user: None,
        new_password: None,
        no_defaults: false,
        keep_users: false,
        skip_backup: false,
        backup_name: None,
        export_rsc: None,
        run_after_reset: None,
        wait_online_secs: None,
        yes: false,
    };

    while let Some(flag) = args.next() {
        match flag.as_str() {
            "-h" | "--help" => {
                print_help();
                process::exit(0);
            }
            "--host" => parsed.host = Some(next_val(&mut args, "--host")?),
            "--hosts-file" => parsed.hosts_file = Some(PathBuf::from(next_val(&mut args, "--hosts-file")?)),
            "--port" => {
                let raw = next_val(&mut args, "--port")?;
                let port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Port tidak valid: {raw}"))?;
                parsed.port = Some(port);
            }
            "--tls" => parsed.tls = true,
            "--insecure" => parsed.insecure = true,
            "--user" => parsed.user = Some(next_val(&mut args, "--user")?),
            "--password" => parsed.password = Some(next_val(&mut args, "--password")?),
            "--password-stdin" => parsed.password_stdin = true,
            "--timeout" => {
                let raw = next_val(&mut args, "--timeout")?;
                parsed.timeout = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Timeout tidak valid: {raw}"))?;
            }
            "--config" => parsed.config_path = PathBuf::from(next_val(&mut args, "--config")?),
            "--profile" => parsed.profile = next_val(&mut args, "--profile")?,
            "--encrypt-key" => parsed.encrypt_key = Some(next_val(&mut args, "--encrypt-key")?),
            "--log-file" => parsed.log_file = Some(PathBuf::from(next_val(&mut args, "--log-file")?)),
            "--dry-run" => parsed.dry_run = true,
            "--target-user" => parsed.target_user = Some(next_val(&mut args, "--target-user")?),
            "--new-password" => parsed.new_password = Some(next_val(&mut args, "--new-password")?),
            "--no-defaults" => parsed.no_defaults = true,
            "--keep-users" => parsed.keep_users = true,
            "--skip-backup" => parsed.skip_backup = true,
            "--backup-name" => parsed.backup_name = Some(next_val(&mut args, "--backup-name")?),
            "--export-rsc" => parsed.export_rsc = Some(PathBuf::from(next_val(&mut args, "--export-rsc")?)),
            "--run-after-reset" => {
                parsed.run_after_reset = Some(next_val(&mut args, "--run-after-reset")?)
            }
            "--wait-online" => {
                if let Some(next) = args.peek() {
                    if !next.starts_with('-') {
                        let raw = args.next().unwrap();
                        let secs = raw
                            .parse::<u64>()
                            .map_err(|_| format!("Nilai --wait-online tidak valid: {raw}"))?;
                        parsed.wait_online_secs = Some(secs);
                    } else {
                        parsed.wait_online_secs = Some(120);
                    }
                } else {
                    parsed.wait_online_secs = Some(120);
                }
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

fn resolve_password(cli: &CliArgs) -> Result<String, String> {
    if let Some(p) = &cli.password {
        return Ok(p.clone());
    }
    if cli.password_stdin {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("Gagal membaca password dari stdin: {e}"))?;
        return Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string());
    }
    if let Ok(env_pass) = env::var("MIKROTIK_PASSWORD") {
        return Ok(env_pass);
    }
    Ok(String::new())
}

fn resolve_targets(cli: &CliArgs, default_host: &str) -> Result<Vec<String>, String> {
    if let Some(path) = &cli.hosts_file {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Gagal membaca hosts-file {}: {e}", path.display()))?;
        let hosts: Vec<String> = content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect();
        if hosts.is_empty() {
            return Err(format!("File {} tidak memiliki host yang valid", path.display()));
        }
        return Ok(hosts);
    }
    Ok(vec![default_host.to_string()])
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

fn log_event(
    cli: &CliArgs,
    host: &str,
    port: u16,
    use_tls: bool,
    target_user: Option<&str>,
    status: &str,
    detail: &str,
) {
    if let Some(log_path) = &cli.log_file {
        if let Err(e) = write_audit_log(
            log_path,
            host,
            port,
            use_tls,
            &cli.subcommand,
            target_user,
            cli.dry_run,
            status,
            detail,
        ) {
            eprintln!("Peringatan: gagal menulis audit log: {e}");
        }
    }
}

fn run() -> Result<(), String> {
    let cli = parse_args()?;
    let local_cfg = load_local_config(&cli.config_path, &cli.profile, cli.encrypt_key.as_deref())
        .map_err(|e| format!("Gagal membaca config lokal: {e}"))?;

    let use_tls = cli.tls || local_cfg.tls.unwrap_or(false);
    let default_host = cli
        .host
        .clone()
        .or(local_cfg.host)
        .unwrap_or_else(|| "192.168.88.1".to_string());
    let port = cli
        .port
        .or(local_cfg.port)
        .unwrap_or(if use_tls { 8729 } else { 8728 });
    let user = cli
        .user
        .clone()
        .or(local_cfg.user)
        .unwrap_or_else(|| "admin".to_string());

    match cli.subcommand.as_str() {
        "save-local" => {
            let cfg = LocalConfig {
                host: Some(default_host.clone()),
                port: Some(port),
                user: Some(user.clone()),
                tls: Some(use_tls),
            };
            save_local_config(&cli.config_path, &cli.profile, &cfg, cli.encrypt_key.as_deref())
                .map_err(|e| format!("Gagal menyimpan config lokal: {e}"))?;
            println!(
                "Profil '{}' disimpan ke {} (host={default_host}, port={port}, user={user}, tls={use_tls})",
                cli.profile,
                cli.config_path.display()
            );
            log_event(&cli, &default_host, port, use_tls, None, "ok", "save-local");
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
            log_event(&cli, &default_host, port, use_tls, None, "ok", "clear-local");
            Ok(())
        }
        "reset-password" | "reset-config" | "reset-all" => {
            let login_pass = resolve_password(&cli)?;
            let hosts = resolve_targets(&cli, &default_host)?;
            let new_pass = cli
                .new_password
                .clone()
                .or_else(|| env::var("MIKROTIK_NEW_PASSWORD").ok());

            if matches!(cli.subcommand.as_str(), "reset-password" | "reset-all") && new_pass.is_none() {
                return Err("--new-password (atau env MIKROTIK_NEW_PASSWORD) wajib diisi".to_string());
            }

            if matches!(cli.subcommand.as_str(), "reset-config" | "reset-all") && !cli.dry_run {
                let target_desc = if hosts.len() > 1 {
                    format!("{} router", hosts.len())
                } else {
                    hosts[0].clone()
                };
                if !confirm_action(
                    &format!("PERINGATAN: Ini akan mengeksekusi '{}' pada {target_desc}. Lanjutkan?", cli.subcommand),
                    cli.yes,
                ) {
                    println!("Dibatalkan.");
                    return Ok(());
                }
            }

            let mut failures = 0usize;
            for host in &hosts {
                match execute_on_host(
                    &cli,
                    host,
                    port,
                    use_tls,
                    &user,
                    &login_pass,
                    new_pass.as_deref(),
                ) {
                    Ok(detail) => {
                        println!("[OK] {host}: {detail}");
                        log_event(
                            &cli,
                            host,
                            port,
                            use_tls,
                            cli.target_user.as_deref().or(Some(&user)),
                            "ok",
                            &detail,
                        );
                    }
                    Err(err) => {
                        eprintln!("[ERROR] {host}: {err}");
                        log_event(
                            &cli,
                            host,
                            port,
                            use_tls,
                            cli.target_user.as_deref().or(Some(&user)),
                            "error",
                            &err,
                        );
                        failures += 1;
                    }
                }
            }

            if cli.subcommand == "reset-all" && !cli.dry_run && failures == 0 {
                if reset_local_config(&cli.config_path)
                    .map_err(|e| format!("Gagal menghapus config lokal: {e}"))?
                {
                    println!("Konfigurasi lokal {} berhasil dihapus.", cli.config_path.display());
                }
            }

            if failures > 0 {
                return Err(format!("{failures} dari {} target gagal diproses", hosts.len()));
            }
            Ok(())
        }
        other => Err(format!("Subcommand tidak dikenal: {other}. Gunakan --help untuk bantuan.")),
    }
}

fn execute_on_host(
    cli: &CliArgs,
    host: &str,
    port: u16,
    use_tls: bool,
    user: &str,
    login_pass: &str,
    new_pass: Option<&str>,
) -> Result<String, String> {
    let mut client = RouterOsClient::connect(host, port, cli.timeout, use_tls, cli.insecure)
        .map_err(|e| format!("Gagal terhubung ke {host}:{port}: {e}"))?;
    client.login(user, login_pass)?;

    let target_user = cli.target_user.as_deref().unwrap_or(user);

    if cli.dry_run {
        if matches!(cli.subcommand.as_str(), "reset-password" | "reset-all") {
            let id = client.find_user_id(target_user)?;
            println!("[DRY-RUN] {host}: user '{target_user}' ditemukan (.id={id})");
        }
        if let Some(script) = cli.run_after_reset.as_deref() {
            let exists = client.check_file_exists(script)?;
            if !exists {
                return Err(format!("Script --run-after-reset '{script}' tidak ditemukan di router"));
            }
            println!("[DRY-RUN] {host}: script '{script}' tersedia");
        }
        return Ok("dry-run validasi berhasil".to_string());
    }

    if matches!(cli.subcommand.as_str(), "reset-config" | "reset-all") {
        if let Some(export_path) = &cli.export_rsc {
            let rsc = client.export_rsc("mikrotik-reset-precheck")?;
            let out_path = if cli.hosts_file.is_some() {
                PathBuf::from(format!("{}_{}", host.replace(':', "_"), export_path.display()))
            } else {
                export_path.clone()
            };
            fs::write(&out_path, rsc)
                .map_err(|e| format!("Gagal menyimpan export .rsc ke {}: {e}", out_path.display()))?;
            println!("Export konfigurasi disimpan ke {}", out_path.display());
        }
        if let Some(backup_name) = cli.backup_name.as_deref() {
            client.save_backup(backup_name)?;
            println!("Backup '{backup_name}' dibuat di router.");
        }
    }

    if matches!(cli.subcommand.as_str(), "reset-password" | "reset-all") {
        let np = new_pass.ok_or_else(|| "Password baru tidak tersedia".to_string())?;
        client.reset_user_password(target_user, np)?;
    }

    if matches!(cli.subcommand.as_str(), "reset-config" | "reset-all") {
        client.reset_configuration(
            cli.no_defaults,
            cli.keep_users,
            cli.skip_backup,
            cli.run_after_reset.as_deref(),
        )?;
        if let Some(wait_secs) = cli.wait_online_secs {
            println!("Menunggu {host}:{port} kembali online (maks {wait_secs}s)...");
            let elapsed = wait_until_online(host, port, wait_secs)?;
            return Ok(format!("reset selesai & router online kembali dalam {elapsed}s"));
        }
        return Ok("perintah reset konfigurasi terkirim".to_string());
    }

    Ok(format!("password user '{target_user}' berhasil di-reset"))
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}
