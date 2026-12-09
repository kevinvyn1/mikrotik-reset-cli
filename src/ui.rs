use crate::local_config::{load_local_config, reset_local_config, save_local_config, LocalConfig};
use crate::routeros_api::{wait_until_online, RouterOsClient};
use std::io::{self, Write};
use std::path::Path;

fn prompt(label: &str, default: Option<&str>) -> Result<String, String> {
    match default {
        Some(d) if !d.is_empty() => print!("{label} [{d}]: "),
        _ => print!("{label}: "),
    }
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| format!("Gagal membaca input: {e}"))?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool, String> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    print!("{label} [{hint}]: ");
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| format!("Gagal membaca input: {e}"))?;
    let val = input.trim().to_ascii_lowercase();
    if val.is_empty() {
        Ok(default_yes)
    } else {
        Ok(matches!(val.as_str(), "y" | "yes"))
    }
}

pub fn run_interactive_ui(config_path: &Path, profile: &str, encrypt_key: Option<&str>) -> Result<(), String> {
    let cfg = load_local_config(config_path, profile, encrypt_key).unwrap_or_default();
    let def_host = cfg.host.as_deref().unwrap_or("192.168.88.1");
    let def_user = cfg.user.as_deref().unwrap_or("admin");
    let def_tls = cfg.tls.unwrap_or(false);

    loop {
        println!("\n+---------------------------------------+");
        println!("|       MIKROTIK RESET CLI (SATSET)     |");
        println!("+---------------------------------------+");
        println!("| [1] Reset Password User               |");
        println!("| [2] Reset Konfigurasi Router          |");
        println!("| [3] Reset Semua (Pass + Config)       |");
        println!("| [4] Simpan Profil Lokal               |");
        println!("| [5] Hapus Profil Lokal                |");
        println!("| [0] Keluar                            |");
        println!("+---------------------------------------+");

        let choice = prompt("Pilih [0-5]", Some("1"))?;
        match choice.as_str() {
            "0" => {
                println!("Keluar.");
                return Ok(());
            }
            "1" => {
                let (host, port, tls, user, pass) = ask_connection(def_host, def_user, def_tls, cfg.port)?;
                let target_user = prompt("Target user", Some(&user))?;
                let new_pass = prompt("Password baru", None)?;
                if new_pass.is_empty() {
                    println!("Password baru tidak boleh kosong.");
                    continue;
                }
                let mut client = connect(&host, port, tls, &user, &pass)?;
                client.reset_user_password(&target_user, &new_pass)?;
                println!("[OK] Password '{target_user}' di {host} berhasil di-reset.");
            }
            "2" => {
                let (host, port, tls, user, pass) = ask_connection(def_host, def_user, def_tls, cfg.port)?;
                let keep_users = prompt_yes_no("Pertahankan user?", true)?;
                let no_defaults = prompt_yes_no("Tanpa default config?", false)?;
                if !prompt_yes_no(&format!("Yakin reset {host}? Router akan reboot"), false)? {
                    println!("Dibatalkan.");
                    continue;
                }
                let mut client = connect(&host, port, tls, &user, &pass)?;
                client.reset_configuration(no_defaults, keep_users, false, None)?;
                println!("[OK] Perintah reset terkirim ke {host}.");
                if prompt_yes_no("Tunggu router online?", true)? {
                    let secs = wait_until_online(&host, port, 120)?;
                    println!("[OK] {host} online kembali dalam {secs}s.");
                }
            }
            "3" => {
                let (host, port, tls, user, pass) = ask_connection(def_host, def_user, def_tls, cfg.port)?;
                let target_user = prompt("Target user", Some(&user))?;
                let new_pass = prompt("Password baru", None)?;
                if new_pass.is_empty() {
                    println!("Password baru tidak boleh kosong.");
                    continue;
                }
                if !prompt_yes_no(&format!("Yakin reset password & config {host}?"), false)? {
                    println!("Dibatalkan.");
                    continue;
                }
                let mut client = connect(&host, port, tls, &user, &pass)?;
                client.reset_user_password(&target_user, &new_pass)?;
                client.reset_configuration(false, true, false, None)?;
                let _ = reset_local_config(config_path);
                println!("[OK] Password + config {host} di-reset & config lokal dihapus.");
            }
            "4" => {
                let host = prompt("Host/IP", Some(def_host))?;
                let tls = prompt_yes_no("Pakai TLS (8729)?", def_tls)?;
                let def_port = if tls { "8729" } else { "8728" };
                let port: u16 = prompt("Port", Some(def_port))?
                    .parse()
                    .map_err(|_| "Port tidak valid".to_string())?;
                let user = prompt("User", Some(def_user))?;
                let new_cfg = LocalConfig {
                    host: Some(host.clone()),
                    port: Some(port),
                    user: Some(user.clone()),
                    tls: Some(tls),
                };
                save_local_config(config_path, profile, &new_cfg, encrypt_key)?;
                println!("[OK] Profil '{profile}' disimpan ({host}:{port}, user={user}).");
            }
            "5" => {
                if reset_local_config(config_path).map_err(|e| e.to_string())? {
                    println!("[OK] Config lokal dihapus.");
                } else {
                    println!("Config lokal tidak ditemukan.");
                }
            }
            _ => println!("Pilihan tidak valid."),
        }
    }
}

fn ask_connection(
    def_host: &str,
    def_user: &str,
    def_tls: bool,
    saved_port: Option<u16>,
) -> Result<(String, u16, bool, String, String), String> {
    let host = prompt("Host/IP", Some(def_host))?;
    let tls = prompt_yes_no("Pakai API-SSL (TLS)?", def_tls)?;
    let def_port = saved_port.unwrap_or(if tls { 8729 } else { 8728 }).to_string();
    let port: u16 = prompt("Port", Some(&def_port))?
        .parse()
        .map_err(|_| "Port tidak valid".to_string())?;
    let user = prompt("User login", Some(def_user))?;
    let pass = prompt("Password saat ini (kosong jika tidak ada)", None)?;
    Ok((host, port, tls, user, pass))
}

fn connect(host: &str, port: u16, tls: bool, user: &str, pass: &str) -> Result<RouterOsClient, String> {
    let mut client = RouterOsClient::connect(host, port, 10, tls, tls)
        .map_err(|e| format!("Gagal konek ke {host}:{port}: {e}"))?;
    client.login(user, pass)?;
    Ok(client)
}
