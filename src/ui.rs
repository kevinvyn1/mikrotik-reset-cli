use crate::discovery::discover_local_mikrotiks;
use crate::local_config::{load_local_config, reset_local_config, save_local_config, LocalConfig};
use crate::routeros_api::{wait_until_online, RouterOsClient};
use std::io::{self, Write};
use std::path::Path;

fn ask(lbl: &str, def: Option<&str>) -> Result<String, String> {
    match def {
        Some(d) if !d.is_empty() => print!("{lbl} [{d}]: "),
        _ => print!("{lbl}: "),
    }
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut s = String::new();
    io::stdin()
        .read_line(&mut s)
        .map_err(|e| format!("Gagal membaca input: {e}"))?;
    let t = s.trim();
    if t.is_empty() {
        Ok(def.unwrap_or("").to_string())
    } else {
        Ok(t.to_string())
    }
}

fn ask_yn(lbl: &str, dy: bool) -> Result<bool, String> {
    let h = if dy { "Y/n" } else { "y/N" };
    print!("{lbl} [{h}]: ");
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut s = String::new();
    io::stdin()
        .read_line(&mut s)
        .map_err(|e| format!("Gagal membaca input: {e}"))?;
    let v = s.trim().to_ascii_lowercase();
    if v.is_empty() {
        Ok(dy)
    } else {
        Ok(matches!(v.as_str(), "y" | "yes"))
    }
}

pub fn run_interactive_ui(cp: &Path, pr: &str, ek: Option<&str>) -> Result<(), String> {
    let cfg = load_local_config(cp, pr, ek).unwrap_or_default();
    let dh = cfg.host.as_deref().unwrap_or("192.168.88.1");
    let du = cfg.user.as_deref().unwrap_or("admin");
    let dt = cfg.tls.unwrap_or(false);

    loop {
        println!("\n+---------------------------------------+");
        println!("|       MIKROTIK RESET CLI (SATSET)     |");
        println!("+---------------------------------------+");
        println!("| [1] Reset Password User               |");
        println!("| [2] Reset Konfigurasi Router          |");
        println!("| [3] Reset All (Semua MikroTik Lokal)  |");
        println!("| [4] Simpan Profil Lokal               |");
        println!("| [5] Hapus Profil Lokal                |");
        println!("| [6] Scan Semua MikroTik Lokal         |");
        println!("| [0] Keluar                            |");
        println!("+---------------------------------------+");

        let ch = ask("Pilih [0-6]", Some("1"))?;
        match ch.as_str() {
            "0" => {
                println!("Keluar.");
                return Ok(());
            }
            "1" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                let tu = ask("Target user", Some(&u))?;
                let np = ask("Password baru", None)?;
                if np.is_empty() {
                    println!("Password baru tidak boleh kosong.");
                    continue;
                }
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                c.reset_user_password(&tu, &np)?;
                println!("[OK] Password '{tu}' di {h} berhasil di-reset.");
            }
            "2" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                let ku = ask_yn("Pertahankan user?", true)?;
                let nd = ask_yn("Tanpa default config?", false)?;
                if !ask_yn(&format!("Yakin reset {h}? Router akan reboot"), false)? {
                    println!("Dibatalkan.");
                    continue;
                }
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                c.reset_configuration(nd, ku, false, None)?;
                println!("[OK] Perintah reset terkirim ke {h}.");
                if ask_yn("Tunggu router online?", true)? {
                    let sc = wait_until_online(&h, pt, 120)?;
                    println!("[OK] {h} online kembali dalam {sc}s.");
                }
            }
            "3" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                let tu = ask("Target user", Some(&u))?;
                let np = ask("Password baru", None)?;
                if np.is_empty() {
                    println!("Password baru tidak boleh kosong.");
                    continue;
                }
                println!("Mencari semua MikroTik lokal yang terhubung...");
                let hs = discover_local_mikrotiks(&h, pt, 10, tls, tls, &u, &pw);
                println!("Ditemukan {} perangkat: {}", hs.len(), hs.join(", "));
                if !ask_yn(
                    &format!("KONFIRMASI [1/2]: Reset SEMUA ({}) jaringan MikroTik lokal?", hs.len()),
                    false,
                )? {
                    println!("Dibatalkan.");
                    continue;
                }
                let c2 = ask("KONFIRMASI [2/2]: Ketik 'RESET' untuk lanjut", None)?;
                if c2 != "RESET" {
                    println!("Dibatalkan (konfirmasi ke-2 tidak cocok).");
                    continue;
                }
                for ip in &hs {
                    match conn(ip, pt, tls, &u, &pw) {
                        Ok(mut c) => {
                            let _ = c.reset_user_password(&tu, &np);
                            match c.reset_configuration(false, false, false, None) {
                                Ok(_) => println!("[OK] {ip}: reset terkirim."),
                                Err(e) => eprintln!("[ERROR] {ip}: {e}"),
                            }
                        }
                        Err(e) => eprintln!("[ERROR] {ip}: {e}"),
                    }
                }
                let _ = reset_local_config(cp);
                println!("[OK] Reset All selesai & config lokal dihapus.");
            }
            "4" => {
                let h = ask("Host/IP", Some(dh))?;
                let tls = ask_yn("Pakai TLS (8729)?", dt)?;
                let dp = if tls { "8729" } else { "8728" };
                let pt: u16 = ask("Port", Some(dp))?
                    .parse()
                    .map_err(|_| "Port tidak valid".to_string())?;
                let u = ask("User", Some(du))?;
                let nc = LocalConfig {
                    host: Some(h.clone()),
                    port: Some(pt),
                    user: Some(u.clone()),
                    tls: Some(tls),
                };
                save_local_config(cp, pr, &nc, ek).map_err(|e| e.to_string())?;
                println!("[OK] Profil '{pr}' disimpan ({h}:{pt}, user={u}).");
            }
            "5" => {
                if reset_local_config(cp).map_err(|e| e.to_string())? {
                    println!("[OK] Config lokal dihapus.");
                } else {
                    println!("Config lokal tidak ditemukan.");
                }
            }
            "6" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                println!("Memindai semua jaringan MikroTik lokal (termasuk yang tidak muncul di Winbox)...");
                let hs = discover_local_mikrotiks(&h, pt, 10, tls, tls, &u, &pw);
                if hs.is_empty() {
                    println!("Tidak ada MikroTik lokal yang terdeteksi.");
                } else {
                    println!("Ditemukan {} MikroTik lokal:", hs.len());
                    for ip in &hs {
                        println!(" - {ip}:{pt}");
                    }
                }
            }
            _ => println!("Pilihan tidak valid."),
        }
    }
}

fn ask_conn(
    dh: &str,
    du: &str,
    dt: bool,
    sp: Option<u16>,
) -> Result<(String, u16, bool, String, String), String> {
    let h = ask("Host/IP", Some(dh))?;
    let tls = ask_yn("Pakai API-SSL (TLS)?", dt)?;
    let dp = sp.unwrap_or(if tls { 8729 } else { 8728 }).to_string();
    let pt: u16 = ask("Port", Some(&dp))?
        .parse()
        .map_err(|_| "Port tidak valid".to_string())?;
    let u = ask("User login", Some(du))?;
    let pw = ask("Password saat ini (kosong jika tidak ada)", None)?;
    Ok((h, pt, tls, u, pw))
}

fn conn(h: &str, pt: u16, tls: bool, u: &str, pw: &str) -> Result<RouterOsClient, String> {
    let mut c = RouterOsClient::connect(h, pt, 10, tls, tls)
        .map_err(|e| format!("Gagal konek ke {h}:{pt}: {e}"))?;
    c.login(u, pw)?;
    Ok(c)
}
