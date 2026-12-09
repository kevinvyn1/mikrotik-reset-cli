use crate::discovery::discover_detailed;
use crate::local_config::{load_local_config, reset_local_config, save_local_config, LocalConfig};
use crate::routeros_api::{wait_until_online, RouterOsClient};
use std::io::{self, Write};
use std::path::Path;

const W: &str = "\x1b[1;97m";
const G: &str = "\x1b[90m";
const S: &str = "\x1b[37m";
const R: &str = "\x1b[0m";

#[cfg(windows)]
fn enable_ansi() {
    extern "system" {
        fn GetStdHandle(n: u32) -> isize;
        fn GetConsoleMode(h: isize, m: *mut u32) -> i32;
        fn SetConsoleMode(h: isize, m: u32) -> i32;
    }
    unsafe {
        let h = GetStdHandle(0xFFFFFFF5u32);
        let mut m = 0u32;
        if GetConsoleMode(h, &mut m) != 0 {
            SetConsoleMode(h, m | 0x0004);
        }
    }
}

#[cfg(not(windows))]
fn enable_ansi() {}

fn ask(lbl: &str, def: Option<&str>) -> Result<String, String> {
    match def {
        Some(d) if !d.is_empty() => print!("{S}{lbl}{R} {G}[{d}]{R}: "),
        _ => print!("{S}{lbl}{R}: "),
    }
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut s = String::new();
    io::stdin()
        .read_line(&mut s)
        .map_err(|e| format!("Input error: {e}"))?;
    let t = s.trim();
    if t.is_empty() {
        Ok(def.unwrap_or("").to_string())
    } else {
        Ok(t.to_string())
    }
}

fn ask_yn(lbl: &str, dy: bool) -> Result<bool, String> {
    let h = if dy { "Y/n" } else { "y/N" };
    print!("{S}{lbl}{R} {G}[{h}]{R}: ");
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut s = String::new();
    io::stdin()
        .read_line(&mut s)
        .map_err(|e| format!("Input error: {e}"))?;
    let v = s.trim().to_ascii_lowercase();
    if v.is_empty() {
        Ok(dy)
    } else {
        Ok(matches!(v.as_str(), "y" | "yes"))
    }
}

pub fn run_interactive_ui(cp: &Path, pr: &str, ek: Option<&str>) -> Result<(), String> {
    enable_ansi();
    let cfg = load_local_config(cp, pr, ek).unwrap_or_default();
    let dh = cfg.host.as_deref().unwrap_or("192.168.88.1");
    let du = cfg.user.as_deref().unwrap_or("admin");
    let dt = cfg.tls.unwrap_or(false);

    loop {
        println!("\n  {W}MIKROTIK RESET{R}");
        println!("  {G}RouterOS Control{R}\n");
        println!("  {W}1{R}  {S}Reset Password{R}");
        println!("  {W}2{R}  {S}Reset Config{R}");
        println!("  {W}3{R}  {S}Reset All{R}");
        println!("  {W}4{R}  {S}Simpan Profil{R}");
        println!("  {W}5{R}  {S}Hapus Profil{R}");
        println!("  {W}6{R}  {S}Scan Lokal{R}");
        println!("  {G}0  Keluar{R}\n");

        let ch = ask("  Pilih", Some("1"))?;
        match ch.as_str() {
            "0" => return Ok(()),
            "1" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                let tu = ask("  Target user", Some(&u))?;
                let np = ask("  Password baru", None)?;
                if np.is_empty() {
                    println!("  {G}Password baru kosong.{R}");
                    continue;
                }
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                c.reset_user_password(&tu, &np)?;
                println!("  {W}[OK]{R} {S}Password '{tu}' di-reset.{R}");
            }
            "2" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                let ku = ask_yn("  Pertahankan user?", true)?;
                let nd = ask_yn("  Tanpa default?", false)?;
                if !ask_yn(&format!("  Reset {h}?"), false)? {
                    println!("  {G}Batal.{R}");
                    continue;
                }
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                c.reset_configuration(nd, ku, false, None)?;
                println!("  {W}[OK]{R} {S}Reset dikirim ke {h}.{R}");
                if ask_yn("  Tunggu online?", true)? {
                    let sc = wait_until_online(&h, pt, 120)?;
                    println!("  {W}[OK]{R} {S}{h} online ({sc}s).{R}");
                }
            }
            "3" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                let tu = ask("  Target user", Some(&u))?;
                let np = ask("  Password baru", None)?;
                if np.is_empty() {
                    println!("  {G}Password baru kosong.{R}");
                    continue;
                }
                println!("  {G}Scanning jaringan lokal...{R}");
                let ds = discover_detailed(&h, pt, 10, tls, tls, &u, &pw);
                let ips: Vec<String> = ds.iter().filter(|d| d.api || d.tls).map(|d| d.ip.clone()).collect();
                println!("  {W}Ditemukan ({}):{R} {S}{}{R}", ips.len(), ips.join(", "));
                if !ask_yn(&format!("  Konfirmasi [1/2]: Reset {} perangkat?", ips.len()), false)? {
                    println!("  {G}Batal.{R}");
                    continue;
                }
                let c2 = ask("  Konfirmasi [2/2]: Ketik RESET", None)?;
                if c2 != "RESET" {
                    println!("  {G}Batal.{R}");
                    continue;
                }
                for d in ds.iter().filter(|x| x.api || x.tls) {
                    let (ep, et) = if d.api && !tls { (8728, false) } else if d.tls { (8729, true) } else { (pt, tls) };
                    match conn(&d.ip, ep, et, &u, &pw) {
                        Ok(mut c) => {
                            let _ = c.reset_user_password(&tu, &np);
                            match c.reset_configuration(false, false, false, None) {
                                Ok(_) => println!("  {W}[OK]{R} {S}{}{R}", d.ip),
                                Err(e) => println!("  {G}[ERR] {}: {e}{R}", d.ip),
                            }
                        }
                        Err(e) => println!("  {G}[ERR] {}: {e}{R}", d.ip),
                    }
                }
                let _ = reset_local_config(cp);
                println!("  {W}[OK]{R} {S}Reset All selesai.{R}");
            }
            "4" => {
                let h = ask("  Host/IP", Some(dh))?;
                let tls = ask_yn("  Pakai TLS?", dt)?;
                let dp = if tls { "8729" } else { "8728" };
                let pt: u16 = ask("  Port", Some(dp))?
                    .parse()
                    .map_err(|_| "Port tidak valid".to_string())?;
                let u = ask("  User", Some(du))?;
                let nc = LocalConfig {
                    host: Some(h.clone()),
                    port: Some(pt),
                    user: Some(u.clone()),
                    tls: Some(tls),
                };
                save_local_config(cp, pr, &nc, ek).map_err(|e| e.to_string())?;
                println!("  {W}[OK]{R} {S}Profil '{pr}' disimpan.{R}");
            }
            "5" => {
                if reset_local_config(cp).map_err(|e| e.to_string())? {
                    println!("  {W}[OK]{R} {S}Profil dihapus.{R}");
                } else {
                    println!("  {G}Profil kosong.{R}");
                }
            }
            "6" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, cfg.port)?;
                println!("  {G}Scanning semua port & switch...{R}");
                let ds = discover_detailed(&h, pt, 10, tls, tls, &u, &pw);
                if ds.is_empty() {
                    println!("  {G}Tidak ada MikroTik terdeteksi.{R}");
                } else {
                    for d in &ds {
                        println!("  {W}-{R} {S}{}{R}", d.label());
                    }
                }
            }
            _ => println!("  {G}Pilihan tidak valid.{R}"),
        }
    }
}

fn ask_conn(
    dh: &str,
    du: &str,
    dt: bool,
    sp: Option<u16>,
) -> Result<(String, u16, bool, String, String), String> {
    let h = ask("  Host/IP", Some(dh))?;
    let tls = ask_yn("  TLS (8729)?", dt)?;
    let dp = sp.unwrap_or(if tls { 8729 } else { 8728 }).to_string();
    let pt: u16 = ask("  Port", Some(&dp))?
        .parse()
        .map_err(|_| "Port tidak valid".to_string())?;
    let u = ask("  User", Some(du))?;
    let pw = ask("  Password", None)?;
    Ok((h, pt, tls, u, pw))
}

fn conn(h: &str, pt: u16, tls: bool, u: &str, pw: &str) -> Result<RouterOsClient, String> {
    let mut c = RouterOsClient::connect(h, pt, 10, tls, tls)
        .map_err(|e| format!("Koneksi gagal ke {h}:{pt}: {e}"))?;
    c.login(u, pw)?;
    Ok(c)
}
