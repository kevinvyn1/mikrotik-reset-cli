use crate::discovery::{discover_detailed, FoundDevice};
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
        println!("\n  {W}MIKROTIK CONTROL{R}");
        println!("  {G}RouterOS Tool{R}\n");
        println!("  {W}1{R}  {S}Quick Setup{R}");
        println!("  {W}2{R}  {S}Custom Setup{R}");
        println!("  {W}3{R}  {S}Scan All{R}");
        println!("  {G}0  Exit{R}\n");

        let ch = ask("  Pilih", Some("1"))?;
        let res = match ch.as_str() {
            "0" => return Ok(()),
            "1" => run_quick_setup(dh, du, dt, cfg.port),
            "2" => run_custom_setup(cp, pr, ek, dh, du, dt, cfg.port),
            "3" => run_scan_all(cp, dh, du, dt, cfg.port),
            _ => {
                println!("  {G}Pilihan tidak valid.{R}");
                Ok(())
            }
        };
        if let Err(e) = res {
            println!("  {G}[ERR] {e}{R}");
        }
    }
}

fn run_quick_setup(dh: &str, du: &str, dt: bool, sp: Option<u16>) -> Result<(), String> {
    println!("\n  {W}QUICK SETUP{R}\n");
    let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, sp)?;
    let mut c = conn(&h, pt, tls, &u, &pw)?;

    let ifs = c.list_interfaces()?;
    let eths: Vec<(String, bool)> = ifs
        .into_iter()
        .filter(|(_, tp, _)| tp == "ether" || tp == "wlan")
        .map(|(nm, _, rn)| (nm, rn))
        .collect();

    if eths.is_empty() {
        return Err("Interface tidak ditemukan.".to_string());
    }

    println!("\n  {W}Interface:{R}");
    for (nm, rn) in &eths {
        let st = if *rn { "UP" } else { "DOWN" };
        println!("  {W}-{R} {S}{nm}{R} {G}({st}){R}");
    }

    let def_wan = eths
        .iter()
        .find(|(nm, rn)| *rn && nm == "ether1")
        .or_else(|| eths.first())
        .map(|(nm, _)| nm.as_str())
        .unwrap_or("ether1");

    let wan = ask("\n  Port WAN (Internet)", Some(def_wan))?;
    let lan_ports: Vec<String> = eths
        .iter()
        .map(|(nm, _)| nm.clone())
        .filter(|nm| nm != &wan)
        .collect();

    let lan_ip = ask("  IP Gateway LAN", Some("192.168.88.1/24"))?;
    let (gw, net, rng) = parse_lan_cidr(&lan_ip)?;

    println!("  {G}Setup DHCP Client WAN ({wan})...{R}");
    c.set_dhcp_client(&wan, true)?;

    if !lan_ports.is_empty() {
        println!("  {G}Setup Bridge LAN ({})...{R}", lan_ports.join(", "));
        c.setup_bridge_lan("bridge-lan", &lan_ports)?;
        c.set_static_ip("bridge-lan", &lan_ip, None)?;
        println!("  {G}Setup DHCP Server ({rng})...{R}");
        c.setup_dhcp_server("bridge-lan", &gw, &net, &rng, "8.8.8.8,1.1.1.1")?;
    }

    println!("  {G}Setup DNS & NAT Masquerade...{R}");
    c.setup_dns_nat(&wan, "8.8.8.8,1.1.1.1")?;

    let ok = c.ping_test("8.8.8.8").unwrap_or(false);
    println!("  {W}[OK]{R} {S}Quick Setup selesai.{R}");
    if ok {
        println!("  {W}[OK]{R} {S}Internet aktif (ping 8.8.8.8 OK).{R}");
    } else {
        println!("  {G}[INFO] Setup selesai, cek kabel/modem di {wan}.{R}");
    }
    Ok(())
}

fn run_custom_setup(
    cp: &Path,
    pr: &str,
    ek: Option<&str>,
    dh: &str,
    du: &str,
    dt: bool,
    sp: Option<u16>,
) -> Result<(), String> {
    loop {
        println!("\n  {W}CUSTOM SETUP{R}\n");
        println!("  {W}1{R}  {S}Port & IP (Statis / Dinamis){R}");
        println!("  {W}2{R}  {S}Hotspot{R}");
        println!("  {W}3{R}  {S}Password{R}");
        println!("  {W}4{R}  {S}DNS & NAT{R}");
        println!("  {W}5{R}  {S}Reset Config{R}");
        println!("  {W}6{R}  {S}Simpan / Hapus Profil{R}");
        println!("  {G}0  Kembali{R}\n");

        let ch = ask("  Pilih", Some("0"))?;
        match ch.as_str() {
            "0" => return Ok(()),
            "1" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, sp)?;
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                let ifs = c.list_interfaces()?;
                println!("\n  {W}Daftar Port:{R}");
                for (nm, tp, rn) in &ifs {
                    let st = if *rn { "UP" } else { "DOWN" };
                    println!("  {W}-{R} {S}{nm}{R} {G}({tp}, {st}){R}");
                }
                let iface = ask("\n  Nama port", Some("ether1"))?;
                let dyn_ip = ask_yn("  Pakai IP Dinamis (DHCP Client)?", true)?;
                if dyn_ip {
                    let gw = ask_yn("  Tambah default route?", true)?;
                    c.set_dhcp_client(&iface, gw)?;
                    println!("  {W}[OK]{R} {S}DHCP Client aktif di {iface}.{R}");
                } else {
                    let cidr = ask("  IP/CIDR", Some("192.168.10.1/24"))?;
                    let gw = ask("  Gateway (kosong jika LAN)", None)?;
                    let gwo = if gw.is_empty() { None } else { Some(gw.as_str()) };
                    c.set_static_ip(&iface, &cidr, gwo)?;
                    println!("  {W}[OK]{R} {S}IP {cidr} dipasang di {iface}.{R}");
                    if ask_yn("  Aktifkan DHCP Server di port ini?", true)? {
                        let (g, nt, rg) = parse_lan_cidr(&cidr)?;
                        c.setup_dhcp_server(&iface, &g, &nt, &rg, "8.8.8.8,1.1.1.1")?;
                        println!("  {W}[OK]{R} {S}DHCP Server aktif di {iface}.{R}");
                    }
                }
            }
            "2" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, sp)?;
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                let ifs = c.list_interfaces()?;
                for (nm, tp, _) in &ifs {
                    println!("  {W}-{R} {S}{nm}{R} {G}({tp}){R}");
                }
                let iface = ask("\n  Port Hotspot", Some("wlan1"))?;
                let cidr = ask("  IP Gateway Hotspot", Some("10.5.50.1/24"))?;
                let dns_nm = ask("  DNS Login", Some("hotspot.local"))?;
                let hsu = ask("  User Hotspot", Some("admin"))?;
                let hsp = ask("  Pass Hotspot", Some("1234"))?;
                let (gw, nt, rg) = parse_lan_cidr(&cidr)?;
                c.setup_hotspot(&iface, &gw, &nt, &rg, &dns_nm, &hsu, &hsp)?;
                println!("  {W}[OK]{R} {S}Hotspot aktif di {iface} ({dns_nm}).{R}");
            }
            "3" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, sp)?;
                let tu = ask("  Target user", Some(&u))?;
                let np = ask("  Password baru", None)?;
                if np.is_empty() {
                    println!("  {G}Password kosong.{R}");
                    continue;
                }
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                c.reset_user_password(&tu, &np)?;
                println!("  {W}[OK]{R} {S}Password '{tu}' diubah.{R}");
            }
            "4" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, sp)?;
                let wan = ask("  Port WAN", Some("ether1"))?;
                let dns = ask("  DNS Server", Some("8.8.8.8,1.1.1.1"))?;
                let mut c = conn(&h, pt, tls, &u, &pw)?;
                c.setup_dns_nat(&wan, &dns)?;
                println!("  {W}[OK]{R} {S}DNS & NAT aktif via {wan}.{R}");
            }
            "5" => {
                let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, sp)?;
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
            "6" => {
                if ask_yn("  Simpan profil baru (N = Hapus)?", true)? {
                    let h = ask("  Host/IP", Some(dh))?;
                    let tls = ask_yn("  TLS (8729)?", dt)?;
                    let dp = if tls { "8729" } else { "8728" };
                    let pt: u16 = ask("  Port", Some(dp))?
                        .parse()
                        .map_err(|_| "Port tidak valid".to_string())?;
                    let u = ask("  User", Some(du))?;
                    let nc = LocalConfig {
                        host: Some(h),
                        port: Some(pt),
                        user: Some(u),
                        tls: Some(tls),
                        theme: None,
                        sidebar_collapsed: None,
                    };
                    save_local_config(cp, pr, &nc, ek).map_err(|e| e.to_string())?;
                    println!("  {W}[OK]{R} {S}Profil '{pr}' disimpan.{R}");
                } else if reset_local_config(cp).map_err(|e| e.to_string())? {
                    println!("  {W}[OK]{R} {S}Profil dihapus.{R}");
                } else {
                    println!("  {G}Profil kosong.{R}");
                }
            }
            _ => println!("  {G}Pilihan tidak valid.{R}"),
        }
    }
}

fn run_scan_all(cp: &Path, dh: &str, du: &str, dt: bool, sp: Option<u16>) -> Result<(), String> {
    println!("\n  {W}SCAN ALL{R}\n");
    let (h, pt, tls, u, pw) = ask_conn(dh, du, dt, sp)?;
    println!("  {G}Scanning semua port & switch...{R}");
    let ds = discover_detailed(&h, pt, 10, tls, tls, &u, &pw);
    if ds.is_empty() {
        println!("  {G}Tidak ada MikroTik terdeteksi.{R}");
        return Ok(());
    }

    println!("\n  {W}Hasil Scan:{R}");
    for (i, d) in ds.iter().enumerate() {
        println!("  {W}{}. {}{R}", i + 1, d.label());
    }

    println!("\n  {W}1{R}  {S}Reset All (2x Konfirmasi){R}");
    println!("  {W}2{R}  {S}Reset Salah Satu{R}");
    println!("  {G}0  Kembali{R}\n");

    let ch = ask("  Aksi", Some("0"))?;
    match ch.as_str() {
        "1" => exec_reset_all(cp, &ds, tls, pt, &u, &pw),
        "2" => {
            let idx_s = ask("  Pilih nomor perangkat", Some("1"))?;
            let idx: usize = idx_s
                .parse::<usize>()
                .map_err(|_| "Nomor tidak valid".to_string())?;
            let dev = ds
                .get(idx.saturating_sub(1))
                .ok_or_else(|| "Nomor di luar daftar".to_string())?;
            if !dev.api && !dev.tls {
                return Err(format!("{} hanya buka Winbox:8291 (API mati).", dev.ip));
            }
            let (ep, et) = pick_port(dev, tls, pt);
            let mut c = conn(&dev.ip, ep, et, &u, &pw)?;
            let np = ask("  Password baru (kosong = skip)", None)?;
            if !np.is_empty() {
                let tu = ask("  Target user", Some(&u))?;
                c.reset_user_password(&tu, &np)?;
                println!("  {W}[OK]{R} {S}Password '{tu}' diubah.{R}");
            }
            if ask_yn(&format!("  Reset config {}?", dev.ip), false)? {
                c.reset_configuration(false, np.is_empty(), false, None)?;
                println!("  {W}[OK]{R} {S}Reset dikirim ke {}.", dev.ip);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn exec_reset_all(
    cp: &Path,
    ds: &[FoundDevice],
    tls: bool,
    pt: u16,
    u: &str,
    pw: &str,
) -> Result<(), String> {
    let tgt: Vec<&FoundDevice> = ds.iter().filter(|d| d.api || d.tls).collect();
    if tgt.is_empty() {
        return Err("Tidak ada perangkat dengan API/TLS aktif.".to_string());
    }
    if !ask_yn(&format!("  Konfirmasi [1/2]: Reset {} perangkat?", tgt.len()), false)? {
        println!("  {G}Batal.{R}");
        return Ok(());
    }
    let c2 = ask("  Konfirmasi [2/2]: Ketik RESET", None)?;
    if c2 != "RESET" {
        println!("  {G}Batal.{R}");
        return Ok(());
    }
    let tu = ask("  Target user", Some(u))?;
    let np = ask("  Password baru (kosong = skip)", None)?;
    for d in tgt {
        let (ep, et) = pick_port(d, tls, pt);
        match conn(&d.ip, ep, et, u, pw) {
            Ok(mut c) => {
                if !np.is_empty() {
                    let _ = c.reset_user_password(&tu, &np);
                }
                match c.reset_configuration(false, np.is_empty(), false, None) {
                    Ok(_) => println!("  {W}[OK]{R} {S}{}{R}", d.ip),
                    Err(e) => println!("  {G}[ERR] {}: {e}{R}", d.ip),
                }
            }
            Err(e) => println!("  {G}[ERR] {}: {e}{R}", d.ip),
        }
    }
    let _ = reset_local_config(cp);
    println!("  {W}[OK]{R} {S}Reset All selesai.{R}");
    Ok(())
}

fn pick_port(d: &FoundDevice, tls: bool, pt: u16) -> (u16, bool) {
    if d.api && !tls {
        (8728, false)
    } else if d.tls {
        (8729, true)
    } else {
        (pt, tls)
    }
}

fn parse_lan_cidr(cidr: &str) -> Result<(String, String, String), String> {
    let ip = cidr.split('/').next().unwrap_or("").trim();
    let p: Vec<&str> = ip.split('.').collect();
    if p.len() != 4 {
        return Err(format!("Format IP/CIDR tidak valid: {cidr}"));
    }
    let base = format!("{}.{}.{}", p[0], p[1], p[2]);
    Ok((ip.to_string(), format!("{base}.0/24"), format!("{base}.10-{base}.254")))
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
