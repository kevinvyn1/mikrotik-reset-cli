#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audit_log;
mod auth;
mod discovery;
mod fx;
mod gui;
mod local_config;
mod md5;
mod router_only;
mod routeros_api;
mod speedtest;
mod topology;
mod ui;
mod updater;

use audit_log::write_audit_log;
use discovery::{discover_detailed, discover_local_mikrotiks, FoundDevice};
use local_config::{
    default_config_path, load_local_config, reset_local_config, save_local_config, LocalConfig,
};
use routeros_api::{wait_until_online, RouterOsClient};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process;

fn help() {
    println!(
        "\
mikrotik-reset - Reset password & config MikroTik RouterOS (satset CLI + UI)

QUICK START:
  mikrotik-reset
  mikrotik-reset reset-password --host 192.168.88.1 --user admin --new-password baru
  mikrotik-reset reset-config   --host 192.168.88.1 --user admin --keep-users --yes
  mikrotik-reset reset-all      --host 192.168.88.1 --user admin --new-password baru --yes

SUBCOMMANDS:
  ui               Buka menu UI interaktif (default jika tanpa argumen)
  scan             Cari semua MikroTik di jaringan lokal (termasuk yang tidak muncul di Winbox)
  reset-password   Reset password user MikroTik
  reset-config     Reset konfigurasi MikroTik (/system/reset-configuration)
  reset-all        Reset SEMUA jaringan MikroTik lokal terhubung (konfirmasi 2x) + hapus lokal
  save-local       Simpan profil lokal
  clear-local      Hapus profil lokal

OPSI UTAMA:
  --host <IP>              IP/host MikroTik (default: 192.168.88.1)
  --hosts-file <PATH>      Batch banyak router dari file
  --port <PORT>            Port API (default: 8728 / 8729 jika --tls)
  --tls / --insecure       Aktifkan API-SSL & terima cert self-signed
  --user <USER>            Username login (default: admin)
  --password <PASS>        Password login (atau env MIKROTIK_PASSWORD / --password-stdin)
  --target-user <USER>     User target reset password (default: --user)
  --new-password <PASS>    Password baru (atau env MIKROTIK_NEW_PASSWORD)
  --no-defaults            Reset tanpa default config
  --keep-users             Pertahankan user saat reset config
  --backup-name <NAME>     Backup biner sebelum reset
  --export-rsc <PATH>      Export .rsc sebelum reset
  --run-after-reset <FILE> Script .rsc setelah reset
  --wait-online [SECS]     Tunggu router online lagi setelah reboot
  --profile <NAME>         Nama profil lokal (default: default)
  --encrypt-key <KEY>      Kunci enkripsi config lokal
  --log-file <PATH>        Simpan audit log JSONL
  --dry-run                Cek koneksi/user/script tanpa eksekusi
  --yes                    Langsung eksekusi tanpa konfirmasi
  -h, --help               Tampilkan bantuan singkat ini
"
    );
}

struct Args {
    cmd: String,
    h: Option<String>,
    hf: Option<PathBuf>,
    pt: Option<u16>,
    tls: bool,
    ins: bool,
    u: Option<String>,
    pw: Option<String>,
    pws: bool,
    to: u64,
    cp: PathBuf,
    pr: String,
    ek: Option<String>,
    lf: Option<PathBuf>,
    dry: bool,
    tu: Option<String>,
    np: Option<String>,
    nd: bool,
    ku: bool,
    sb: bool,
    bn: Option<String>,
    er: Option<PathBuf>,
    rar: Option<String>,
    wo: Option<u64>,
    yes: bool,
}

fn parse() -> Result<Args, String> {
    let mut it = env::args().skip(1).peekable();
    let cmd = match it.next() {
        Some(c) if c == "-h" || c == "--help" => {
            help();
            process::exit(0);
        }
        Some(c) if c == "--ui" => "ui".to_string(),
        Some(c) => c,
        None => "ui".to_string(),
    };

    let mut a = Args {
        cmd,
        h: None,
        hf: None,
        pt: None,
        tls: false,
        ins: false,
        u: None,
        pw: None,
        pws: false,
        to: 10,
        cp: default_config_path(),
        pr: "default".to_string(),
        ek: None,
        lf: None,
        dry: false,
        tu: None,
        np: None,
        nd: false,
        ku: false,
        sb: false,
        bn: None,
        er: None,
        rar: None,
        wo: None,
        yes: false,
    };

    while let Some(f) = it.next() {
        match f.as_str() {
            "-h" | "--help" => {
                help();
                process::exit(0);
            }
            "--host" => a.h = Some(nv(&mut it, "--host")?),
            "--hosts-file" => a.hf = Some(PathBuf::from(nv(&mut it, "--hosts-file")?)),
            "--port" => {
                let r = nv(&mut it, "--port")?;
                a.pt = Some(r.parse::<u16>().map_err(|_| format!("Port tidak valid: {r}"))?);
            }
            "--tls" => a.tls = true,
            "--insecure" => a.ins = true,
            "--user" => a.u = Some(nv(&mut it, "--user")?),
            "--password" => a.pw = Some(nv(&mut it, "--password")?),
            "--password-stdin" => a.pws = true,
            "--timeout" => {
                let r = nv(&mut it, "--timeout")?;
                a.to = r.parse::<u64>().map_err(|_| format!("Timeout tidak valid: {r}"))?;
            }
            "--config" => a.cp = PathBuf::from(nv(&mut it, "--config")?),
            "--profile" => a.pr = nv(&mut it, "--profile")?,
            "--encrypt-key" => a.ek = Some(nv(&mut it, "--encrypt-key")?),
            "--log-file" => a.lf = Some(PathBuf::from(nv(&mut it, "--log-file")?)),
            "--dry-run" => a.dry = true,
            "--target-user" => a.tu = Some(nv(&mut it, "--target-user")?),
            "--new-password" => a.np = Some(nv(&mut it, "--new-password")?),
            "--no-defaults" => a.nd = true,
            "--keep-users" => a.ku = true,
            "--skip-backup" => a.sb = true,
            "--backup-name" => a.bn = Some(nv(&mut it, "--backup-name")?),
            "--export-rsc" => a.er = Some(PathBuf::from(nv(&mut it, "--export-rsc")?)),
            "--run-after-reset" => a.rar = Some(nv(&mut it, "--run-after-reset")?),
            "--wait-online" => {
                if let Some(nx) = it.peek() {
                    if !nx.starts_with('-') {
                        let r = it.next().unwrap();
                        a.wo = Some(r.parse::<u64>().map_err(|_| format!("Nilai --wait-online tidak valid: {r}"))?);
                    } else {
                        a.wo = Some(120);
                    }
                } else {
                    a.wo = Some(120);
                }
            }
            "--yes" => a.yes = true,
            x => return Err(format!("Opsi tidak dikenal: {x}")),
        }
    }

    Ok(a)
}

fn nv(it: &mut impl Iterator<Item = String>, fl: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("Nilai untuk {fl} tidak diberikan"))
}

fn get_pw(a: &Args) -> Result<String, String> {
    if let Some(p) = &a.pw {
        return Ok(p.clone());
    }
    if a.pws {
        let mut b = String::new();
        io::stdin()
            .read_to_string(&mut b)
            .map_err(|e| format!("Gagal membaca password dari stdin: {e}"))?;
        return Ok(b.trim_end_matches(&['\r', '\n'][..]).to_string());
    }
    if let Ok(ep) = env::var("MIKROTIK_PASSWORD") {
        return Ok(ep);
    }
    Ok(String::new())
}

fn get_hosts(a: &Args, dh: &str) -> Result<Vec<String>, String> {
    if let Some(p) = &a.hf {
        let s = fs::read_to_string(p).map_err(|e| format!("Gagal membaca {}: {e}", p.display()))?;
        let hs: Vec<String> = s
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect();
        if hs.is_empty() {
            return Err(format!("File {} tidak memiliki host yang valid", p.display()));
        }
        return Ok(hs);
    }
    Ok(vec![dh.to_string()])
}

fn ok_yn(q: &str, ay: bool) -> bool {
    if ay {
        return true;
    }
    print!("{q} [y/N]: ");
    let _ = io::stdout().flush();
    let mut s = String::new();
    if io::stdin().read_line(&mut s).is_err() {
        return false;
    }
    matches!(s.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn confirm_2x(dsc: &str, ay: bool) -> bool {
    if ay {
        return true;
    }
    if !ok_yn(&format!("PERINGATAN [1/2]: Reset SEMUA ({dsc}). Lanjut?"), false) {
        return false;
    }
    print!("KONFIRMASI [2/2]: Ketik 'RESET' untuk eksekusi: ");
    let _ = io::stdout().flush();
    let mut s = String::new();
    if io::stdin().read_line(&mut s).is_err() {
        return false;
    }
    s.trim() == "RESET"
}

fn log_ev(a: &Args, h: &str, pt: u16, tls: bool, tu: Option<&str>, st: &str, dt: &str) {
    if let Some(lp) = &a.lf {
        if let Err(e) = write_audit_log(lp, h, pt, tls, &a.cmd, tu, a.dry, st, dt) {
            eprintln!("Peringatan: gagal menulis audit log: {e}");
        }
    }
}

fn run() -> Result<(), String> {
    let a = parse()?;
    let cfg = load_local_config(&a.cp, &a.pr, a.ek.as_deref())
        .map_err(|e| format!("Gagal membaca config lokal: {e}"))?;

    let tls = a.tls || cfg.tls.unwrap_or(false);
    let dh = a.h.clone().or(cfg.host).unwrap_or_else(|| "192.168.88.1".to_string());
    let pt = a.pt.or(cfg.port).unwrap_or(if tls { 8729 } else { 8728 });
    let u = a.u.clone().or(cfg.user).unwrap_or_else(|| "admin".to_string());

    match a.cmd.as_str() {
        "ui" => gui::run_gui(&a.cp, &a.pr, a.ek.as_deref()),
        "tui" => ui::run_interactive_ui(&a.cp, &a.pr, a.ek.as_deref()),
        "scan" => {
            let lp = get_pw(&a)?;
            println!("Memindai semua port, switch & subnet lokal (MNDP + ARP + DHCP + Route + Port Scan)...");
            let ds = discover_detailed(&dh, pt, a.to, tls, a.ins, &u, &lp);
            if ds.is_empty() {
                println!("Tidak ada MikroTik lokal yang terdeteksi.");
            } else {
                println!("Ditemukan {} MikroTik lokal:", ds.len());
                for d in &ds {
                    println!(" - {}", d.label());
                }
            }
            Ok(())
        }
        "save-local" => {
            let nc = LocalConfig {
                host: Some(dh.clone()),
                port: Some(pt),
                user: Some(u.clone()),
                tls: Some(tls),
                theme: None,
                sidebar_collapsed: None,
            };
            save_local_config(&a.cp, &a.pr, &nc, a.ek.as_deref())
                .map_err(|e| format!("Gagal menyimpan config lokal: {e}"))?;
            println!("Profil '{}' disimpan ({dh}:{pt}, user={u}, tls={tls})", a.pr);
            log_ev(&a, &dh, pt, tls, None, "ok", "save-local");
            Ok(())
        }
        "clear-local" => {
            if reset_local_config(&a.cp).map_err(|e| format!("Gagal menghapus config lokal: {e}"))? {
                println!("Config lokal {} dihapus.", a.cp.display());
            } else {
                println!("Config lokal {} tidak ditemukan.", a.cp.display());
            }
            log_ev(&a, &dh, pt, tls, None, "ok", "clear-local");
            Ok(())
        }
        "reset-password" | "reset-config" | "reset-all" => {
            let lp = get_pw(&a)?;
            let (hs, dev_map): (Vec<String>, Vec<FoundDevice>) = if a.cmd == "reset-all" && a.hf.is_none() {
                println!("Mencari semua jaringan MikroTik lokal (termasuk lintas port/switch)...");
                let ds = discover_detailed(&dh, pt, a.to, tls, a.ins, &u, &lp);
                for d in &ds {
                    if !d.api && !d.tls && d.winbox {
                        println!("[INFO] {} terdeteksi (Winbox:8291) tapi API (8728/8729) mati", d.ip);
                    }
                }
                let ips: Vec<String> = ds.iter().filter(|d| d.api || d.tls).map(|d| d.ip.clone()).collect();
                println!("Ditemukan {} perangkat siap reset: {}", ips.len(), ips.join(", "));
                (ips, ds)
            } else {
                (get_hosts(&a, &dh)?, Vec::new())
            };
            let np = a.np.clone().or_else(|| env::var("MIKROTIK_NEW_PASSWORD").ok());

            if matches!(a.cmd.as_str(), "reset-password" | "reset-all") && np.is_none() {
                return Err("--new-password (atau env MIKROTIK_NEW_PASSWORD) wajib diisi".to_string());
            }

            if a.cmd == "reset-all" && !a.dry {
                let dsc = format!("{} jaringan MikroTik lokal", hs.len());
                if !confirm_2x(&dsc, a.yes) {
                    println!("Dibatalkan.");
                    return Ok(());
                }
            } else if a.cmd == "reset-config" && !a.dry {
                let dsc = if hs.len() > 1 {
                    format!("{} router", hs.len())
                } else {
                    hs[0].clone()
                };
                if !ok_yn(&format!("PERINGATAN: Eksekusi '{}' pada {dsc}. Lanjut?", a.cmd), a.yes) {
                    println!("Dibatalkan.");
                    return Ok(());
                }
            }

            let mut fail = 0usize;
            for h in &hs {
                let (ep, et) = if let Some(d) = dev_map.iter().find(|x| &x.ip == h) {
                    if d.api && !tls {
                        (8728, false)
                    } else if d.tls {
                        (8729, true)
                    } else {
                        (pt, tls)
                    }
                } else {
                    (pt, tls)
                };
                match exec_host(&a, h, ep, et, &u, &lp, np.as_deref()) {
                    Ok(dt) => {
                        println!("[OK] {h}: {dt}");
                        log_ev(&a, h, ep, et, a.tu.as_deref().or(Some(&u)), "ok", &dt);
                    }
                    Err(e) => {
                        eprintln!("[ERROR] {h}: {e}");
                        log_ev(&a, h, ep, et, a.tu.as_deref().or(Some(&u)), "error", &e);
                        fail += 1;
                    }
                }
            }

            if a.cmd == "reset-all" && !a.dry && fail == 0 {
                if reset_local_config(&a.cp).map_err(|e| format!("Gagal menghapus config lokal: {e}"))? {
                    println!("Config lokal {} dihapus.", a.cp.display());
                }
            }

            if fail > 0 {
                return Err(format!("{fail} dari {} target gagal diproses", hs.len()));
            }
            Ok(())
        }
        x => Err(format!("Subcommand tidak dikenal: {x}. Gunakan --help untuk bantuan.")),
    }
}

fn exec_host(
    a: &Args,
    h: &str,
    pt: u16,
    tls: bool,
    u: &str,
    lp: &str,
    np: Option<&str>,
) -> Result<String, String> {
    let mut c = RouterOsClient::connect(h, pt, a.to, tls, a.ins)
        .map_err(|e| format!("Gagal terhubung ke {h}:{pt}: {e}"))?;
    c.login(u, lp)?;

    let tu = a.tu.as_deref().unwrap_or(u);

    if a.dry {
        if matches!(a.cmd.as_str(), "reset-password" | "reset-all") {
            let id = c.find_user_id(tu)?;
            println!("[DRY-RUN] {h}: user '{tu}' ditemukan (.id={id})");
        }
        if let Some(sc) = a.rar.as_deref() {
            if !c.check_file_exists(sc)? {
                return Err(format!("Script --run-after-reset '{sc}' tidak ditemukan di router"));
            }
            println!("[DRY-RUN] {h}: script '{sc}' tersedia");
        }
        return Ok("dry-run validasi berhasil".to_string());
    }

    if matches!(a.cmd.as_str(), "reset-config" | "reset-all") {
        if let Some(ep) = &a.er {
            let rsc = c.export_rsc("mikrotik-reset-precheck")?;
            let op = if a.hf.is_some() {
                PathBuf::from(format!("{}_{}", h.replace(':', "_"), ep.display()))
            } else {
                ep.clone()
            };
            fs::write(&op, rsc).map_err(|e| format!("Gagal menyimpan {}: {e}", op.display()))?;
            println!("Export disimpan ke {}", op.display());
        }
        if let Some(bn) = a.bn.as_deref() {
            c.save_backup(bn)?;
            println!("Backup '{bn}' dibuat di router.");
        }
    }

    if matches!(a.cmd.as_str(), "reset-password" | "reset-all") {
        let p = np.ok_or_else(|| "Password baru tidak tersedia".to_string())?;
        c.reset_user_password(tu, p)?;
    }

    if matches!(a.cmd.as_str(), "reset-config" | "reset-all") {
        c.reset_configuration(a.nd, a.ku, a.sb, a.rar.as_deref())?;
        if let Some(ws) = a.wo {
            println!("Menunggu {h}:{pt} online (maks {ws}s)...");
            let el = wait_until_online(h, pt, ws)?;
            return Ok(format!("reset selesai & online dalam {el}s"));
        }
        return Ok("perintah reset konfigurasi terkirim".to_string());
    }

    Ok(format!("password user '{tu}' berhasil di-reset"))
}

fn main() {
    updater::cleanup_old_exe();
    if let Err(e) = run() {
        eprintln!("Error: {e}");
        process::exit(1);
    }
}
