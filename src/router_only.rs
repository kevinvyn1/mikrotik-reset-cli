use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::time::Duration;

pub fn detect_default_gateway() -> Option<String> {
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("cmd")
            .args(["/C", "route print 0.0.0.0"])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            for ln in txt.lines() {
                let cols: Vec<&str> = ln.split_whitespace().collect();
                if cols.len() >= 4 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
                    let gw = cols[2].trim();
                    if gw.contains('.') && gw != "0.0.0.0" && gw != "On-link" {
                        return Some(gw.to_string());
                    }
                }
            }
        }
        if let Ok(out) = Command::new("ipconfig").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for ln in txt.lines() {
                let lower = ln.to_ascii_lowercase();
                if lower.contains("default gateway") || lower.contains("gateway") {
                    if let Some((_, right)) = ln.split_once(':') {
                        let gw = right.trim();
                        if gw.contains('.') && !gw.contains(':') && gw != "0.0.0.0" {
                            return Some(gw.to_string());
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(out) = Command::new("sh").args(["-c", "ip route show default | awk '{print $3}'"]).output() {
            let gw = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if gw.contains('.') {
                return Some(gw);
            }
        }
    }
    None
}

pub fn probe_router_banner(ip: &str) -> String {
    for pt in [80u16, 8080, 443] {
        let addr: Option<SocketAddr> = format!("{ip}:{pt}")
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next());
        if let Some(a) = addr {
            if let Ok(mut s) = TcpStream::connect_timeout(&a, Duration::from_millis(450)) {
                if pt == 80 || pt == 8080 {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let req = format!("GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n");
                    let _ = s.write_all(req.as_bytes());
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let txt = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    for (kw, nm) in [
                        ("tp-link", "TP-Link Router"),
                        ("tplink", "TP-Link Router"),
                        ("zte", "ZTE Router"),
                        ("huawei", "Huawei Router"),
                        ("openwrt", "OpenWrt Router"),
                        ("luci", "OpenWrt Router"),
                        ("asus", "ASUS Router"),
                        ("tenda", "Tenda Router"),
                        ("fiberhome", "FiberHome ONT"),
                        ("mikrotik", "MikroTik Router"),
                        ("ubiquiti", "Ubiquiti Router"),
                    ] {
                        if txt.contains(kw) {
                            return nm.to_string();
                        }
                    }
                    return format!("Web Router (:{pt})");
                }
                return "HTTPS Router (:443)".to_string();
            }
        }
    }
    "Gateway Router".to_string()
}

pub fn router_only_block(router_ip: &str, user: &str, target_ip: &str, block: bool) -> Result<String, String> {
    let ssh_cmd = if block {
        format!(
            "iptables -I FORWARD -s {target_ip} -j DROP; iptables -I FORWARD -d {target_ip} -j DROP"
        )
    } else {
        format!(
            "iptables -D FORWARD -s {target_ip} -j DROP 2>/dev/null; iptables -D FORWARD -d {target_ip} -j DROP 2>/dev/null"
        )
    };

    if let Ok(out) = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=2",
            "-o",
            "StrictHostKeyChecking=no",
            &format!("{user}@{router_ip}"),
            &ssh_cmd,
        ])
        .output()
    {
        if out.status.success() {
            let act = if block { "diblokir" } else { "disambung" };
            return Ok(format!("{target_ip} {act} via SSH Router ({router_ip})"));
        }
    }

    #[cfg(windows)]
    {
        let rname_out = format!("MC_BLOCK_OUT_{target_ip}");
        let rname_in = format!("MC_BLOCK_IN_{target_ip}");
        if block {
            let _ = Command::new("netsh")
                .args([
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={rname_out}"),
                    "dir=out",
                    "action=block",
                    &format!("remoteip={target_ip}"),
                ])
                .output();
            let o2 = Command::new("netsh")
                .args([
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={rname_in}"),
                    "dir=in",
                    "action=block",
                    &format!("remoteip={target_ip}"),
                ])
                .output()
                .map_err(|e| format!("Firewall error: {e}"))?;
            if o2.status.success() {
                return Ok(format!(
                    "{target_ip} diputus di Firewall OS lokal (Router {router_ip} tidak buka SSH)"
                ));
            }
        } else {
            let _ = Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={rname_out}")])
                .output();
            let _ = Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={rname_in}")])
                .output();
            return Ok(format!("{target_ip} disambung kembali di Firewall OS lokal"));
        }
    }

    Err(format!(
        "Router {router_ip} tidak membuka SSH (port 22) untuk blokir remote."
    ))
}

pub fn router_only_enhance(router_ip: &str, user: &str) -> Result<Vec<String>, String> {
    let mut logs = Vec::new();
    if let Ok(out) = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=2",
            "-o",
            "StrictHostKeyChecking=no",
            &format!("{user}@{router_ip}"),
            "tc qdisc del dev br-lan root 2>/dev/null; tc qdisc del dev eth0 root 2>/dev/null; true",
        ])
        .output()
    {
        if out.status.success() {
            logs.push(format!("Hapus limit tc di router {router_ip} via SSH"));
        }
    }

    #[cfg(windows)]
    {
        let _ = Command::new("ipconfig").arg("/flushdns").output();
        logs.push("Flush DNS cache OS".to_string());
        let _ = Command::new("netsh")
            .args(["int", "tcp", "set", "global", "autotuninglevel=normal"])
            .output();
        logs.push("TCP Auto-Tuning diset ke normal (optimal)".to_string());
    }

    if logs.is_empty() {
        logs.push("Optimasi lokal selesai".to_string());
    }
    Ok(logs)
}
