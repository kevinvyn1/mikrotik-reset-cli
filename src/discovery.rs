use crate::routeros_api::RouterOsClient;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FoundDevice {
    pub ip: String,
    pub api: bool,
    pub tls: bool,
    pub winbox: bool,
}

impl FoundDevice {
    pub fn label(&self) -> String {
        let mut ps = Vec::new();
        if self.api {
            ps.push("API:8728");
        }
        if self.tls {
            ps.push("TLS:8729");
        }
        if self.winbox {
            ps.push("Winbox:8291");
        }
        if ps.is_empty() {
            self.ip.clone()
        } else {
            format!("{} [{}]", self.ip, ps.join(", "))
        }
    }
}

pub fn scan_mndp(secs: u64) -> Vec<String> {
    let mut ips = BTreeSet::new();
    let sk = match UdpSocket::bind("0.0.0.0:5678") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let _ = sk.set_read_timeout(Some(Duration::from_millis(300)));
    let dl = Instant::now() + Duration::from_secs(secs);
    let mut b = [0u8; 1500];

    while Instant::now() < dl {
        if let Ok((n, SocketAddr::V4(src))) = sk.recv_from(&mut b) {
            if n >= 4 {
                ips.insert(src.ip().to_string());
            }
        }
    }
    ips.into_iter().collect()
}

fn local_v4() -> Option<Ipv4Addr> {
    let sk = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sk.connect("8.8.8.8:80");
    match sk.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn is_priv_net(o: [u8; 3]) -> bool {
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn prefix24(ip: &str) -> Option<[u8; 3]> {
    let raw = ip.split('/').next()?.trim();
    if raw == "0.0.0.0" {
        return None;
    }
    let p: Ipv4Addr = raw.parse().ok()?;
    let o = p.octets();
    let n = [o[0], o[1], o[2]];
    if is_priv_net(n) {
        Some(n)
    } else {
        None
    }
}

fn add_net(nets: &mut BTreeSet<[u8; 3]>, ip: &str) {
    if let Some(p) = prefix24(ip) {
        nets.insert(p);
    }
}

fn probe_port(ip: Ipv4Addr, pt: u16) -> bool {
    let sa = SocketAddr::new(IpAddr::V4(ip), pt);
    TcpStream::connect_timeout(&sa, Duration::from_millis(220)).is_ok()
}

fn scan_subnets(nets: &[[u8; 3]], extra_ips: &[Ipv4Addr]) -> BTreeMap<String, FoundDevice> {
    let mut tgts = BTreeSet::new();
    for &n in nets {
        for h in 1u8..=254u8 {
            tgts.insert(Ipv4Addr::new(n[0], n[1], n[2], h));
        }
    }
    for &ip in extra_ips {
        tgts.insert(ip);
    }
    if tgts.is_empty() {
        return BTreeMap::new();
    }

    let list: Vec<Ipv4Addr> = tgts.into_iter().collect();
    let q = Arc::new(Mutex::new(list));
    let res = Arc::new(Mutex::new(BTreeMap::new()));
    let nw = 128usize.min(nets.len() * 32 + 16).max(16);
    let mut hs = Vec::with_capacity(nw);

    for _ in 0..nw {
        let q = Arc::clone(&q);
        let res = Arc::clone(&res);
        hs.push(thread::spawn(move || loop {
            let ip = {
                let mut g = q.lock().unwrap();
                g.pop()
            };
            let ip = match ip {
                Some(x) => x,
                None => break,
            };
            let api = probe_port(ip, 8728);
            let tls = probe_port(ip, 8729);
            let wb = probe_port(ip, 8291);
            if api || tls || wb {
                let s = ip.to_string();
                let mut g = res.lock().unwrap();
                g.insert(
                    s.clone(),
                    FoundDevice {
                        ip: s,
                        api,
                        tls,
                        winbox: wb,
                    },
                );
            }
        }));
    }

    for h in hs {
        let _ = h.join();
    }

    let g = res.lock().unwrap();
    g.clone()
}

pub fn discover_detailed(
    seed: &str,
    pt: u16,
    to: u64,
    tls: bool,
    ins: bool,
    u: &str,
    pw: &str,
) -> Vec<FoundDevice> {
    let mut nets = BTreeSet::new();
    let mut extras = Vec::new();

    for d in [
        [192, 168, 88],
        [192, 168, 1],
        [192, 168, 0],
        [192, 168, 2],
        [192, 168, 10],
        [192, 168, 20],
        [192, 168, 100],
        [10, 0, 0],
    ] {
        nets.insert(d);
    }

    add_net(&mut nets, seed);
    if let Ok(ip) = seed.parse::<Ipv4Addr>() {
        extras.push(ip);
    }
    if let Some(lip) = local_v4() {
        let o = lip.octets();
        if is_priv_net([o[0], o[1], o[2]]) {
            nets.insert([o[0], o[1], o[2]]);
        }
    }

    for ip in scan_mndp(2) {
        add_net(&mut nets, &ip);
        if let Ok(v4) = ip.parse::<Ipv4Addr>() {
            extras.push(v4);
        }
    }

    if let Ok(mut c) = RouterOsClient::connect(seed, pt, to, tls, ins) {
        if c.login(u, pw).is_ok() {
            for list in [
                c.list_mikrotik_neighbors().unwrap_or_default(),
                c.list_ip_addresses().unwrap_or_default(),
                c.list_arp_ips().unwrap_or_default(),
                c.list_dhcp_lease_ips().unwrap_or_default(),
                c.list_route_subnets().unwrap_or_default(),
            ] {
                for raw in list {
                    add_net(&mut nets, &raw);
                    if let Ok(v4) = raw.split('/').next().unwrap_or("").trim().parse::<Ipv4Addr>() {
                        let o = v4.octets();
                        if is_priv_net([o[0], o[1], o[2]]) {
                            extras.push(v4);
                        }
                    }
                }
            }
        }
    }

    let nv: Vec<[u8; 3]> = nets.into_iter().collect();
    let map = scan_subnets(&nv, &extras);
    map.into_values().collect()
}

pub fn discover_local_mikrotiks(
    seed: &str,
    pt: u16,
    to: u64,
    tls: bool,
    ins: bool,
    u: &str,
    pw: &str,
) -> Vec<String> {
    discover_detailed(seed, pt, to, tls, ins, u, pw)
        .into_iter()
        .filter(|d| d.api || d.tls)
        .map(|d| d.ip)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mndp_scan_returns_without_panic() {
        let _ = scan_mndp(0);
    }

    #[test]
    fn prefix24_parses_private_and_skips_public() {
        assert_eq!(prefix24("192.168.88.1/24"), Some([192, 168, 88]));
        assert_eq!(prefix24("10.10.20.5"), Some([10, 10, 20]));
        assert_eq!(prefix24("8.8.8.8"), None);
        assert_eq!(prefix24("127.0.0.1"), None);
    }
}
