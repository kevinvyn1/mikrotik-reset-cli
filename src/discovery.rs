use crate::routeros_api::RouterOsClient;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub fn scan_mndp(secs: u64) -> Vec<String> {
    let mut ips = BTreeSet::new();
    let sk = match UdpSocket::bind("0.0.0.0:5678") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let _ = sk.set_read_timeout(Some(Duration::from_millis(350)));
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

fn prefix24(ip: &str) -> Option<[u8; 3]> {
    let p: Ipv4Addr = ip.split('/').next()?.trim().parse().ok()?;
    let o = p.octets();
    if o[0] == 127 || o[0] == 0 {
        return None;
    }
    Some([o[0], o[1], o[2]])
}

fn scan_subnet_api(
    nets: &[[u8; 3]],
    pt: u16,
    tls: bool,
    ins: bool,
) -> Vec<String> {
    let mut tgts = Vec::new();
    for &n in nets {
        for h in 1u8..=254u8 {
            tgts.push(Ipv4Addr::new(n[0], n[1], n[2], h));
        }
    }
    if tgts.is_empty() {
        return Vec::new();
    }

    let q = Arc::new(Mutex::new(tgts));
    let found = Arc::new(Mutex::new(BTreeSet::new()));
    let nw = 64usize.min(nets.len() * 64).max(1);
    let mut hs = Vec::with_capacity(nw);

    for _ in 0..nw {
        let q = Arc::clone(&q);
        let found = Arc::clone(&found);
        hs.push(thread::spawn(move || loop {
            let ip = {
                let mut g = q.lock().unwrap();
                g.pop()
            };
            let ip = match ip {
                Some(x) => x,
                None => break,
            };
            let sa = SocketAddr::new(IpAddr::V4(ip), pt);
            if TcpStream::connect_timeout(&sa, Duration::from_millis(250)).is_ok() {
                if RouterOsClient::connect(&ip.to_string(), pt, 2, tls, ins).is_ok() {
                    let mut f = found.lock().unwrap();
                    f.insert(ip.to_string());
                }
            }
        }));
    }

    for h in hs {
        let _ = h.join();
    }

    let g = found.lock().unwrap();
    g.iter().cloned().collect()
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
    let mut all = BTreeSet::new();
    let mut nets = BTreeSet::new();

    if let Some(p) = prefix24(seed) {
        nets.insert(p);
    }
    if let Some(lip) = local_v4() {
        let o = lip.octets();
        nets.insert([o[0], o[1], o[2]]);
    }
    nets.insert([192, 168, 88]);

    for ip in scan_mndp(2) {
        if let Some(p) = prefix24(&ip) {
            nets.insert(p);
        }
        all.insert(ip);
    }

    if let Ok(mut c) = RouterOsClient::connect(seed, pt, to, tls, ins) {
        all.insert(seed.to_string());
        if c.login(u, pw).is_ok() {
            if let Ok(nbs) = c.list_mikrotik_neighbors() {
                for ip in nbs {
                    if let Some(p) = prefix24(&ip) {
                        nets.insert(p);
                    }
                    all.insert(ip);
                }
            }
            if let Ok(addrs) = c.list_ip_addresses() {
                for a in addrs {
                    if let Some(p) = prefix24(&a) {
                        nets.insert(p);
                    }
                }
            }
        }
    }

    let nv: Vec<[u8; 3]> = nets.into_iter().collect();
    for ip in scan_subnet_api(&nv, pt, tls, ins) {
        all.insert(ip);
    }

    all.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mndp_scan_returns_without_panic() {
        let _ = scan_mndp(0);
    }

    #[test]
    fn prefix24_parses_cidr_and_skips_loopback() {
        assert_eq!(prefix24("192.168.88.1/24"), Some([192, 168, 88]));
        assert_eq!(prefix24("127.0.0.1"), None);
    }
}
