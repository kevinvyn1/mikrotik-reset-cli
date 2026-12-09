use crate::routeros_api::RouterOsClient;
use std::collections::BTreeSet;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub fn scan_mndp(secs: u64) -> Vec<String> {
    let mut ips = BTreeSet::new();
    let sock = match UdpSocket::bind("0.0.0.0:5678") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));
    let dl = Instant::now() + Duration::from_secs(secs);
    let mut buf = [0u8; 1500];

    while Instant::now() < dl {
        if let Ok((n, SocketAddr::V4(src))) = sock.recv_from(&mut buf) {
            if n >= 4 {
                ips.insert(src.ip().to_string());
            }
        }
    }
    ips.into_iter().collect()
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
    all.insert(seed.to_string());

    for ip in scan_mndp(3) {
        all.insert(ip);
    }

    if let Ok(mut c) = RouterOsClient::connect(seed, pt, to, tls, ins) {
        if c.login(u, pw).is_ok() {
            if let Ok(nbs) = c.list_mikrotik_neighbors() {
                for ip in nbs {
                    all.insert(ip);
                }
            }
        }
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
}
