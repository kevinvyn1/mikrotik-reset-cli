use crate::routeros_api::RouterOsClient;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceKind {
    MikroTikRouter,
    MikroTikSwitch,
    Router,
    SwitchAp,
}

impl DeviceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceKind::MikroTikRouter => "MikroTik Router",
            DeviceKind::MikroTikSwitch => "MikroTik Switch",
            DeviceKind::Router => "Router",
            DeviceKind::SwitchAp => "Switch / AP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundDevice {
    pub ip: String,
    pub identity: String,
    pub board: String,
    pub kind: DeviceKind,
    pub api: bool,
    pub tls: bool,
    pub winbox: bool,
    pub web: bool,
    pub telnet: bool,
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
        if self.web {
            ps.push("REST/Web:80/443");
        }
        if self.telnet {
            ps.push("Telnet:23");
        }
        if self.winbox {
            ps.push("Winbox:8291");
        }
        let nm = if self.identity.is_empty() {
            self.ip.clone()
        } else {
            format!("{} ({})", self.ip, self.identity)
        };
        format!("[{}] {} [{}]", self.kind.as_str(), nm, ps.join(", "))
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

pub fn local_v4() -> Option<Ipv4Addr> {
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
    TcpStream::connect_timeout(&sa, Duration::from_millis(200)).is_ok()
}

pub fn classify_device(platform: &str, board: &str, api: bool, tls: bool, winbox: bool) -> DeviceKind {
    let p = platform.to_ascii_lowercase();
    let b = board.to_ascii_lowercase();
    let is_mt = api || tls || winbox || p.contains("mikrotik");
    if is_mt {
        if b.contains("crs") || b.contains("css") || p.contains("swos") || b.contains("switch") {
            DeviceKind::MikroTikSwitch
        } else {
            DeviceKind::MikroTikRouter
        }
    } else if b.contains("switch") || p.contains("switch") {
        DeviceKind::SwitchAp
    } else {
        DeviceKind::Router
    }
}

fn scan_subnets(
    nets: &[[u8; 3]],
    extra_ips: &[Ipv4Addr],
    meta: &BTreeMap<String, (String, String, String)>,
) -> BTreeMap<String, FoundDevice> {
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
            let web = (api || tls || wb) && (probe_port(ip, 443) || probe_port(ip, 80));
            let tel = (api || tls || wb) && probe_port(ip, 23);
            if api || tls || wb {
                let s = ip.to_string();
                let mut g = res.lock().unwrap();
                g.insert(s.clone(), (s, api, tls, wb, web, tel));
            }
        }));
    }

    for h in hs {
        let _ = h.join();
    }

    let raw_map = res.lock().unwrap();
    let mut out = BTreeMap::new();
    for (ip, (_, api, tls, winbox, web, telnet)) in raw_map.iter() {
        let (id, pf, bd) = meta.get(ip).cloned().unwrap_or_default();
        let kind = classify_device(&pf, &bd, *api, *tls, *winbox);
        out.insert(
            ip.clone(),
            FoundDevice {
                ip: ip.clone(),
                identity: id,
                board: bd,
                kind,
                api: *api,
                tls: *tls,
                winbox: *winbox,
                web: *web,
                telnet: *telnet,
            },
        );
    }
    out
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
    let mut meta: BTreeMap<String, (String, String, String)> = BTreeMap::new();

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
            let (sid, sbd) = c.get_system_info();
            meta.insert(seed.to_string(), (sid, "MikroTik".to_string(), sbd));

            if let Ok(nbs) = c.list_neighbors_full() {
                for (ip, id, pf, bd, _) in nbs {
                    if !ip.is_empty() {
                        add_net(&mut nets, &ip);
                        if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                            extras.push(v4);
                        }
                        meta.insert(ip, (id, pf, bd));
                    }
                }
            }

            for list in [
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
    let mut map = scan_subnets(&nv, &extras, &meta);

    for (ip, (id, pf, bd)) in meta {
        if !map.contains_key(&ip) && !ip.is_empty() && !ip.contains(':') {
            let kind = classify_device(&pf, &bd, false, false, false);
            map.insert(
                ip.clone(),
                FoundDevice {
                    ip,
                    identity: id,
                    board: bd,
                    kind,
                    api: false,
                    tls: false,
                    winbox: false,
                    web: false,
                    telnet: false,
                },
            );
        }
    }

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

    #[test]
    fn classifies_mikrotik_switch_vs_router() {
        assert_eq!(classify_device("MikroTik", "CRS326-24G-2S+", true, false, true), DeviceKind::MikroTikSwitch);
        assert_eq!(classify_device("MikroTik", "RB750Gr3", true, false, true), DeviceKind::MikroTikRouter);
    }
}
