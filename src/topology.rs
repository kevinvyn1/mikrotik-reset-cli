use crate::discovery::{classify_device, discover_detailed, local_v4, DeviceKind};
use crate::router_only::{detect_default_gateway, probe_router_banner};
use crate::routeros_api::RouterOsClient;
use std::collections::{BTreeMap, HashMap};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct TopoNode {
    pub id: String,
    pub title: String,
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub kind: String,
    pub iface: String,
    pub is_client: bool,
    pub is_mobile: bool,
    pub blocked: bool,
}

#[derive(Debug, Clone)]
pub struct TopoBranch {
    pub iface_id: String,
    pub iface: String,
    pub up: bool,
    pub disabled: bool,
    pub children: Vec<TopoNode>,
}

#[derive(Debug, Clone)]
pub struct TopoTree {
    pub root_title: String,
    pub root_ip: String,
    pub client_ip: String,
    pub branches: Vec<TopoBranch>,
}

fn looks_mobile(hostname: &str, iface: &str) -> bool {
    let h = hostname.to_ascii_lowercase();
    let i = iface.to_ascii_lowercase();
    i.contains("wlan")
        || i.contains("wifi")
        || h.contains("iphone")
        || h.contains("ipad")
        || h.contains("galaxy")
        || h.contains("pixel")
        || h.contains("redmi")
        || h.contains("poco")
        || h.contains("xiaomi")
        || h.contains("oppo")
        || h.contains("vivo")
        || h.contains("realme")
        || h.contains("android")
}

pub fn fetch_live_topology(
    host: &str,
    pt: u16,
    tls: bool,
    router_only: bool,
    u: &str,
    pw: &str,
) -> Result<TopoTree, String> {
    if !router_only {
        if let Ok(mut c) = RouterOsClient::connect_hybrid(host, pt, 2, tls, true, u, pw) {
            return build_from_router(&mut c, host);
        }
    }

    let gw = detect_default_gateway().unwrap_or_else(|| host.to_string());
    let ds = discover_detailed(&gw, pt, 2, tls, tls, u, pw);
    if !router_only {
        for d in &ds {
            if d.api || d.tls || d.web || d.telnet {
                if let Ok(mut c) = RouterOsClient::connect_hybrid(&d.ip, pt, 2, tls, true, u, pw) {
                    return build_from_router(&mut c, &d.ip);
                }
            }
        }
    }

    Ok(build_local_fallback(&gw, &ds))
}

fn build_from_router(c: &mut RouterOsClient, host: &str) -> Result<TopoTree, String> {
    let (rid, rbd) = c.get_system_info();
    let root_title = if rbd.is_empty() {
        rid
    } else {
        format!("{rid} ({rbd})")
    };
    let my_ip = local_v4().map(|x| x.to_string()).unwrap_or_default();

    let ifs = c.list_interfaces_full().unwrap_or_default();
    let nbs = c.list_neighbors_full().unwrap_or_default();
    let arps = c.list_arp_entries().unwrap_or_default();
    let leases = c.list_dhcp_leases_full().unwrap_or_default();
    let wclients = c.list_wireless_clients();
    let blocked_ips = c.list_blocked_ips();

    let mut lease_by_ip: HashMap<String, (String, String)> = HashMap::new();
    let mut lease_by_mac: HashMap<String, (String, String)> = HashMap::new();
    for (ip, mac, hn) in leases {
        lease_by_ip.insert(ip.clone(), (mac.clone(), hn.clone()));
        if !mac.is_empty() {
            lease_by_mac.insert(mac.to_ascii_uppercase(), (ip, hn));
        }
    }

    let mut bmap: BTreeMap<String, TopoBranch> = BTreeMap::new();
    for (id, nm, tp, rn, dis) in ifs {
        if tp == "ether" || tp == "bridge" || tp == "wlan" || tp == "wifi" || tp == "vlan" {
            bmap.insert(
                nm.clone(),
                TopoBranch {
                    iface_id: id,
                    iface: nm,
                    up: rn,
                    disabled: dis,
                    children: Vec::new(),
                },
            );
        }
    }

    for (iface, mac, sig) in wclients {
        let key = if iface.is_empty() { "wlan1".to_string() } else { iface };
        let br = bmap.entry(key.clone()).or_insert_with(|| TopoBranch {
            iface_id: String::new(),
            iface: key.clone(),
            up: true,
            disabled: false,
            children: Vec::new(),
        });
        let (ip, hn) = lease_by_mac
            .get(&mac.to_ascii_uppercase())
            .cloned()
            .unwrap_or_default();
        let ttl = if !hn.is_empty() {
            hn.clone()
        } else if !ip.is_empty() {
            ip.clone()
        } else {
            mac.clone()
        };
        let kind_str = if sig.is_empty() {
            "Mobile / Wireless".to_string()
        } else {
            format!("Wireless ({sig})")
        };
        br.children.push(TopoNode {
            id: format!("wl:{key}:{mac}"),
            title: ttl,
            ip: ip.clone(),
            mac,
            hostname: hn,
            kind: kind_str,
            iface: key,
            is_client: !my_ip.is_empty() && ip == my_ip,
            is_mobile: true,
            blocked: blocked_ips.contains(&ip),
        });
    }

    for (ip, id, pf, bd, iface) in nbs {
        let kind = classify_device(&pf, &bd, false, false, false);
        let key = if iface.is_empty() { "unknown".to_string() } else { iface };
        let br = bmap.entry(key.clone()).or_insert_with(|| TopoBranch {
            iface_id: String::new(),
            iface: key.clone(),
            up: true,
            disabled: false,
            children: Vec::new(),
        });
        let (mac, hn) = lease_by_ip.get(&ip).cloned().unwrap_or_default();
        let ttl = if !id.is_empty() {
            id.clone()
        } else if !hn.is_empty() {
            hn.clone()
        } else {
            ip.clone()
        };
        let mob = looks_mobile(&hn, &key);
        br.children.push(TopoNode {
            id: format!("nb:{key}:{ip}:{ttl}"),
            title: ttl,
            ip: ip.clone(),
            mac,
            hostname: if !hn.is_empty() { hn } else { id },
            kind: kind.as_str().to_string(),
            iface: key,
            is_client: !my_ip.is_empty() && ip == my_ip,
            is_mobile: mob,
            blocked: blocked_ips.contains(&ip),
        });
    }

    for (ip, iface) in arps {
        let key = if iface.is_empty() { "bridge-lan".to_string() } else { iface };
        let br = bmap.entry(key.clone()).or_insert_with(|| TopoBranch {
            iface_id: String::new(),
            iface: key.clone(),
            up: true,
            disabled: false,
            children: Vec::new(),
        });
        let dup = br.children.iter().any(|n| n.ip == ip);
        if !dup {
            let is_c = !my_ip.is_empty() && ip == my_ip;
            let (mac, hn) = lease_by_ip.get(&ip).cloned().unwrap_or_default();
            let mob = !is_c && looks_mobile(&hn, &key);
            let ttl = if is_c {
                "Client OS (Ini)".to_string()
            } else if !hn.is_empty() {
                hn.clone()
            } else {
                ip.clone()
            };
            let is_blk = blocked_ips.contains(&ip);
            br.children.push(TopoNode {
                id: format!("arp:{key}:{ip}"),
                title: ttl,
                ip,
                mac,
                hostname: hn,
                kind: if is_c {
                    "Client OS".to_string()
                } else if mob {
                    "Mobile / Wireless".to_string()
                } else {
                    DeviceKind::SwitchAp.as_str().to_string()
                },
                iface: key,
                is_client: is_c,
                is_mobile: mob,
                blocked: is_blk,
            });
        }
    }

    for bip in blocked_ips {
        let already = bmap.values().any(|b| b.children.iter().any(|n| n.ip == bip));
        if !already {
            let br = bmap.entry("bridge-lan".to_string()).or_insert_with(|| TopoBranch {
                iface_id: String::new(),
                iface: "bridge-lan".to_string(),
                up: true,
                disabled: false,
                children: Vec::new(),
            });
            let (mac, hn) = lease_by_ip.get(&bip).cloned().unwrap_or_default();
            br.children.push(TopoNode {
                id: format!("blk:{bip}"),
                title: if hn.is_empty() { bip.clone() } else { hn.clone() },
                ip: bip,
                mac,
                hostname: hn,
                kind: "Blocked Client".to_string(),
                iface: "bridge-lan".to_string(),
                is_client: false,
                is_mobile: false,
                blocked: true,
            });
        }
    }

    let branches: Vec<TopoBranch> = bmap
        .into_values()
        .filter(|b| b.up || b.disabled || !b.children.is_empty())
        .collect();

    Ok(TopoTree {
        root_title,
        root_ip: host.to_string(),
        client_ip: my_ip,
        branches,
    })
}

fn build_local_fallback(host: &str, ds: &[crate::discovery::FoundDevice]) -> TopoTree {
    let my_ip = local_v4().map(|x| x.to_string()).unwrap_or_default();
    let mut children = Vec::new();
    for d in ds {
        children.push(TopoNode {
            id: format!("loc:{}", d.ip),
            title: if d.identity.is_empty() { d.ip.clone() } else { d.identity.clone() },
            ip: d.ip.clone(),
            mac: String::new(),
            hostname: d.identity.clone(),
            kind: d.kind.as_str().to_string(),
            iface: "local-lan".to_string(),
            is_client: false,
            is_mobile: false,
            blocked: false,
        });
    }

    if let Ok(out) = Command::new("arp").arg("-a").output() {
        let txt = String::from_utf8_lossy(&out.stdout);
        for ln in txt.lines() {
            let cols: Vec<&str> = ln.split_whitespace().collect();
            if cols.len() >= 2 {
                let ip = cols[0].trim();
                let mac = cols[1].trim();
                if ip.contains('.') && !ip.starts_with("224.") && !ip.starts_with("239.") && !ip.ends_with(".255") {
                    if !children.iter().any(|c| c.ip == ip) {
                        children.push(TopoNode {
                            id: format!("arp_os:{ip}"),
                            title: ip.to_string(),
                            ip: ip.to_string(),
                            mac: mac.to_string(),
                            hostname: String::new(),
                            kind: "Local / Wireless".to_string(),
                            iface: "local-lan".to_string(),
                            is_client: !my_ip.is_empty() && ip == my_ip,
                            is_mobile: true,
                            blocked: false,
                        });
                    }
                }
            }
        }
    }

    if !my_ip.is_empty() && !children.iter().any(|c| c.ip == my_ip) {
        children.push(TopoNode {
            id: format!("self:{my_ip}"),
            title: "Client OS (Ini)".to_string(),
            ip: my_ip.clone(),
            mac: String::new(),
            hostname: "localhost".to_string(),
            kind: "Client OS".to_string(),
            iface: "local-lan".to_string(),
            is_client: true,
            is_mobile: false,
            blocked: false,
        });
    }

    let banner = probe_router_banner(host);
    TopoTree {
        root_title: banner,
        root_ip: host.to_string(),
        client_ip: my_ip,
        branches: vec![TopoBranch {
            iface_id: String::new(),
            iface: "lan".to_string(),
            up: true,
            disabled: false,
            children,
        }],
    }
}
