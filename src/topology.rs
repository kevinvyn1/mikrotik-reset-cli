use crate::discovery::{classify_device, local_v4, DeviceKind};
use crate::routeros_api::RouterOsClient;
use std::collections::{BTreeMap, HashMap};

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

pub fn fetch_live_topology(
    host: &str,
    pt: u16,
    tls: bool,
    u: &str,
    pw: &str,
) -> Result<TopoTree, String> {
    let mut c = RouterOsClient::connect(host, pt, 10, tls, tls)
        .map_err(|e| format!("Koneksi topology gagal: {e}"))?;
    c.login(u, pw)?;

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

    let mut lease_map: HashMap<String, (String, String)> = HashMap::new();
    for (ip, mac, hn) in leases {
        lease_map.insert(ip, (mac, hn));
    }

    let mut bmap: BTreeMap<String, TopoBranch> = BTreeMap::new();
    for (id, nm, tp, rn, dis) in ifs {
        if tp == "ether" || tp == "bridge" || tp == "wlan" || tp == "vlan" {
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
        let (mac, hn) = lease_map.get(&ip).cloned().unwrap_or_default();
        let ttl = if !id.is_empty() {
            id.clone()
        } else if !hn.is_empty() {
            hn.clone()
        } else {
            ip.clone()
        };
        br.children.push(TopoNode {
            id: format!("nb:{key}:{ip}:{ttl}"),
            title: ttl,
            ip: ip.clone(),
            mac,
            hostname: if !hn.is_empty() { hn } else { id },
            kind: kind.as_str().to_string(),
            iface: key,
            is_client: !my_ip.is_empty() && ip == my_ip,
            blocked: false,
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
            let (mac, hn) = lease_map.get(&ip).cloned().unwrap_or_default();
            let ttl = if is_c {
                "Client OS (Ini)".to_string()
            } else if !hn.is_empty() {
                hn.clone()
            } else {
                ip.clone()
            };
            br.children.push(TopoNode {
                id: format!("arp:{key}:{ip}"),
                title: ttl,
                ip,
                mac,
                hostname: hn,
                kind: if is_c {
                    "Client OS".to_string()
                } else {
                    DeviceKind::SwitchAp.as_str().to_string()
                },
                iface: key,
                is_client: is_c,
                blocked: false,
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
