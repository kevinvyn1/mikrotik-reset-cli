use crate::md5::{decode_hex, md5_hex};
use native_tls::{TlsConnector, TlsStream};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sentence {
    pub reply: String,
    pub attrs: HashMap<String, String>,
}

enum ApiStream {
    Plain(TcpStream),
    Tls(TlsStream<TcpStream>),
}

impl Read for ApiStream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            ApiStream::Plain(s) => s.read(b),
            ApiStream::Tls(s) => s.read(b),
        }
    }
}

impl Write for ApiStream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            ApiStream::Plain(s) => s.write(b),
            ApiStream::Tls(s) => s.write(b),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            ApiStream::Plain(s) => s.flush(),
            ApiStream::Tls(s) => s.flush(),
        }
    }
}

pub struct RouterOsClient {
    s: ApiStream,
}

impl RouterOsClient {
    pub fn connect(h: &str, pt: u16, to: u64, tls: bool, ins: bool) -> io::Result<Self> {
        let a = format!("{h}:{pt}")
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid host address"))?;

        let d = Duration::from_secs(to);
        let tcp = TcpStream::connect_timeout(&a, d)?;
        tcp.set_read_timeout(Some(d))?;
        tcp.set_write_timeout(Some(d))?;

        let s = if tls {
            let c = TlsConnector::builder()
                .danger_accept_invalid_certs(ins)
                .danger_accept_invalid_hostnames(ins)
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TLS init error: {e}")))?;
            let ts = c
                .connect(h, tcp)
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("TLS handshake failed: {e}")))?;
            ApiStream::Tls(ts)
        } else {
            ApiStream::Plain(tcp)
        };

        Ok(Self { s })
    }

    pub fn login(&mut self, u: &str, pw: &str) -> Result<(), String> {
        let w = vec![
            "/login".to_string(),
            format!("=name={u}"),
            format!("=password={pw}"),
        ];
        let r = self.execute(&w)?;
        if let Some(t) = r.iter().find(|x| x.reply == "!trap" || x.reply == "!fatal") {
            let msg = t
                .attrs
                .get("message")
                .cloned()
                .unwrap_or_else(|| "Authentication failed".to_string());
            return Err(msg);
        }

        if let Some(dn) = r.iter().find(|x| x.reply == "!done") {
            if let Some(ch) = dn.attrs.get("ret") {
                return self.login_md5(u, pw, ch);
            }
            return Ok(());
        }
        Err("Unexpected login response from RouterOS".to_string())
    }

    fn login_md5(&mut self, u: &str, pw: &str, ch_hx: &str) -> Result<(), String> {
        let ch = decode_hex(ch_hx)?;
        let mut p = Vec::with_capacity(1 + pw.len() + ch.len());
        p.push(0x00);
        p.extend_from_slice(pw.as_bytes());
        p.extend_from_slice(&ch);
        let res = md5_hex(&p);

        let w = vec![
            "/login".to_string(),
            format!("=name={u}"),
            format!("=response=00{res}"),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        Ok(())
    }

    pub fn find_user_id(&mut self, tu: &str) -> Result<String, String> {
        let w = vec![
            "/user/print".to_string(),
            format!("?name={tu}"),
            "=.proplist=.id,name".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;

        for x in r {
            if x.reply == "!re" {
                if let Some(id) = x.attrs.get(".id") {
                    return Ok(id.clone());
                }
            }
        }
        Err(format!("User '{tu}' not found on MikroTik"))
    }

    pub fn check_file_exists(&mut self, fnm: &str) -> Result<bool, String> {
        let w = vec![
            "/file/print".to_string(),
            format!("?name={fnm}"),
            "=.proplist=.id,name".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        Ok(r.iter().any(|x| x.reply == "!re"))
    }

    pub fn list_mikrotik_neighbors(&mut self) -> Result<Vec<String>, String> {
        let w = vec![
            "/ip/neighbor/print".to_string(),
            "=.proplist=address,platform".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        let mut out = Vec::new();
        for x in r {
            if x.reply == "!re" {
                let pf = x.attrs.get("platform").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if pf.is_empty() || pf.contains("mikrotik") {
                    if let Some(ip) = x.attrs.get("address") {
                        if !ip.is_empty() && !ip.contains(':') {
                            out.push(ip.clone());
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn list_neighbors_full(&mut self) -> Result<Vec<(String, String, String, String, String)>, String> {
        let w = vec![
            "/ip/neighbor/print".to_string(),
            "=.proplist=address,identity,platform,board,interface-name".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        let mut out = Vec::new();
        for x in r {
            if x.reply == "!re" {
                let ip = x.attrs.get("address").cloned().unwrap_or_default();
                let id = x.attrs.get("identity").cloned().unwrap_or_default();
                let pf = x.attrs.get("platform").cloned().unwrap_or_default();
                let bd = x.attrs.get("board").cloned().unwrap_or_default();
                let iface = x.attrs.get("interface-name").cloned().unwrap_or_default();
                if !ip.is_empty() || !id.is_empty() {
                    out.push((ip, id, pf, bd, iface));
                }
            }
        }
        Ok(out)
    }

    pub fn get_system_info(&mut self) -> (String, String) {
        let id = self
            .collect_prop("/system/identity/print", "name")
            .ok()
            .and_then(|v| v.into_iter().next())
            .unwrap_or_else(|| "MikroTik".to_string());
        let bd = self
            .collect_prop("/system/resource/print", "board-name")
            .ok()
            .and_then(|v| v.into_iter().next())
            .unwrap_or_default();
        (id, bd)
    }

    pub fn get_health_metrics(&mut self) -> Result<(u8, u8, String), String> {
        let w = vec![
            "/system/resource/print".to_string(),
            "=.proplist=cpu-load,free-memory,total-memory,uptime".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        for x in r {
            if x.reply == "!re" {
                let cpu = x
                    .attrs
                    .get("cpu-load")
                    .and_then(|v| v.parse::<u8>().ok())
                    .unwrap_or(0);
                let free = x
                    .attrs
                    .get("free-memory")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let tot = x
                    .attrs
                    .get("total-memory")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1)
                    .max(1);
                let used_pct = ((tot.saturating_sub(free) * 100) / tot) as u8;
                let up = x.attrs.get("uptime").cloned().unwrap_or_else(|| "-".to_string());
                return Ok((cpu, used_pct, up));
            }
        }
        Err("Resource tidak tersedia".to_string())
    }

    pub fn reboot_router(&mut self) -> Result<(), String> {
        match self.execute(&["/system/reboot".to_string()]) {
            Ok(r) => chk_trap(&r),
            Err(e) if e.contains("UnexpectedEof") || e.contains("connection") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn shutdown_router(&mut self) -> Result<(), String> {
        match self.execute(&["/system/shutdown".to_string()]) {
            Ok(r) => chk_trap(&r),
            Err(e) if e.contains("UnexpectedEof") || e.contains("connection") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn list_arp_entries(&mut self) -> Result<Vec<(String, String)>, String> {
        let w = vec![
            "/ip/arp/print".to_string(),
            "=.proplist=address,interface".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        let mut out = Vec::new();
        for x in r {
            if x.reply == "!re" {
                let ip = x.attrs.get("address").cloned().unwrap_or_default();
                let iface = x.attrs.get("interface").cloned().unwrap_or_default();
                if !ip.is_empty() && !ip.contains(':') {
                    out.push((ip, iface));
                }
            }
        }
        Ok(out)
    }

    pub fn enhance_internet(&mut self, client_ip: Option<&str>) -> Result<Vec<String>, String> {
        let mut log = Vec::new();

        if let Ok(qs) = self.collect_prop("/queue/simple/print", ".id") {
            let cnt = qs.len();
            for id in qs {
                let _ = self.execute(&["/queue/simple/remove".to_string(), format!("=.id={id}")]);
            }
            if cnt > 0 {
                log.push(format!("Hapus {cnt} simple queue limit"));
            }
        }

        if let Ok(qt) = self.collect_prop("/queue/tree/print", ".id") {
            let cnt = qt.len();
            for id in qt {
                let _ = self.execute(&["/queue/tree/remove".to_string(), format!("=.id={id}")]);
            }
            if cnt > 0 {
                log.push(format!("Hapus {cnt} queue tree limit"));
            }
        }

        if let Ok(hp) = self.collect_prop("/ip/hotspot/user/profile/print", ".id") {
            for id in hp {
                let _ = self.execute(&[
                    "/ip/hotspot/user/profile/set".to_string(),
                    format!("=.id={id}"),
                    "=rate-limit=".to_string(),
                ]);
            }
            log.push("Hapus rate-limit profil Hotspot".to_string());
        }

        let _ = self.execute(&[
            "/ip/dns/set".to_string(),
            "=servers=1.1.1.1,8.8.8.8".to_string(),
            "=allow-remote-requests=yes".to_string(),
            "=cache-size=4096KiB".to_string(),
        ]);
        log.push("DNS dioptimasi (1.1.1.1, 8.8.8.8 + cache 4MB)".to_string());

        let _ = ignore_dup_err(chk_trap(&self.execute(&[
            "/ip/firewall/filter/add".to_string(),
            "=chain=forward".to_string(),
            "=action=fasttrack-connection".to_string(),
            "=connection-state=established,related".to_string(),
            "=place-before=0".to_string(),
        ])?));
        let _ = ignore_dup_err(chk_trap(&self.execute(&[
            "/ip/firewall/filter/add".to_string(),
            "=chain=forward".to_string(),
            "=action=accept".to_string(),
            "=connection-state=established,related".to_string(),
            "=place-before=1".to_string(),
        ])?));
        log.push("FastTrack Connection diaktifkan".to_string());

        if let Some(ip) = client_ip {
            let _ = ignore_dup_err(chk_trap(&self.execute(&[
                "/ip/firewall/mangle/add".to_string(),
                "=chain=prerouting".to_string(),
                format!("=src-address={ip}"),
                "=action=mark-packet".to_string(),
                "=new-packet-mark=vip-client".to_string(),
                "=passthrough=yes".to_string(),
            ])?));
            let _ = ignore_dup_err(chk_trap(&self.execute(&[
                "/ip/firewall/mangle/add".to_string(),
                "=chain=postrouting".to_string(),
                format!("=dst-address={ip}"),
                "=action=mark-packet".to_string(),
                "=new-packet-mark=vip-client".to_string(),
                "=passthrough=yes".to_string(),
            ])?));
            let _ = ignore_dup_err(chk_trap(&self.execute(&[
                "/queue/tree/add".to_string(),
                "=name=vip-client-priority".to_string(),
                "=parent=global".to_string(),
                "=packet-mark=vip-client".to_string(),
                "=priority=1".to_string(),
            ])?));
            log.push(format!("Client OS ({ip}) diprioritaskan (Priority 1)"));
        }

        Ok(log)
    }

    pub fn list_ip_addresses(&mut self) -> Result<Vec<String>, String> {
        self.collect_prop("/ip/address/print", "address")
    }

    pub fn list_arp_ips(&mut self) -> Result<Vec<String>, String> {
        self.collect_prop("/ip/arp/print", "address")
    }

    pub fn list_dhcp_lease_ips(&mut self) -> Result<Vec<String>, String> {
        self.collect_prop("/ip/dhcp-server/lease/print", "address")
    }

    pub fn list_route_subnets(&mut self) -> Result<Vec<String>, String> {
        let mut out = self.collect_prop("/ip/route/print", "dst-address")?;
        let gws = self.collect_prop("/ip/route/print", "gateway")?;
        out.extend(gws);
        Ok(out)
    }

    pub fn list_interfaces(&mut self) -> Result<Vec<(String, String, bool)>, String> {
        let w = vec![
            "/interface/print".to_string(),
            "=.proplist=name,type,running".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        let mut out = Vec::new();
        for x in r {
            if x.reply == "!re" {
                let nm = x.attrs.get("name").cloned().unwrap_or_default();
                let tp = x.attrs.get("type").cloned().unwrap_or_default();
                let rn = x.attrs.get("running").map(|v| v == "true").unwrap_or(false);
                if !nm.is_empty() {
                    out.push((nm, tp, rn));
                }
            }
        }
        Ok(out)
    }

    pub fn list_interfaces_full(&mut self) -> Result<Vec<(String, String, String, bool, bool)>, String> {
        let w = vec![
            "/interface/print".to_string(),
            "=.proplist=.id,name,type,running,disabled".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        let mut out = Vec::new();
        for x in r {
            if x.reply == "!re" {
                let id = x.attrs.get(".id").cloned().unwrap_or_default();
                let nm = x.attrs.get("name").cloned().unwrap_or_default();
                let tp = x.attrs.get("type").cloned().unwrap_or_default();
                let rn = x.attrs.get("running").map(|v| v == "true").unwrap_or(false);
                let dis = x.attrs.get("disabled").map(|v| v == "true").unwrap_or(false);
                if !nm.is_empty() {
                    out.push((id, nm, tp, rn, dis));
                }
            }
        }
        Ok(out)
    }

    pub fn set_interface_enabled(&mut self, iface_id: &str, enable: bool) -> Result<(), String> {
        let cmd = if enable { "/interface/enable" } else { "/interface/disable" };
        let w = vec![cmd.to_string(), format!("=.id={iface_id}")];
        chk_trap(&self.execute(&w)?)
    }

    pub fn monitor_traffic(&mut self, iface: &str) -> Result<(f64, f64), String> {
        let w = vec![
            "/interface/monitor-traffic".to_string(),
            format!("=interface={iface}"),
            "=once=".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        for x in r {
            if x.reply == "!re" {
                let rx = x
                    .attrs
                    .get("rx-bits-per-second")
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(0.0)
                    / 1_000_000.0;
                let tx = x
                    .attrs
                    .get("tx-bits-per-second")
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(0.0)
                    / 1_000_000.0;
                return Ok((rx, tx));
            }
        }
        Ok((0.0, 0.0))
    }

    pub fn list_blocked_ips(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        let w = vec![
            "/ip/firewall/filter/print".to_string(),
            "=.proplist=comment,src-address".to_string(),
        ];
        if let Ok(r) = self.execute(&w) {
            if chk_trap(&r).is_ok() {
                for x in r {
                    if x.reply == "!re" {
                        let cmt = x.attrs.get("comment").cloned().unwrap_or_default();
                        if let Some(ip) = cmt.strip_prefix("mc-block-") {
                            if !ip.is_empty() && !out.contains(&ip.to_string()) {
                                out.push(ip.to_string());
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub fn set_client_blocked(&mut self, ip: &str, block: bool) -> Result<(), String> {
        let tag = format!("mc-block-{ip}");
        if block {
            for (ch, key) in [("forward", "src-address"), ("forward", "dst-address"), ("input", "src-address")] {
                let w = vec![
                    "/ip/firewall/filter/add".to_string(),
                    format!("=chain={ch}"),
                    format!("={key}={ip}"),
                    "=action=drop".to_string(),
                    format!("=comment={tag}"),
                    "=place-before=0".to_string(),
                ];
                ignore_dup_err(chk_trap(&self.execute(&w)?))?;
            }
            Ok(())
        } else {
            let pw = vec![
                "/ip/firewall/filter/print".to_string(),
                format!("?comment={tag}"),
                "=.proplist=.id".to_string(),
            ];
            let r = self.execute(&pw)?;
            chk_trap(&r)?;
            for x in r {
                if x.reply == "!re" {
                    if let Some(id) = x.attrs.get(".id") {
                        let _ = self.execute(&[
                            "/ip/firewall/filter/remove".to_string(),
                            format!("=.id={id}"),
                        ]);
                    }
                }
            }
            Ok(())
        }
    }

    pub fn list_dhcp_leases_full(&mut self) -> Result<Vec<(String, String, String)>, String> {
        let w = vec![
            "/ip/dhcp-server/lease/print".to_string(),
            "=.proplist=address,mac-address,host-name".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        let mut out = Vec::new();
        for x in r {
            if x.reply == "!re" {
                let ip = x.attrs.get("address").cloned().unwrap_or_default();
                let mac = x.attrs.get("mac-address").cloned().unwrap_or_default();
                let hn = x.attrs.get("host-name").cloned().unwrap_or_default();
                if !ip.is_empty() {
                    out.push((ip, mac, hn));
                }
            }
        }
        Ok(out)
    }

    pub fn list_wireless_clients(&mut self) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for cmd in [
            "/interface/wireless/registration-table/print",
            "/interface/wifi/registration-table/print",
        ] {
            let w = vec![
                cmd.to_string(),
                "=.proplist=interface,mac-address,signal-strength".to_string(),
            ];
            if let Ok(r) = self.execute(&w) {
                if chk_trap(&r).is_ok() {
                    for x in r {
                        if x.reply == "!re" {
                            let iface = x.attrs.get("interface").cloned().unwrap_or_default();
                            let mac = x.attrs.get("mac-address").cloned().unwrap_or_default();
                            let sig = x.attrs.get("signal-strength").cloned().unwrap_or_default();
                            if !mac.is_empty() {
                                out.push((iface, mac, sig));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub fn set_dhcp_client(&mut self, iface: &str, gw: bool) -> Result<(), String> {
        let w = vec![
            "/ip/dhcp-client/add".to_string(),
            format!("=interface={iface}"),
            format!("=add-default-route={}", yn(gw)),
            "=use-peer-dns=yes".to_string(),
            "=disabled=no".to_string(),
        ];
        let r = self.execute(&w)?;
        ignore_dup_err(chk_trap(&r))
    }

    pub fn set_static_ip(&mut self, iface: &str, cidr: &str, gw: Option<&str>) -> Result<(), String> {
        let w = vec![
            "/ip/address/add".to_string(),
            format!("=address={cidr}"),
            format!("=interface={iface}"),
        ];
        let r = self.execute(&w)?;
        ignore_dup_err(chk_trap(&r))?;
        if let Some(g) = gw {
            if !g.is_empty() {
                let rw = vec![
                    "/ip/route/add".to_string(),
                    "=dst-address=0.0.0.0/0".to_string(),
                    format!("=gateway={g}"),
                ];
                let rr = self.execute(&rw)?;
                ignore_dup_err(chk_trap(&rr))?;
            }
        }
        Ok(())
    }

    pub fn setup_bridge_lan(&mut self, bname: &str, ports: &[String]) -> Result<(), String> {
        let bw = vec!["/interface/bridge/add".to_string(), format!("=name={bname}")];
        let br = self.execute(&bw)?;
        ignore_dup_err(chk_trap(&br))?;
        for p in ports {
            let pw = vec![
                "/interface/bridge/port/add".to_string(),
                format!("=bridge={bname}"),
                format!("=interface={p}"),
            ];
            let pr = self.execute(&pw)?;
            ignore_dup_err(chk_trap(&pr))?;
        }
        Ok(())
    }

    pub fn setup_dhcp_server(
        &mut self,
        iface: &str,
        gw: &str,
        net: &str,
        range: &str,
        dns: &str,
    ) -> Result<(), String> {
        let pname = format!("pool-{iface}");
        let pw = vec![
            "/ip/pool/add".to_string(),
            format!("=name={pname}"),
            format!("=ranges={range}"),
        ];
        ignore_dup_err(chk_trap(&self.execute(&pw)?))?;

        let nw = vec![
            "/ip/dhcp-server/network/add".to_string(),
            format!("=address={net}"),
            format!("=gateway={gw}"),
            format!("=dns-server={dns}"),
        ];
        ignore_dup_err(chk_trap(&self.execute(&nw)?))?;

        let sw = vec![
            "/ip/dhcp-server/add".to_string(),
            format!("=name=dhcp-{iface}"),
            format!("=interface={iface}"),
            format!("=address-pool={pname}"),
            "=disabled=no".to_string(),
        ];
        ignore_dup_err(chk_trap(&self.execute(&sw)?))
    }

    pub fn setup_dns_nat(&mut self, wan: &str, dns: &str) -> Result<(), String> {
        let dw = vec![
            "/ip/dns/set".to_string(),
            format!("=servers={dns}"),
            "=allow-remote-requests=yes".to_string(),
        ];
        chk_trap(&self.execute(&dw)?)?;

        let nw = vec![
            "/ip/firewall/nat/add".to_string(),
            "=chain=srcnat".to_string(),
            format!("=out-interface={wan}"),
            "=action=masquerade".to_string(),
        ];
        ignore_dup_err(chk_trap(&self.execute(&nw)?))
    }

    pub fn setup_hotspot(
        &mut self,
        iface: &str,
        gw: &str,
        net: &str,
        range: &str,
        dns_name: &str,
        hs_user: &str,
        hs_pass: &str,
    ) -> Result<(), String> {
        self.set_static_ip(iface, &format!("{gw}/24"), None)?;
        let pname = format!("hs-pool-{iface}");
        let pw = vec![
            "/ip/pool/add".to_string(),
            format!("=name={pname}"),
            format!("=ranges={range}"),
        ];
        ignore_dup_err(chk_trap(&self.execute(&pw)?))?;

        let nw = vec![
            "/ip/dhcp-server/network/add".to_string(),
            format!("=address={net}"),
            format!("=gateway={gw}"),
            format!("=dns-server={gw},8.8.8.8"),
        ];
        ignore_dup_err(chk_trap(&self.execute(&nw)?))?;

        let hprof = format!("hsprof-{iface}");
        let prw = vec![
            "/ip/hotspot/profile/add".to_string(),
            format!("=name={hprof}"),
            format!("=hotspot-address={gw}"),
            format!("=dns-name={dns_name}"),
        ];
        ignore_dup_err(chk_trap(&self.execute(&prw)?))?;

        let hsw = vec![
            "/ip/hotspot/add".to_string(),
            format!("=name=hs-{iface}"),
            format!("=interface={iface}"),
            format!("=address-pool={pname}"),
            format!("=profile={hprof}"),
            "=disabled=no".to_string(),
        ];
        ignore_dup_err(chk_trap(&self.execute(&hsw)?))?;

        let uw = vec![
            "/ip/hotspot/user/add".to_string(),
            format!("=name={hs_user}"),
            format!("=password={hs_pass}"),
        ];
        ignore_dup_err(chk_trap(&self.execute(&uw)?))
    }

    pub fn ping_test(&mut self, addr: &str) -> Result<bool, String> {
        let w = vec![
            "/ping".to_string(),
            format!("=address={addr}"),
            "=count=2".to_string(),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        for x in r {
            if x.reply == "!re" {
                if let Some(rc) = x.attrs.get("received") {
                    if rc != "0" {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn collect_prop(&mut self, cmd: &str, prop: &str) -> Result<Vec<String>, String> {
        let w = vec![cmd.to_string(), format!("=.proplist={prop}")];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        let mut out = Vec::new();
        for x in r {
            if x.reply == "!re" {
                if let Some(v) = x.attrs.get(prop) {
                    if !v.is_empty() && !v.contains(':') {
                        out.push(v.clone());
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn reset_user_password(&mut self, tu: &str, np: &str) -> Result<(), String> {
        let id = self.find_user_id(tu)?;
        let w = vec![
            "/user/set".to_string(),
            format!("=.id={id}"),
            format!("=password={np}"),
        ];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        Ok(())
    }

    pub fn save_backup(&mut self, nm: &str) -> Result<(), String> {
        let w = vec!["/system/backup/save".to_string(), format!("=name={nm}")];
        let r = self.execute(&w)?;
        chk_trap(&r)?;
        Ok(())
    }

    pub fn export_rsc(&mut self, nm: &str) -> Result<String, String> {
        let w = vec!["/export".to_string(), format!("=file={nm}")];
        let r = self.execute(&w)?;
        chk_trap(&r)?;

        let fnm = if nm.ends_with(".rsc") {
            nm.to_string()
        } else {
            format!("{nm}.rsc")
        };
        let fw = vec![
            "/file/print".to_string(),
            format!("?name={fnm}"),
            "=.proplist=name,contents".to_string(),
        ];
        let fr = self.execute(&fw)?;
        chk_trap(&fr)?;
        for x in fr {
            if x.reply == "!re" {
                if let Some(c) = x.attrs.get("contents") {
                    return Ok(c.clone());
                }
            }
        }
        Err(format!(
            "Export '{fnm}' created on router, but file contents exceeded API inline size or were unavailable."
        ))
    }

    pub fn reset_configuration(
        &mut self,
        nd: bool,
        ku: bool,
        sb: bool,
        rar: Option<&str>,
    ) -> Result<(), String> {
        let mut w = vec![
            "/system/reset-configuration".to_string(),
            format!("=no-defaults={}", yn(nd)),
            format!("=keep-users={}", yn(ku)),
            format!("=skip-backup={}", yn(sb)),
        ];
        if let Some(sc) = rar {
            w.push(format!("=run-after-reset={sc}"));
        }

        match self.execute(&w) {
            Ok(r) => chk_trap(&r),
            Err(e) if e.contains("UnexpectedEof") || e.contains("connection") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn execute(&mut self, w: &[String]) -> Result<Vec<Sentence>, String> {
        self.wr_sent(w)
            .map_err(|e| format!("Failed sending RouterOS API command: {e}"))?;

        let mut o = Vec::new();
        loop {
            let rw = self
                .rd_sent()
                .map_err(|e| format!("Failed reading RouterOS API response: {e}"))?;
            if rw.is_empty() {
                continue;
            }
            let st = parse_sentence(&rw);
            let dn = st.reply == "!done" || st.reply == "!fatal";
            o.push(st);
            if dn {
                break;
            }
        }
        Ok(o)
    }

    fn wr_sent(&mut self, w: &[String]) -> io::Result<()> {
        for x in w {
            let b = x.as_bytes();
            let lb = encode_length(b.len());
            self.s.write_all(&lb)?;
            self.s.write_all(b)?;
        }
        self.s.write_all(&[0])?;
        self.s.flush()
    }

    fn rd_sent(&mut self) -> io::Result<Vec<String>> {
        let mut w = Vec::new();
        loop {
            let l = decode_length(&mut self.s)?;
            if l == 0 {
                break;
            }
            let mut b = vec![0u8; l];
            self.s.read_exact(&mut b)?;
            w.push(String::from_utf8_lossy(&b).into_owned());
        }
        Ok(w)
    }
}

pub fn wait_until_online(h: &str, pt: u16, mx: u64) -> Result<u64, String> {
    let st = Instant::now();
    let dl = st + Duration::from_secs(mx);
    thread::sleep(Duration::from_secs(3));

    while Instant::now() < dl {
        if let Ok(mut ad) = format!("{h}:{pt}").to_socket_addrs() {
            if let Some(a) = ad.next() {
                if TcpStream::connect_timeout(&a, Duration::from_secs(2)).is_ok() {
                    return Ok(st.elapsed().as_secs());
                }
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err(format!(
        "Timeout: {h}:{pt} tidak kembali online dalam {mx} detik"
    ))
}

fn yn(v: bool) -> &'static str {
    if v { "yes" } else { "no" }
}

fn chk_trap(r: &[Sentence]) -> Result<(), String> {
    if let Some(t) = r.iter().find(|x| x.reply == "!trap" || x.reply == "!fatal") {
        let msg = t
            .attrs
            .get("message")
            .cloned()
            .unwrap_or_else(|| "RouterOS returned an error".to_string());
        return Err(msg);
    }
    Ok(())
}

fn ignore_dup_err(res: Result<(), String>) -> Result<(), String> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.contains("already") || e.contains("exist") || e.contains("same") => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn parse_sentence(w: &[String]) -> Sentence {
    let rp = w.first().cloned().unwrap_or_default();
    let mut at = HashMap::new();
    for x in w.iter().skip(1) {
        if let Some(rs) = x.strip_prefix('=') {
            if let Some((k, v)) = rs.split_once('=') {
                at.insert(k.to_string(), v.to_string());
            } else {
                at.insert(rs.to_string(), String::new());
            }
        }
    }
    Sentence { reply: rp, attrs: at }
}

pub fn encode_length(l: usize) -> Vec<u8> {
    if l < 0x80 {
        vec![l as u8]
    } else if l < 0x4000 {
        ((l as u16) | 0x8000).to_be_bytes().to_vec()
    } else if l < 0x20_0000 {
        let b = ((l as u32) | 0xC0_0000).to_be_bytes();
        vec![b[1], b[2], b[3]]
    } else if l < 0x1000_0000 {
        ((l as u32) | 0xE000_0000).to_be_bytes().to_vec()
    } else {
        let mut o = vec![0xF0];
        o.extend_from_slice(&(l as u32).to_be_bytes());
        o
    }
}

pub fn decode_length<R: Read>(r: &mut R) -> io::Result<usize> {
    let mut f = [0u8; 1];
    r.read_exact(&mut f)?;
    let b0 = f[0];

    if (b0 & 0x80) == 0 {
        Ok(b0 as usize)
    } else if (b0 & 0xC0) == 0x80 {
        let mut b1 = [0u8; 1];
        r.read_exact(&mut b1)?;
        Ok((((b0 & 0x3F) as usize) << 8) | (b1[0] as usize))
    } else if (b0 & 0xE0) == 0xC0 {
        let mut rs = [0u8; 2];
        r.read_exact(&mut rs)?;
        Ok((((b0 & 0x1F) as usize) << 16) | ((rs[0] as usize) << 8) | (rs[1] as usize))
    } else if (b0 & 0xF0) == 0xE0 {
        let mut rs = [0u8; 3];
        r.read_exact(&mut rs)?;
        Ok((((b0 & 0x0F) as usize) << 24)
            | ((rs[0] as usize) << 16)
            | ((rs[1] as usize) << 8)
            | (rs[2] as usize))
    } else {
        let mut rs = [0u8; 4];
        r.read_exact(&mut rs)?;
        Ok(u32::from_be_bytes(rs) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_lengths() {
        for &l in &[0usize, 1, 127, 128, 16383, 16384, 2_097_151, 2_097_152] {
            let e = encode_length(l);
            let mut c = Cursor::new(e);
            assert_eq!(l, decode_length(&mut c).unwrap());
        }
    }

    #[test]
    fn parses_sentence_attributes() {
        let w = vec!["!re".to_string(), "=.id=*1".to_string(), "=name=admin".to_string()];
        let s = parse_sentence(&w);
        assert_eq!(s.reply, "!re");
        assert_eq!(s.attrs.get(".id").map(String::as_str), Some("*1"));
        assert_eq!(s.attrs.get("name").map(String::as_str), Some("admin"));
    }
}
