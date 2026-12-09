use crate::md5::{decode_hex, md5_bytes};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const PFX: &str = "ENC:v1:";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalConfig {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub tls: Option<bool>,
    pub theme: Option<String>,
    pub sidebar_collapsed: Option<bool>,
}

pub fn default_config_path() -> PathBuf {
    PathBuf::from("mikrotik-reset.local.conf")
}

fn xor_ks(d: &[u8], k: &str) -> Vec<u8> {
    let mut o = Vec::with_capacity(d.len());
    let mut ctr: u32 = 0;
    let mut off = 0;
    while off < d.len() {
        let mut s = Vec::with_capacity(k.len() + 4);
        s.extend_from_slice(k.as_bytes());
        s.extend_from_slice(&ctr.to_le_bytes());
        let blk = md5_bytes(&s);
        for &b in &blk {
            if off >= d.len() {
                break;
            }
            o.push(d[off] ^ b);
            off += 1;
        }
        ctr = ctr.wrapping_add(1);
    }
    o
}

fn enc_txt(txt: &str, k: &str) -> String {
    let c = xor_ks(txt.as_bytes(), k);
    let mut hx = String::with_capacity(PFX.len() + c.len() * 2);
    hx.push_str(PFX);
    for b in c {
        hx.push_str(&format!("{b:02x}"));
    }
    hx
}

fn dec_txt(raw: &str, k: Option<&str>) -> io::Result<String> {
    let t = raw.trim();
    if let Some(hx) = t.strip_prefix(PFX) {
        let key = k.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Config lokal terenkripsi; berikan --encrypt-key untuk membukanya",
            )
        })?;
        let c = decode_hex(hx).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let p = xor_ks(&c, key);
        String::from_utf8(p)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Kunci dekripsi salah atau data rusak"))
    } else {
        Ok(raw.to_string())
    }
}

pub fn load_all_profiles(p: &Path, k: Option<&str>) -> io::Result<BTreeMap<String, LocalConfig>> {
    if !p.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(p)?;
    let txt = dec_txt(&raw, k)?;

    let mut m: BTreeMap<String, LocalConfig> = BTreeMap::new();
    let mut cur = "default".to_string();

    for ln in txt.lines() {
        let t = ln.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') && t.len() > 2 {
            cur = t[1..t.len() - 1].trim().to_string();
            m.entry(cur.clone()).or_default();
            continue;
        }
        if let Some((a, b)) = t.split_once('=') {
            let ky = a.trim();
            let vl = b.trim();
            if vl.is_empty() {
                continue;
            }
            let cfg = m.entry(cur.clone()).or_default();
            match ky {
                "host" => cfg.host = Some(vl.to_string()),
                "port" => cfg.port = vl.parse::<u16>().ok(),
                "user" => cfg.user = Some(vl.to_string()),
                "tls" => cfg.tls = Some(matches!(vl, "true" | "1" | "yes")),
                "theme" => cfg.theme = Some(vl.to_string()),
                "sidebar_collapsed" => cfg.sidebar_collapsed = Some(matches!(vl, "true" | "1" | "yes")),
                _ => {}
            }
        }
    }
    Ok(m)
}

pub fn load_local_config(p: &Path, pr: &str, k: Option<&str>) -> io::Result<LocalConfig> {
    let m = load_all_profiles(p, k)?;
    Ok(m.get(pr).cloned().unwrap_or_default())
}

pub fn save_local_config(
    p: &Path,
    pr: &str,
    cfg: &LocalConfig,
    k: Option<&str>,
) -> io::Result<()> {
    let mut m = if p.exists() {
        load_all_profiles(p, k)?
    } else {
        BTreeMap::new()
    };
    m.insert(pr.to_string(), cfg.clone());

    let mut o = String::new();
    for (nm, c) in m {
        o.push_str(&format!("[{nm}]\n"));
        if let Some(h) = &c.host {
            o.push_str(&format!("host={h}\n"));
        }
        if let Some(pt) = c.port {
            o.push_str(&format!("port={pt}\n"));
        }
        if let Some(u) = &c.user {
            o.push_str(&format!("user={u}\n"));
        }
        if let Some(tls) = c.tls {
            o.push_str(&format!("tls={tls}\n"));
        }
        if let Some(th) = &c.theme {
            o.push_str(&format!("theme={th}\n"));
        }
        if let Some(sc) = c.sidebar_collapsed {
            o.push_str(&format!("sidebar_collapsed={sc}\n"));
        }
    }

    let d = match k {
        Some(key) => enc_txt(&o, key),
        None => o,
    };
    fs::write(p, d)
}

pub fn reset_local_config(p: &Path) -> io::Result<bool> {
    if p.exists() {
        fs::remove_file(p)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp(nm: &str) -> PathBuf {
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("{nm}_{ns}.conf"))
    }

    #[test]
    fn save_load_multi_profile_and_encrypted() {
        let p = tmp("mikrotik_cfg_enc");
        let c1 = LocalConfig {
            host: Some("192.168.88.1".to_string()),
            port: Some(8729),
            user: Some("admin".to_string()),
            tls: Some(true),
            theme: Some("Christmas".to_string()),
            sidebar_collapsed: Some(false),
        };
        let c2 = LocalConfig {
            host: Some("10.0.0.1".to_string()),
            port: Some(8728),
            user: Some("ops".to_string()),
            tls: Some(false),
            theme: None,
            sidebar_collapsed: None,
        };

        save_local_config(&p, "kantor", &c1, Some("secret-key")).unwrap();
        save_local_config(&p, "cabang", &c2, Some("secret-key")).unwrap();

        assert!(load_local_config(&p, "kantor", None).is_err());
        assert_eq!(load_local_config(&p, "kantor", Some("secret-key")).unwrap(), c1);
        assert_eq!(load_local_config(&p, "cabang", Some("secret-key")).unwrap(), c2);
        assert!(reset_local_config(&p).unwrap());
    }
}
