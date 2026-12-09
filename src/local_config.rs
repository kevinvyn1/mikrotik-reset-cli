use crate::md5::{decode_hex, md5_bytes};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const ENC_PREFIX: &str = "ENC:v1:";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalConfig {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub tls: Option<bool>,
}

pub fn default_config_path() -> PathBuf {
    PathBuf::from("mikrotik-reset.local.conf")
}

fn xor_keystream(data: &[u8], key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u32 = 0;
    let mut offset = 0;
    while offset < data.len() {
        let mut seed = Vec::with_capacity(key.len() + 4);
        seed.extend_from_slice(key.as_bytes());
        seed.extend_from_slice(&counter.to_le_bytes());
        let block = md5_bytes(&seed);
        for &k in &block {
            if offset >= data.len() {
                break;
            }
            out.push(data[offset] ^ k);
            offset += 1;
        }
        counter = counter.wrapping_add(1);
    }
    out
}

fn encrypt_text(plain: &str, key: &str) -> String {
    let cipher = xor_keystream(plain.as_bytes(), key);
    let mut hex = String::with_capacity(ENC_PREFIX.len() + cipher.len() * 2);
    hex.push_str(ENC_PREFIX);
    for b in cipher {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn decrypt_text(raw: &str, key: Option<&str>) -> io::Result<String> {
    let trimmed = raw.trim();
    if let Some(hex_part) = trimmed.strip_prefix(ENC_PREFIX) {
        let k = key.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Config lokal terenkripsi; berikan --encrypt-key untuk membukanya",
            )
        })?;
        let cipher = decode_hex(hex_part)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let plain = xor_keystream(&cipher, k);
        String::from_utf8(plain)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Kunci dekripsi salah atau data rusak"))
    } else {
        Ok(raw.to_string())
    }
}

pub fn load_all_profiles(
    path: &Path,
    encrypt_key: Option<&str>,
) -> io::Result<BTreeMap<String, LocalConfig>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(path)?;
    let content = decrypt_text(&raw, encrypt_key)?;

    let mut profiles: BTreeMap<String, LocalConfig> = BTreeMap::new();
    let mut current_profile = "default".to_string();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            current_profile = trimmed[1..trimmed.len() - 1].trim().to_string();
            profiles.entry(current_profile.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            let cfg = profiles.entry(current_profile.clone()).or_default();
            match key {
                "host" => cfg.host = Some(val.to_string()),
                "port" => cfg.port = val.parse::<u16>().ok(),
                "user" => cfg.user = Some(val.to_string()),
                "tls" => cfg.tls = Some(matches!(val, "true" | "1" | "yes")),
                _ => {}
            }
        }
    }
    Ok(profiles)
}

pub fn load_local_config(
    path: &Path,
    profile: &str,
    encrypt_key: Option<&str>,
) -> io::Result<LocalConfig> {
    let profiles = load_all_profiles(path, encrypt_key)?;
    Ok(profiles.get(profile).cloned().unwrap_or_default())
}

pub fn save_local_config(
    path: &Path,
    profile: &str,
    cfg: &LocalConfig,
    encrypt_key: Option<&str>,
) -> io::Result<()> {
    let mut profiles = if path.exists() {
        load_all_profiles(path, encrypt_key)?
    } else {
        BTreeMap::new()
    };
    profiles.insert(profile.to_string(), cfg.clone());

    let mut out = String::from("# Local configuration for mikrotik-reset\n");
    for (name, p) in profiles {
        out.push_str(&format!("[{name}]\n"));
        if let Some(host) = &p.host {
            out.push_str(&format!("host={host}\n"));
        }
        if let Some(port) = p.port {
            out.push_str(&format!("port={port}\n"));
        }
        if let Some(user) = &p.user {
            out.push_str(&format!("user={user}\n"));
        }
        if let Some(tls) = p.tls {
            out.push_str(&format!("tls={tls}\n"));
        }
    }

    let final_data = match encrypt_key {
        Some(k) => encrypt_text(&out, k),
        None => out,
    };
    fs::write(path, final_data)
}

pub fn reset_local_config(path: &Path) -> io::Result<bool> {
    if path.exists() {
        fs::remove_file(path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("{name}_{nanos}.conf"))
    }

    #[test]
    fn save_load_multi_profile_and_encrypted() {
        let path = temp_path("mikrotik_cfg_enc");
        let cfg1 = LocalConfig {
            host: Some("192.168.88.1".to_string()),
            port: Some(8729),
            user: Some("admin".to_string()),
            tls: Some(true),
        };
        let cfg2 = LocalConfig {
            host: Some("10.0.0.1".to_string()),
            port: Some(8728),
            user: Some("ops".to_string()),
            tls: Some(false),
        };

        save_local_config(&path, "kantor", &cfg1, Some("secret-key")).unwrap();
        save_local_config(&path, "cabang", &cfg2, Some("secret-key")).unwrap();

        assert!(load_local_config(&path, "kantor", None).is_err());
        assert_eq!(
            load_local_config(&path, "kantor", Some("secret-key")).unwrap(),
            cfg1
        );
        assert_eq!(
            load_local_config(&path, "cabang", Some("secret-key")).unwrap(),
            cfg2
        );

        assert!(reset_local_config(&path).unwrap());
    }
}
