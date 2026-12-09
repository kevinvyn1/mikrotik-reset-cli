use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalConfig {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
}

pub fn default_config_path() -> PathBuf {
    PathBuf::from("mikrotik-reset.local.conf")
}

pub fn load_local_config(path: &Path) -> io::Result<LocalConfig> {
    if !path.exists() {
        return Ok(LocalConfig::default());
    }
    let content = fs::read_to_string(path)?;
    let mut cfg = LocalConfig::default();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match key {
                "host" => cfg.host = Some(val.to_string()),
                "port" => cfg.port = val.parse::<u16>().ok(),
                "user" => cfg.user = Some(val.to_string()),
                _ => {}
            }
        }
    }
    Ok(cfg)
}

pub fn save_local_config(path: &Path, cfg: &LocalConfig) -> io::Result<()> {
    let mut out = String::from("# Local configuration for mikrotik-reset\n");
    if let Some(host) = &cfg.host {
        out.push_str(&format!("host={host}\n"));
    }
    if let Some(port) = cfg.port {
        out.push_str(&format!("port={port}\n"));
    }
    if let Some(user) = &cfg.user {
        out.push_str(&format!("user={user}\n"));
    }
    fs::write(path, out)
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
    fn save_load_and_reset_local_config() {
        let path = temp_path("mikrotik_cfg_test");
        let cfg = LocalConfig {
            host: Some("192.168.88.1".to_string()),
            port: Some(8728),
            user: Some("admin".to_string()),
        };

        save_local_config(&path, &cfg).unwrap();
        let loaded = load_local_config(&path).unwrap();
        assert_eq!(loaded, cfg);

        assert!(reset_local_config(&path).unwrap());
        assert!(!reset_local_config(&path).unwrap());
    }
}
