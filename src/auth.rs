use crate::md5::decode_hex;
use rand::rngs::OsRng;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use std::env;
use std::fs;
use std::path::PathBuf;

fn auth_dir() -> PathBuf {
    let base = env::var("USERPROFILE")
        .or_else(|_| env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join(".mikrotik-control")
}

fn key_path() -> PathBuf {
    auth_dir().join("rsa_private.pem")
}

fn cred_path() -> PathBuf {
    auth_dir().join("auth.rsa")
}

pub fn has_account() -> bool {
    key_path().exists() && cred_path().exists()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn register_local(user: &str, pass: &str) -> Result<(), String> {
    let u = user.trim();
    if u.is_empty() || pass.is_empty() {
        return Err("Username dan password wajib diisi.".to_string());
    }
    let dir = auth_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Gagal buat folder auth: {e}"))?;

    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).map_err(|e| format!("RSA keygen gagal: {e}"))?;
    let pub_key = RsaPublicKey::from(&priv_key);

    let payload = format!("{u}\n{pass}");
    let enc = pub_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, payload.as_bytes())
        .map_err(|e| format!("RSA encrypt gagal: {e}"))?;

    let pem = priv_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("Export PEM gagal: {e}"))?;

    fs::write(key_path(), pem.as_bytes()).map_err(|e| format!("Simpan key gagal: {e}"))?;
    fs::write(cred_path(), to_hex(&enc)).map_err(|e| format!("Simpan auth gagal: {e}"))?;
    Ok(())
}

pub fn verify_login(user: &str, pass: &str) -> Result<bool, String> {
    let pem = fs::read_to_string(key_path()).map_err(|e| format!("Baca key gagal: {e}"))?;
    let priv_key = RsaPrivateKey::from_pkcs8_pem(&pem).map_err(|e| format!("Key RSA tidak valid: {e}"))?;
    let hex = fs::read_to_string(cred_path()).map_err(|e| format!("Baca auth gagal: {e}"))?;
    let enc = decode_hex(hex.trim())?;

    let dec = priv_key
        .decrypt(Pkcs1v15Encrypt, &enc)
        .map_err(|e| format!("RSA decrypt gagal: {e}"))?;
    let txt = String::from_utf8(dec).map_err(|_| "Data auth rusak".to_string())?;
    let mut lines = txt.splitn(2, '\n');
    let su = lines.next().unwrap_or("");
    let sp = lines.next().unwrap_or("");
    Ok(su == user.trim() && sp == pass)
}
