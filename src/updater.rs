use crate::md5::md5_hex;
use native_tls::TlsConnector;
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::Duration;

const REPO_API: &str = "https://api.github.com/repos/kevinvyn1/mikrotik-reset-cli/releases/latest";
const CHUNK_SZ: usize = 65536;

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub tag: String,
    pub url: String,
    pub chunks_url: Option<String>,
}

#[derive(Debug, Clone)]
struct ChunkEntry {
    off: usize,
    len: usize,
    hash: String,
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn cleanup_old_exe() {
    if let Ok(cur) = env::current_exe() {
        let old = old_path(&cur);
        if old.exists() {
            let _ = fs::remove_file(old);
        }
    }
}

fn old_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(".old");
    PathBuf::from(s)
}

pub fn parse_ver(s: &str) -> (u32, u32, u32) {
    let clean = s.trim().trim_start_matches('v').trim_start_matches('V');
    let mut it = clean.split('.');
    let a = it.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    let b = it.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    let c = it
        .next()
        .and_then(|x| x.split('-').next())
        .and_then(|x| x.parse::<u32>().ok())
        .unwrap_or(0);
    (a, b, c)
}

pub fn is_newer(remote: &str, local: &str) -> bool {
    parse_ver(remote) > parse_ver(local)
}

fn target_asset_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "mikrotik-reset-windows-x86_64.exe"
    } else if cfg!(target_os = "macos") {
        "mikrotik-reset-macos-arm64"
    } else {
        "mikrotik-reset-linux-x86_64"
    }
}

fn split_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("URL bukan HTTPS: {url}"))?;
    let (hp, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hp.split_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| "Port URL tidak valid".to_string())?,
        ),
        None => (hp.to_string(), 443),
    };
    Ok((host, port, path.to_string()))
}

fn https_get_raw<F>(
    url: &str,
    range_hdr: Option<&str>,
    mut on_chunk: F,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String>
where
    F: FnMut(usize, Option<usize>),
{
    let mut cur = url.to_string();
    for _ in 0..6 {
        let (host, port, path) = split_https_url(&cur)?;
        let tcp = TcpStream::connect((host.as_str(), port))
            .map_err(|e| format!("Gagal konek ke {host}: {e}"))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));

        let tls = TlsConnector::new().map_err(|e| format!("TLS error: {e}"))?;
        let mut s = tls
            .connect(&host, tcp)
            .map_err(|e| format!("TLS handshake gagal: {e}"))?;

        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mikrotik-reset-updater\r\nAccept: */*\r\n"
        );
        if let Some(rg) = range_hdr {
            req.push_str(&format!("Range: {rg}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");

        s.write_all(req.as_bytes()).map_err(|e| format!("Write error: {e}"))?;
        s.flush().map_err(|e| format!("Flush error: {e}"))?;

        let mut head_buf = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = s.read(&mut one).map_err(|e| format!("Read header error: {e}"))?;
            if n == 0 {
                break;
            }
            head_buf.push(one[0]);
            if head_buf.ends_with(b"\r\n\r\n") {
                break;
            }
            if head_buf.len() > 32768 {
                return Err("Header HTTP terlalu besar".to_string());
            }
        }

        let head_str = String::from_utf8_lossy(&head_buf);
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse::<u16>().ok())
            .unwrap_or(0);

        let mut hdrs = Vec::new();
        let mut clen: Option<usize> = None;
        let mut chunked = false;
        let mut loc: Option<String> = None;

        for ln in lines {
            if let Some((k, v)) = ln.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_string();
                if kl == "content-length" {
                    clen = vt.parse::<usize>().ok();
                } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if kl == "location" {
                    loc = Some(vt.clone());
                }
                hdrs.push((kl, vt));
            }
        }

        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            if let Some(next_url) = loc {
                cur = next_url;
                continue;
            }
        }

        let mut body = Vec::new();
        if chunked {
            let mut raw = Vec::new();
            let mut tmp = [0u8; 8192];
            loop {
                let n = s.read(&mut tmp).map_err(|e| format!("Read body error: {e}"))?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                on_chunk(raw.len(), None);
            }
            body = decode_chunked(&raw)?;
        } else {
            let mut tmp = [0u8; 16384];
            loop {
                let n = s.read(&mut tmp).map_err(|e| format!("Read body error: {e}"))?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
                on_chunk(body.len(), clen);
            }
        }

        return Ok((code, hdrs, body));
    }
    Err("Terlalu banyak redirect".to_string())
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let pos = raw[i..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "Chunked encoding rusak".to_string())?;
        let sz_str = String::from_utf8_lossy(&raw[i..i + pos]);
        let sz_hex = sz_str.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(sz_hex, 16)
            .map_err(|_| "Ukuran chunk tidak valid".to_string())?;
        i += pos + 2;
        if sz == 0 {
            break;
        }
        if i + sz > raw.len() {
            return Err("Data chunk terpotong".to_string());
        }
        out.extend_from_slice(&raw[i..i + sz]);
        i += sz + 2;
    }
    Ok(out)
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let inner = after.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn find_asset_url(json: &str, asset: &str) -> Option<String> {
    let mut off = 0;
    while let Some(pos) = json[off..].find("\"browser_download_url\"") {
        let sub = &json[off + pos..];
        if let Some(u) = extract_json_str(sub, "browser_download_url") {
            if u.ends_with(asset) {
                return Some(u);
            }
        }
        off += pos + 22;
    }
    None
}

pub fn check_latest_release() -> Result<Option<ReleaseInfo>, String> {
    let (code, _, body) = https_get_raw(REPO_API, None, |_, _| {})?;
    if code != 200 {
        return Err(format!("GitHub API status {code}"));
    }
    let json = String::from_utf8_lossy(&body);
    let tag = extract_json_str(&json, "tag_name")
        .ok_or_else(|| "tag_name tidak ditemukan".to_string())?;

    if !is_newer(&tag, current_version()) {
        return Ok(None);
    }

    let asset = target_asset_name();
    let url = find_asset_url(&json, asset)
        .ok_or_else(|| format!("Asset '{asset}' tidak ada di rilis {tag}"))?;
    let chunks_asset = format!("{asset}.chunks");
    let chunks_url = find_asset_url(&json, &chunks_asset);

    Ok(Some(ReleaseInfo {
        tag,
        url,
        chunks_url,
    }))
}

fn parse_manifest(raw: &str) -> Result<(usize, Vec<ChunkEntry>), String> {
    let mut tot = None;
    let mut list = Vec::new();
    for ln in raw.lines() {
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(sz) = t.strip_prefix("TOTAL:") {
            tot = sz.trim().parse::<usize>().ok();
            continue;
        }
        let parts: Vec<&str> = t.split(':').collect();
        if parts.len() == 4 {
            let off = parts[1].parse::<usize>().map_err(|_| "Manifest offset error")?;
            let len = parts[2].parse::<usize>().map_err(|_| "Manifest len error")?;
            list.push(ChunkEntry {
                off,
                len,
                hash: parts[3].to_string(),
            });
        }
    }
    let total = tot.ok_or_else(|| "TOTAL tidak ada di manifest".to_string())?;
    Ok((total, list))
}

fn local_chunk_map(cur: &Path) -> HashMap<String, Vec<u8>> {
    let mut map = HashMap::new();
    if let Ok(bytes) = fs::read(cur) {
        for ch in bytes.chunks(CHUNK_SZ) {
            let h = md5_hex(ch);
            map.entry(h).or_insert_with(|| ch.to_vec());
        }
    }
    map
}

fn try_delta_download<F>(
    rel: &ReleaseInfo,
    cur: &Path,
    on_progress: &mut F,
) -> Result<Vec<u8>, String>
where
    F: FnMut(usize, Option<usize>),
{
    let curl = rel
        .chunks_url
        .as_deref()
        .ok_or_else(|| "Manifest chunks tidak tersedia".to_string())?;
    let (code, _, mbytes) = https_get_raw(curl, None, |_, _| {})?;
    if code != 200 {
        return Err(format!("Manifest HTTP {code}"));
    }
    let mstr = String::from_utf8_lossy(&mbytes);
    let (total, entries) = parse_manifest(&mstr)?;
    let lmap = local_chunk_map(cur);

    let mut out = vec![0u8; total];
    let mut missing: Vec<(usize, usize)> = Vec::new();
    let mut done_bytes = 0usize;

    for e in &entries {
        if let Some(local_bytes) = lmap.get(&e.hash) {
            if local_bytes.len() == e.len && e.off + e.len <= total {
                out[e.off..e.off + e.len].copy_from_slice(local_bytes);
                done_bytes += e.len;
                continue;
            }
        }
        let end = e.off + e.len - 1;
        if let Some(last) = missing.last_mut() {
            if last.1 + 1 == e.off {
                last.1 = end;
                continue;
            }
        }
        missing.push((e.off, end));
    }

    on_progress(done_bytes, Some(total));

    for (start, end) in missing {
        let rg = format!("bytes={start}-{end}");
        let expected = end - start + 1;
        let (rc, _, part) = https_get_raw(&rel.url, Some(&rg), |got, _| {
            on_progress((done_bytes + got).min(total), Some(total));
        })?;
        if rc == 200 && part.len() == total {
            return Ok(part);
        }
        if rc != 206 || part.len() != expected {
            return Err(format!("Range download gagal (HTTP {rc}, got {})", part.len()));
        }
        out[start..=end].copy_from_slice(&part);
        done_bytes += expected;
        on_progress(done_bytes.min(total), Some(total));
    }

    for e in &entries {
        if md5_hex(&out[e.off..e.off + e.len]) != e.hash {
            return Err("Verifikasi hash delta gagal".to_string());
        }
    }

    Ok(out)
}

pub fn download_and_apply_update<F>(rel: &ReleaseInfo, mut on_progress: F) -> Result<(), String>
where
    F: FnMut(usize, Option<usize>),
{
    let cur = env::current_exe().map_err(|e| format!("Gagal cek path exe: {e}"))?;

    let bytes = match try_delta_download(rel, &cur, &mut on_progress) {
        Ok(b) => b,
        Err(_) => {
            let (code, _, full) = https_get_raw(&rel.url, None, |got, tot| on_progress(got, tot))?;
            if code != 200 {
                return Err(format!("Gagal download update (HTTP {code})"));
            }
            full
        }
    };

    if bytes.len() < 100_000 {
        return Err("File update tidak valid atau terlalu kecil".to_string());
    }

    apply_binary(&cur, &bytes)?;

    Command::new(&cur)
        .spawn()
        .map_err(|e| format!("Gagal restart aplikasi baru: {e}"))?;
    process::exit(0);
}

#[cfg(windows)]
fn apply_binary(cur: &Path, bytes: &[u8]) -> Result<(), String> {
    let old = old_path(cur);
    if old.exists() {
        let _ = fs::remove_file(&old);
    }
    fs::rename(cur, &old).map_err(|e| format!("Gagal rename exe lama: {e}"))?;
    let mut f = File::create(cur).map_err(|e| {
        let _ = fs::rename(&old, cur);
        format!("Gagal menulis exe baru: {e}")
    })?;
    f.write_all(bytes).map_err(|e| format!("Gagal simpan bytes exe: {e}"))?;
    f.flush().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(windows))]
fn apply_binary(cur: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = old_path(cur);
    let mut f = File::create(&tmp).map_err(|e| format!("Gagal buat file tmp: {e}"))?;
    f.write_all(bytes).map_err(|e| format!("Gagal tulis file tmp: {e}"))?;
    f.flush().map_err(|e| e.to_string())?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Gagal chmod +x: {e}"))?;
    fs::rename(&tmp, cur).map_err(|e| format!("Gagal replace binary: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_tags() {
        assert!(is_newer("v0.7.0", "0.6.0"));
        assert!(is_newer("v1.0.0", "0.9.9"));
        assert!(!is_newer("v0.6.0", "0.6.0"));
        assert!(!is_newer("v0.5.9", "0.6.0"));
    }

    #[test]
    fn extracts_release_fields() {
        let j = r#"{"tag_name":"v0.7.0","assets":[{"browser_download_url":"https://github.com/a/b/releases/download/v0.7.0/mikrotik-reset-windows-x86_64.exe"},{"browser_download_url":"https://github.com/a/b/releases/download/v0.7.0/mikrotik-reset-windows-x86_64.exe.chunks"}]}"#;
        assert_eq!(extract_json_str(j, "tag_name").as_deref(), Some("v0.7.0"));
        assert!(find_asset_url(j, "mikrotik-reset-windows-x86_64.exe").is_some());
        assert!(find_asset_url(j, "mikrotik-reset-windows-x86_64.exe.chunks").is_some());
    }

    #[test]
    fn parses_chunk_manifest() {
        let m = "TOTAL:131072\n0:0:65536:abc\n1:65536:65536:def\n";
        let (tot, list) = parse_manifest(m).unwrap();
        assert_eq!(tot, 131072);
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].off, 65536);
    }
}
