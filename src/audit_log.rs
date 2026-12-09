use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn write_audit_log(
    p: &Path,
    h: &str,
    pt: u16,
    tls: bool,
    cmd: &str,
    tu: Option<&str>,
    dry: bool,
    st: &str,
    dt: &str,
) -> io::Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let ln = format!(
        "{{\"ts_unix\":{},\"host\":\"{}\",\"port\":{},\"tls\":{},\"subcommand\":\"{}\",\"target_user\":{},\"dry_run\":{},\"status\":\"{}\",\"detail\":\"{}\"}}\n",
        ts,
        esc(h),
        pt,
        tls,
        esc(cmd),
        match tu {
            Some(u) => format!("\"{}\"", esc(u)),
            None => "null".to_string(),
        },
        dry,
        esc(st),
        esc(dt),
    );

    let mut f = OpenOptions::new().create(true).append(true).open(p)?;
    f.write_all(ln.as_bytes())
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            x => o.push(x),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn appends_jsonl_audit_entry() {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("mikrotik_audit_{ns}.jsonl"));

        write_audit_log(&p, "192.168.88.1", 8728, false, "reset-password", Some("admin"), true, "ok", "dry-run passed").unwrap();

        let s = fs::read_to_string(&p).unwrap();
        assert!(s.contains("\"host\":\"192.168.88.1\""));
        assert!(s.contains("\"dry_run\":true"));
        let _ = fs::remove_file(&p);
    }
}
