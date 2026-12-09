use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn write_audit_log(
    path: &Path,
    host: &str,
    port: u16,
    tls: bool,
    subcommand: &str,
    target_user: Option<&str>,
    dry_run: bool,
    status: &str,
    detail: &str,
) -> io::Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let line = format!(
        "{{\"ts_unix\":{},\"host\":\"{}\",\"port\":{},\"tls\":{},\"subcommand\":\"{}\",\"target_user\":{},\"dry_run\":{},\"status\":\"{}\",\"detail\":\"{}\"}}\n",
        ts,
        escape_json(host),
        port,
        tls,
        escape_json(subcommand),
        match target_user {
            Some(u) => format!("\"{}\"", escape_json(u)),
            None => "null".to_string(),
        },
        dry_run,
        escape_json(status),
        escape_json(detail),
    );

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn appends_jsonl_audit_entry() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("mikrotik_audit_{nanos}.jsonl"));

        write_audit_log(
            &path,
            "192.168.88.1",
            8728,
            false,
            "reset-password",
            Some("admin"),
            true,
            "ok",
            "dry-run passed",
        )
        .unwrap();

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"host\":\"192.168.88.1\""));
        assert!(content.contains("\"dry_run\":true"));
        let _ = fs::remove_file(&path);
    }
}
