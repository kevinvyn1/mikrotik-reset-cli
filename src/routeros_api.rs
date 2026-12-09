use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sentence {
    pub reply: String,
    pub attrs: HashMap<String, String>,
}

pub struct RouterOsClient {
    stream: TcpStream,
}

impl RouterOsClient {
    pub fn connect(host: &str, port: u16, timeout_secs: u64) -> io::Result<Self> {
        let addr_str = format!("{host}:{port}");
        let addr = addr_str
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid host address"))?;

        let timeout = Duration::from_secs(timeout_secs);
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Self { stream })
    }

    pub fn login(&mut self, username: &str, password: &str) -> Result<(), String> {
        let words = vec![
            "/login".to_string(),
            format!("=name={username}"),
            format!("=password={password}"),
        ];
        let responses = self.execute(&words)?;
        if let Some(trap) = responses.iter().find(|s| s.reply == "!trap" || s.reply == "!fatal") {
            let msg = trap
                .attrs
                .get("message")
                .cloned()
                .unwrap_or_else(|| "Authentication failed".to_string());
            return Err(msg);
        }
        if let Some(done) = responses.iter().find(|s| s.reply == "!done") {
            if done.attrs.contains_key("ret") {
                return Err(
                    "RouterOS requested legacy pre-6.43 MD5 challenge login, which is unsupported in std-only mode. Upgrade RouterOS >= 6.43 or enable plaintext API login."
                        .to_string(),
                );
            }
            return Ok(());
        }
        Err("Unexpected login response from RouterOS".to_string())
    }

    pub fn find_user_id(&mut self, target_username: &str) -> Result<String, String> {
        let words = vec![
            "/user/print".to_string(),
            format!("?name={target_username}"),
            "=.proplist=.id,name".to_string(),
        ];
        let responses = self.execute(&words)?;
        check_trap(&responses)?;

        for sentence in responses {
            if sentence.reply == "!re" {
                if let Some(id) = sentence.attrs.get(".id") {
                    return Ok(id.clone());
                }
            }
        }
        Err(format!("User '{target_username}' not found on MikroTik"))
    }

    pub fn reset_user_password(
        &mut self,
        target_username: &str,
        new_password: &str,
    ) -> Result<(), String> {
        let user_id = self.find_user_id(target_username)?;
        let words = vec![
            "/user/set".to_string(),
            format!("=.id={user_id}"),
            format!("=password={new_password}"),
        ];
        let responses = self.execute(&words)?;
        check_trap(&responses)?;
        Ok(())
    }

    pub fn save_backup(&mut self, name: &str) -> Result<(), String> {
        let words = vec![
            "/system/backup/save".to_string(),
            format!("=name={name}"),
        ];
        let responses = self.execute(&words)?;
        check_trap(&responses)?;
        Ok(())
    }

    pub fn reset_configuration(
        &mut self,
        no_defaults: bool,
        keep_users: bool,
        skip_backup: bool,
        run_after_reset: Option<&str>,
    ) -> Result<(), String> {
        let mut words = vec![
            "/system/reset-configuration".to_string(),
            format!("=no-defaults={}", yes_no(no_defaults)),
            format!("=keep-users={}", yes_no(keep_users)),
            format!("=skip-backup={}", yes_no(skip_backup)),
        ];
        if let Some(script) = run_after_reset {
            words.push(format!("=run-after-reset={script}"));
        }

        // RouterOS may drop the TCP connection immediately while rebooting to reset.
        match self.execute(&words) {
            Ok(responses) => check_trap(&responses),
            Err(e) if e.contains("UnexpectedEof") || e.contains("connection") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn execute(&mut self, words: &[String]) -> Result<Vec<Sentence>, String> {
        self.write_sentence(words)
            .map_err(|e| format!("Failed sending RouterOS API command: {e}"))?;

        let mut sentences = Vec::new();
        loop {
            let raw_words = self
                .read_sentence()
                .map_err(|e| format!("Failed reading RouterOS API response: {e}"))?;
            if raw_words.is_empty() {
                continue;
            }
            let sentence = parse_sentence(&raw_words);
            let is_terminal = sentence.reply == "!done" || sentence.reply == "!fatal";
            sentences.push(sentence);
            if is_terminal {
                break;
            }
        }
        Ok(sentences)
    }

    fn write_sentence(&mut self, words: &[String]) -> io::Result<()> {
        for word in words {
            let bytes = word.as_bytes();
            let len_bytes = encode_length(bytes.len());
            self.stream.write_all(&len_bytes)?;
            self.stream.write_all(bytes)?;
        }
        self.stream.write_all(&[0])?;
        self.stream.flush()
    }

    fn read_sentence(&mut self) -> io::Result<Vec<String>> {
        let mut words = Vec::new();
        loop {
            let len = decode_length(&mut self.stream)?;
            if len == 0 {
                break;
            }
            let mut buf = vec![0u8; len];
            self.stream.read_exact(&mut buf)?;
            words.push(String::from_utf8_lossy(&buf).into_owned());
        }
        Ok(words)
    }
}

fn yes_no(val: bool) -> &'static str {
    if val {
        "yes"
    } else {
        "no"
    }
}

fn check_trap(responses: &[Sentence]) -> Result<(), String> {
    if let Some(trap) = responses
        .iter()
        .find(|s| s.reply == "!trap" || s.reply == "!fatal")
    {
        let msg = trap
            .attrs
            .get("message")
            .cloned()
            .unwrap_or_else(|| "RouterOS returned an error".to_string());
        return Err(msg);
    }
    Ok(())
}

pub fn parse_sentence(words: &[String]) -> Sentence {
    let reply = words.first().cloned().unwrap_or_default();
    let mut attrs = HashMap::new();
    for word in words.iter().skip(1) {
        if let Some(rest) = word.strip_prefix('=') {
            if let Some((k, v)) = rest.split_once('=') {
                attrs.insert(k.to_string(), v.to_string());
            } else {
                attrs.insert(rest.to_string(), String::new());
            }
        }
    }
    Sentence { reply, attrs }
}

pub fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x4000 {
        let v = (len as u16) | 0x8000;
        v.to_be_bytes().to_vec()
    } else if len < 0x20_0000 {
        let v = (len as u32) | 0xC0_0000;
        let b = v.to_be_bytes();
        vec![b[1], b[2], b[3]]
    } else if len < 0x1000_0000 {
        let v = (len as u32) | 0xE000_0000;
        v.to_be_bytes().to_vec()
    } else {
        let mut out = vec![0xF0];
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out
    }
}

pub fn decode_length<R: Read>(reader: &mut R) -> io::Result<usize> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first)?;
    let b0 = first[0];

    if (b0 & 0x80) == 0 {
        Ok(b0 as usize)
    } else if (b0 & 0xC0) == 0x80 {
        let mut b1 = [0u8; 1];
        reader.read_exact(&mut b1)?;
        Ok((((b0 & 0x3F) as usize) << 8) | (b1[0] as usize))
    } else if (b0 & 0xE0) == 0xC0 {
        let mut rest = [0u8; 2];
        reader.read_exact(&mut rest)?;
        Ok((((b0 & 0x1F) as usize) << 16)
            | ((rest[0] as usize) << 8)
            | (rest[1] as usize))
    } else if (b0 & 0xF0) == 0xE0 {
        let mut rest = [0u8; 3];
        reader.read_exact(&mut rest)?;
        Ok((((b0 & 0x0F) as usize) << 24)
            | ((rest[0] as usize) << 16)
            | ((rest[1] as usize) << 8)
            | (rest[2] as usize))
    } else {
        let mut rest = [0u8; 4];
        reader.read_exact(&mut rest)?;
        Ok(u32::from_be_bytes(rest) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_lengths() {
        for &len in &[0usize, 1, 127, 128, 16383, 16384, 2_097_151, 2_097_152] {
            let encoded = encode_length(len);
            let mut cursor = Cursor::new(encoded);
            let decoded = decode_length(&mut cursor).unwrap();
            assert_eq!(len, decoded);
        }
    }

    #[test]
    fn parses_sentence_attributes() {
        let words = vec![
            "!re".to_string(),
            "=.id=*1".to_string(),
            "=name=admin".to_string(),
        ];
        let s = parse_sentence(&words);
        assert_eq!(s.reply, "!re");
        assert_eq!(s.attrs.get(".id").map(String::as_str), Some("*1"));
        assert_eq!(s.attrs.get("name").map(String::as_str), Some("admin"));
    }
}
