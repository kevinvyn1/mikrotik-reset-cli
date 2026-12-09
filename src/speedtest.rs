use native_tls::TlsConnector;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct SpeedResult {
    pub ping_ms: f64,
    pub jitter_ms: f64,
    pub down_mbps: f64,
    pub up_mbps: f64,
}

pub fn run_real_speedtest<F>(mut on_stage: F) -> Result<SpeedResult, String>
where
    F: FnMut(&str, f32),
{
    on_stage("Mengukur Ping & Jitter...", 0.1);
    let (ping_ms, jitter_ms) = measure_ping("1.1.1.1", 443, 5)?;

    on_stage("Menguji Download (10 MB)...", 0.35);
    let down_mbps = measure_download(10_000_000, |p| {
        on_stage("Menguji Download (10 MB)...", 0.35 + p * 0.35);
    })?;

    on_stage("Menguji Upload (2 MB)...", 0.72);
    let up_mbps = measure_upload(2_000_000)?;

    on_stage("Selesai.", 1.0);
    Ok(SpeedResult {
        ping_ms,
        jitter_ms,
        down_mbps,
        up_mbps,
    })
}

fn measure_ping(host: &str, port: u16, count: usize) -> Result<(f64, f64), String> {
    let addr: SocketAddr = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| format!("DNS error: {e}"))?
        .next()
        .ok_or_else(|| "Alamat tidak ditemukan".to_string())?;

    let mut rtts = Vec::with_capacity(count);
    for _ in 0..count {
        let t0 = Instant::now();
        TcpStream::connect_timeout(&addr, Duration::from_secs(3))
            .map_err(|e| format!("Ping gagal ke {host}: {e}"))?;
        rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let mut j_sum = 0.0;
    for w in rtts.windows(2) {
        j_sum += (w[1] - w[0]).abs();
    }
    let jitter = if rtts.len() > 1 {
        j_sum / (rtts.len() - 1) as f64
    } else {
        0.0
    };
    Ok((avg, jitter))
}

fn measure_download<F>(bytes_req: usize, mut on_prog: F) -> Result<f64, String>
where
    F: FnMut(f32),
{
    let host = "speed.cloudflare.com";
    let tcp = TcpStream::connect((host, 443)).map_err(|e| format!("Koneksi download gagal: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(20)));
    let tls = TlsConnector::new().map_err(|e| format!("TLS error: {e}"))?;
    let mut s = tls.connect(host, tcp).map_err(|e| format!("TLS handshake gagal: {e}"))?;

    let req = format!(
        "GET /__down?bytes={bytes_req} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mikrotik-control\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).map_err(|e| format!("Write error: {e}"))?;
    s.flush().map_err(|e| format!("Flush error: {e}"))?;

    let mut hdr = Vec::new();
    let mut one = [0u8; 1];
    loop {
        let n = s.read(&mut one).map_err(|e| format!("Read header error: {e}"))?;
        if n == 0 {
            break;
        }
        hdr.push(one[0]);
        if hdr.ends_with(b"\r\n\r\n") || hdr.len() > 16384 {
            break;
        }
    }

    let t0 = Instant::now();
    let mut got = 0usize;
    let mut buf = [0u8; 32768];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                got += n;
                on_prog((got as f32 / bytes_req as f32).clamp(0.0, 1.0));
            }
            Err(e) => return Err(format!("Download terputus: {e}")),
        }
    }
    let secs = t0.elapsed().as_secs_f64().max(0.001);
    Ok((got as f64 * 8.0) / (secs * 1_000_000.0))
}

fn measure_upload(bytes_send: usize) -> Result<f64, String> {
    let host = "speed.cloudflare.com";
    let tcp = TcpStream::connect((host, 443)).map_err(|e| format!("Koneksi upload gagal: {e}"))?;
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(20)));
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
    let tls = TlsConnector::new().map_err(|e| format!("TLS error: {e}"))?;
    let mut s = tls.connect(host, tcp).map_err(|e| format!("TLS handshake gagal: {e}"))?;

    let req_head = format!(
        "POST /__up HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mikrotik-control\r\nContent-Type: application/octet-stream\r\nContent-Length: {bytes_send}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req_head.as_bytes()).map_err(|e| format!("Write error: {e}"))?;

    let payload = vec![0x55u8; 32768];
    let mut sent = 0usize;
    let t0 = Instant::now();
    while sent < bytes_send {
        let take = (bytes_send - sent).min(payload.len());
        s.write_all(&payload[..take]).map_err(|e| format!("Upload gagal: {e}"))?;
        sent += take;
    }
    s.flush().map_err(|e| format!("Flush error: {e}"))?;

    let mut resp = [0u8; 512];
    let _ = s.read(&mut resp);
    let secs = t0.elapsed().as_secs_f64().max(0.001);
    Ok((sent as f64 * 8.0) / (secs * 1_000_000.0))
}
