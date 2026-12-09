use native_tls::TlsConnector;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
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
    on_stage("Mengukur Ping...", 0.1);
    let (ping_ms, jitter_ms) = measure_ping("1.1.1.1", 443, 7)?;

    on_stage("Menguji Download (4-stream)...", 0.3);
    let down_mbps = measure_download_multi(4, Duration::from_secs(7), |p| {
        on_stage("Menguji Download (4-stream)...", 0.3 + p * 0.35);
    })?;

    on_stage("Menguji Upload (4-stream)...", 0.7);
    let up_mbps = measure_upload_multi(4, Duration::from_secs(6))?;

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
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let trimmed = if rtts.len() > 2 { &rtts[..rtts.len() - 1] } else { &rtts[..] };
    let median = trimmed[trimmed.len() / 2];

    let mut j_sum = 0.0;
    for w in trimmed.windows(2) {
        j_sum += (w[1] - w[0]).abs();
    }
    let jitter = if trimmed.len() > 1 {
        j_sum / (trimmed.len() - 1) as f64
    } else {
        0.0
    };
    Ok((median, jitter))
}

fn measure_download_multi<F>(streams: usize, dur: Duration, mut on_prog: F) -> Result<f64, String>
where
    F: FnMut(f32),
{
    let host = "speed.cloudflare.com";
    let stop = Arc::new(AtomicBool::new(false));
    let counted = Arc::new(AtomicUsize::new(0));
    let t0 = Instant::now();
    let warmup = Duration::from_secs(1);

    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let stop = Arc::clone(&stop);
        let counted = Arc::clone(&counted);
        handles.push(thread::spawn(move || {
            let tcp = match TcpStream::connect((host, 443)) {
                Ok(s) => s,
                Err(_) => return,
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(4)));
            let tls = match TlsConnector::new() {
                Ok(c) => c,
                Err(_) => return,
            };
            let mut s = match tls.connect(host, tcp) {
                Ok(x) => x,
                Err(_) => return,
            };
            let req = format!(
                "GET /__down?bytes=25000000 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mikrotik-control\r\nConnection: close\r\n\r\n"
            );
            if s.write_all(req.as_bytes()).is_err() {
                return;
            }
            let _ = s.flush();

            let mut hdr = Vec::new();
            let mut one = [0u8; 1];
            while let Ok(n) = s.read(&mut one) {
                if n == 0 {
                    return;
                }
                hdr.push(one[0]);
                if hdr.ends_with(b"\r\n\r\n") || hdr.len() > 16384 {
                    break;
                }
            }

            let mut buf = [0u8; 32768];
            while !stop.load(Ordering::Relaxed) {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if t0.elapsed() >= warmup {
                            counted.fetch_add(n, Ordering::Relaxed);
                        }
                    }
                }
            }
        }));
    }

    while t0.elapsed() < dur {
        let p = (t0.elapsed().as_secs_f32() / dur.as_secs_f32()).clamp(0.0, 1.0);
        on_prog(p);
        thread::sleep(Duration::from_millis(100));
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }

    let bytes = counted.load(Ordering::Relaxed);
    if bytes == 0 {
        return Err("Download test gagal".to_string());
    }
    let active_secs = dur.saturating_sub(warmup).as_secs_f64().max(0.5);
    Ok((bytes as f64 * 8.0) / (active_secs * 1_000_000.0))
}

fn measure_upload_multi(streams: usize, dur: Duration) -> Result<f64, String> {
    let host = "speed.cloudflare.com";
    let stop = Arc::new(AtomicBool::new(false));
    let counted = Arc::new(AtomicUsize::new(0));
    let t0 = Instant::now();
    let warmup = Duration::from_secs(1);

    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let stop = Arc::clone(&stop);
        let counted = Arc::clone(&counted);
        handles.push(thread::spawn(move || {
            let tcp = match TcpStream::connect((host, 443)) {
                Ok(s) => s,
                Err(_) => return,
            };
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(4)));
            let tls = match TlsConnector::new() {
                Ok(c) => c,
                Err(_) => return,
            };
            let mut s = match tls.connect(host, tcp) {
                Ok(x) => x,
                Err(_) => return,
            };
            let chunk_total = 4_000_000usize;
            let req_head = format!(
                "POST /__up HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mikrotik-control\r\nContent-Type: application/octet-stream\r\nContent-Length: {chunk_total}\r\nConnection: close\r\n\r\n"
            );
            if s.write_all(req_head.as_bytes()).is_err() {
                return;
            }
            let payload = vec![0x55u8; 32768];
            let mut sent = 0usize;
            while sent < chunk_total && !stop.load(Ordering::Relaxed) {
                let take = (chunk_total - sent).min(payload.len());
                if s.write_all(&payload[..take]).is_err() {
                    break;
                }
                sent += take;
                if t0.elapsed() >= warmup {
                    counted.fetch_add(take, Ordering::Relaxed);
                }
            }
            let _ = s.flush();
        }));
    }

    while t0.elapsed() < dur {
        thread::sleep(Duration::from_millis(100));
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }

    let bytes = counted.load(Ordering::Relaxed);
    if bytes == 0 {
        return Err("Upload test gagal".to_string());
    }
    let active_secs = dur.saturating_sub(warmup).as_secs_f64().max(0.5);
    Ok((bytes as f64 * 8.0) / (active_secs * 1_000_000.0))
}
