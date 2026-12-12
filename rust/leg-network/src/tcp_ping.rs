//! TCP connect latency stats (baseline tcp_ping_stats): resolve once,
//! round-robin addresses, samples = connect time only, pstdev jitter.
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct TcpPing {
    pub ok: bool,
    pub sent: usize,
    pub ok_count: usize,
    pub error_kind: Option<&'static str>,
    pub loss_pct: Option<f64>,
    pub total_ms: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub samples: Vec<f64>,
}
fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}
pub fn stats_from_samples(
    samples: &[f64],
    count: usize,
    sent: usize,
    total_ms: f64,
    err: Option<&'static str>,
) -> TcpPing {
    // Drop non-finite samples: NaN/inf would poison avg/jitter and
    // serialize as null while ok=true.
    let samples: Vec<f64> = samples.iter().copied().filter(|x| x.is_finite()).collect();
    let samples = &samples[..];
    let ok_n = samples.len();
    let count = count.max(ok_n);
    let total_ms = if total_ms.is_finite() { total_ms } else { 0.0 };
    let loss = if count > 0 {
        round1((count - ok_n) as f64 / count as f64 * 100.0)
    } else {
        100.0
    };
    if samples.is_empty() {
        return TcpPing {
            ok: false,
            sent,
            ok_count: 0,
            error_kind: Some(err.unwrap_or("other")),
            loss_pct: if sent > 0 { Some(loss) } else { None },
            total_ms: round1(total_ms),
            min_ms: None,
            avg_ms: None,
            max_ms: None,
            jitter_ms: None,
            samples: vec![],
        };
    }
    let avg = samples.iter().sum::<f64>() / ok_n as f64;
    let jit = if ok_n > 1 {
        (samples.iter().map(|x| (x - avg).powi(2)).sum::<f64>() / ok_n as f64).sqrt()
    } else {
        0.0
    };
    TcpPing {
        ok: true,
        sent: count,
        ok_count: ok_n,
        error_kind: None,
        loss_pct: Some(loss),
        total_ms: round1(total_ms),
        min_ms: Some(round1(
            samples.iter().cloned().fold(f64::INFINITY, f64::min),
        )),
        avg_ms: Some(round1(avg)),
        max_ms: Some(round1(
            samples.iter().cloned().fold(f64::NEG_INFINITY, f64::max),
        )),
        jitter_ms: Some(round1(jit)),
        samples: samples.iter().map(|x| round1(*x)).collect(),
    }
}
pub fn tcp_ping_stats(
    host: &str,
    port: u16,
    count: usize,
    timeout: Duration,
    family: u8,
) -> TcpPing {
    let t_all = Instant::now();
    let addrs: Vec<_> = match crate::dns::resolve_timed(host, port, timeout) {
        Ok(it) => it
            .into_iter()
            .filter(|a| family == 0 || (family == 4 && a.is_ipv4()) || (family == 6 && a.is_ipv6()))
            .collect(),
        Err(_) => vec![],
    };
    if addrs.is_empty() {
        return stats_from_samples(
            &[],
            count,
            0,
            t_all.elapsed().as_secs_f64() * 1000.0,
            Some("dns"),
        );
    }
    let mut samples = Vec::new();
    let mut err_kind = None;
    for i in 0..count {
        let addr = addrs[i % addrs.len()];
        let t0 = Instant::now();
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(_) => samples.push(t0.elapsed().as_secs_f64() * 1000.0),
            Err(e) => {
                err_kind = Some(match e.kind() {
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "timeout",
                    std::io::ErrorKind::ConnectionRefused => "refused",
                    _ => err_kind.unwrap_or("other"),
                });
            }
        }
    }
    let sent = if count > 0 { count } else { 0 };
    stats_from_samples(
        &samples,
        count,
        sent,
        t_all.elapsed().as_secs_f64() * 1000.0,
        err_kind,
    )
}
