//! Multi-region download speed. v4: 28 Vultr hosts /vultr.com.100MB.bin;
//! v6: 11 dual-stack endpoints. Caps: 200MiB/node, 1GiB/segment,
//! min sample 8192B, 5s/node direct (3 streams), proxy 4s/hub x5 hubs.
//! Byte-stream opening (TLS) is injected; measurement math is here.

pub const DL_CAP_BYTES: u64 = 200 * 1024 * 1024;
pub const SPEED_RUN_CAP_BYTES: u64 = 1024 * 1024 * 1024;
pub const SPEED_MIN_SAMPLE_BYTES: u64 = 8192;
pub const SPEED_FILE: &str = "/vultr.com.100MB.bin";
pub const SPEED_REGIONS: &[(&str, &str)] = &[
    ("JP Tokyo", "hnd-jp-ping.vultr.com"),
    ("JP Osaka", "osk-jp-ping.vultr.com"),
    ("KR Seoul", "sel-kor-ping.vultr.com"),
    ("SG Singapore", "sgp-ping.vultr.com"),
    ("IN Mumbai", "bom-in-ping.vultr.com"),
    ("IN Bangalore", "blr-in-ping.vultr.com"),
    ("IN Delhi", "del-in-ping.vultr.com"),
    ("AU Sydney", "syd-au-ping.vultr.com"),
    ("AU Melbourne", "mel-au-ping.vultr.com"),
    ("UK London", "lon-gb-ping.vultr.com"),
    ("FR Paris", "par-fr-ping.vultr.com"),
    ("ES Madrid", "mad-es-ping.vultr.com"),
    ("DE Frankfurt", "fra-de-ping.vultr.com"),
    ("NL Amsterdam", "ams-nl-ping.vultr.com"),
    ("PL Warsaw", "waw-pl-ping.vultr.com"),
    ("SE Stockholm", "sto-se-ping.vultr.com"),
    ("CA Toronto", "tor-ca-ping.vultr.com"),
    ("US New Jersey", "nj-us-ping.vultr.com"),
    ("US Miami", "fl-us-ping.vultr.com"),
    ("US Atlanta", "ga-us-ping.vultr.com"),
    ("US Chicago", "il-us-ping.vultr.com"),
    ("US Dallas", "tx-us-ping.vultr.com"),
    ("US Seattle", "wa-us-ping.vultr.com"),
    ("US Silicon Valley", "sjo-ca-us-ping.vultr.com"),
    ("US Los Angeles", "lax-ca-us-ping.vultr.com"),
    ("BR São Paulo", "sao-br-ping.vultr.com"),
    ("MX Mexico City", "mex-mx-ping.vultr.com"),
    ("ZA Johannesburg", "jnb-za-ping.vultr.com"),
];
pub const SPEED6_ENDPOINTS: &[(&str, &str, &str)] = &[
    (
        "Global Cloudflare",
        "speed.cloudflare.com",
        "https://speed.cloudflare.com/__down?bytes=30000000",
    ),
    (
        "AU Sydney",
        "syd1-sy2.speedtest.network.ovh.net",
        "https://syd1-sy2.speedtest.network.ovh.net/files/100Mb.dat",
    ),
    (
        "SG Singapore",
        "sin-speed.hetzner.com",
        "https://sin-speed.hetzner.com/100MB.bin",
    ),
    (
        "FR OVH",
        "proof.ovh.net",
        "https://proof.ovh.net/files/100Mb.dat",
    ),
    (
        "DE Falkenstein",
        "fsn1-speed.hetzner.com",
        "https://fsn1-speed.hetzner.com/100MB.bin",
    ),
    (
        "DE Nuremberg",
        "nbg1-speed.hetzner.com",
        "https://nbg1-speed.hetzner.com/100MB.bin",
    ),
    (
        "FI Helsinki",
        "hel1-speed.hetzner.com",
        "https://hel1-speed.hetzner.com/100MB.bin",
    ),
    (
        "UK London",
        "download.thinkbroadband.com",
        "https://download.thinkbroadband.com/100MB.zip",
    ),
    (
        "NL Serverius",
        "speedtest1.serverius.net",
        "https://speedtest1.serverius.net/files/100mb.bin",
    ),
    (
        "US Ashburn",
        "ash-speed.hetzner.com",
        "https://ash-speed.hetzner.com/100MB.bin",
    ),
    (
        "US Hillsboro",
        "hil-speed.hetzner.com",
        "https://hil-speed.hetzner.com/100MB.bin",
    ),
];
pub const PROXY_SPEED_HUBS: &[&str] = &[
    "SG Singapore",
    "JP Tokyo",
    "US Los Angeles",
    "DE Frankfurt",
    "UK London",
];
pub const PROXY_SPEED_HUBS6: &[&str] = &[
    "Global Cloudflare",
    "SG Singapore",
    "DE Falkenstein",
    "UK London",
    "US Hillsboro",
];
pub fn speed_url_v4(host: &str) -> String {
    format!("https://{host}{SPEED_FILE}")
}
pub fn proxy_hubs(family: u8) -> Vec<(String, String, String)> {
    if family == 6 {
        PROXY_SPEED_HUBS6
            .iter()
            .filter_map(|name| {
                SPEED6_ENDPOINTS
                    .iter()
                    .find(|(n, _, _)| n == name)
                    .map(|(n, h, u)| {
                        let path = u
                            .splitn(4, '/')
                            .nth(3)
                            .map(|p| format!("/{p}"))
                            .unwrap_or_else(|| "/".into());
                        (n.to_string(), h.to_string(), path)
                    })
            })
            .collect()
    } else {
        PROXY_SPEED_HUBS
            .iter()
            .filter_map(|name| {
                SPEED_REGIONS
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(n, h)| (n.to_string(), h.to_string(), SPEED_FILE.to_string()))
            })
            .collect()
    }
}
pub fn mbps(bytes: u64, secs: f64) -> Option<f64> {
    if bytes <= 1 || !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    // baseline: round(mbps, 2); round-to-0.0 => None
    let v = ((bytes as f64 * 8.0 / secs / 1_000_000.0) * 100.0).round() / 100.0;
    if v == 0.0 || !v.is_finite() {
        None
    } else {
        Some(v)
    }
}
#[derive(Clone, Debug)]
pub struct SpeedRow {
    pub region: String,
    pub host: String,
    pub url: String,
    pub latency_ms: Option<f64>,
    pub down_mbps: Option<f64>,
    pub bytes: u64,
    /// Why down_mbps is None: "budget" / "latency_fail" /
    /// "min_sample" / "invalid_secs"; None when a value was measured.
    pub down_reason: Option<&'static str>,
}
/// Sequential regional run with segment budget, dynamically shared:
/// each node gets ceil(remaining / nodes_left) capped at DL_CAP, so
/// all 28 regions get a download value inside the same 1GiB total
/// (previously the first ~6 nodes ate the whole budget).
pub fn regional_run<F>(family: u8, measure: F) -> Vec<SpeedRow>
where
    F: FnMut(&str, &str, u64) -> (Option<f64>, u64, f64),
{
    regional_run_progress(family, measure, |_, _, _| {})
}

/// Same run, with a progress callback fired before each region's
/// measurement: (1-based index, total, region name). A 28-region
/// sequential run takes ~140s; without progress it looked hung,
/// especially in --json mode where stdout must stay clean until
/// the end (progress goes to stderr at the call site). The
/// measurement itself is unchanged.
pub fn regional_run_progress<F, P>(family: u8, mut measure: F, mut progress: P) -> Vec<SpeedRow>
where
    F: FnMut(&str, &str, u64) -> (Option<f64>, u64, f64),
    P: FnMut(usize, usize, &str),
{
    let targets: Vec<(String, String, String)> = if family == 6 {
        SPEED6_ENDPOINTS
            .iter()
            .map(|(n, h, u)| (n.to_string(), h.to_string(), u.to_string()))
            .collect()
    } else {
        SPEED_REGIONS
            .iter()
            .map(|(n, h)| (n.to_string(), h.to_string(), speed_url_v4(h)))
            .collect()
    };
    let mut spent: u64 = 0;
    let mut rows = Vec::new();
    let total = targets.len() as u64;
    let n_targets = targets.len();
    for (idx, (name, host, url)) in targets.into_iter().enumerate() {
        progress(idx + 1, n_targets, &name);
        let remaining = SPEED_RUN_CAP_BYTES.saturating_sub(spent);
        let nodes_left = total - idx as u64;
        let allot = if remaining >= SPEED_MIN_SAMPLE_BYTES {
            DL_CAP_BYTES.min(remaining.div_ceil(nodes_left))
        } else {
            0
        };
        let (latency, bytes, secs) = measure(&name, &url, allot);
        // Clamp to the allotment: a measure over-report must not
        // overflow the segment budget or inflate the row.
        let bytes = bytes.min(allot);
        spent = spent.saturating_add(bytes);
        // Min-sample gate: too few bytes is not a measurement.
        let down_mbps = if allot == 0 || bytes < SPEED_MIN_SAMPLE_BYTES {
            None
        } else {
            mbps(bytes, secs)
        };
        // L-1: reason explains a missing value only — a measured
        // value never carries a failure reason, and a missing
        // value always carries one (incl. invalid secs).
        // M2: latency_fail before min_sample — a dead-latency node
        // also downloads ~0 bytes, so min_sample first made
        // latency_fail unreachable and mislabelled the cause.
        let down_reason = if down_mbps.is_some() {
            None
        } else if allot == 0 {
            Some("budget")
        } else if latency.is_none() {
            Some("latency_fail")
        } else if bytes < SPEED_MIN_SAMPLE_BYTES {
            Some("min_sample")
        } else {
            Some("invalid_secs")
        };
        rows.push(SpeedRow {
            region: name,
            host,
            url,
            latency_ms: latency,
            down_mbps,
            bytes,
            down_reason,
        });
    }
    rows
}
pub fn best_row(rows: &[SpeedRow]) -> Option<&SpeedRow> {
    rows.iter()
        .filter_map(|r| r.down_mbps.filter(|v| v.is_finite()).map(|v| (r, v)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(r, _)| r)
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn progress_fires_once_per_region_in_order() {
        let mut seen: Vec<(usize, usize, String)> = Vec::new();
        let rows = regional_run_progress(
            4,
            |_, _, _| (Some(10.0), 0, 1.0),
            |i, n, name| seen.push((i, n, name.to_string())),
        );
        assert_eq!(seen.len(), rows.len());
        assert!(
            seen.iter()
                .enumerate()
                .all(|(k, (i, n, _))| *i == k + 1 && *n == rows.len())
        );
        assert_eq!(seen[0].2, rows[0].region);
    }
    #[test]
    fn m2_latency_fail_reachable() {
        let rows = regional_run(4, |_, _, _| (None, 0, 1.0));
        assert!(
            rows.iter().all(|r| r.down_reason == Some("latency_fail")),
            "{rows:?}"
        );
        let rows = regional_run(4, |_, _, _| (Some(10.0), 0, 1.0));
        assert!(
            rows.iter().all(|r| r.down_reason == Some("min_sample")),
            "{rows:?}"
        );
    }
}
