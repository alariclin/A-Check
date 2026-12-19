//! Daily source liveness probe, Rust rewrite (2026-12-18) of the
//! former .github/scripts/source_probe.py. Input: one or more
//! `acheck-rs --json <ip>` output files (second file = recheck IP).
//! Each source in `sources` is classified ok / rate_limited /
//! waf_or_transient / structural_down from its ok/err fields.
//! Only structural_down increments the consecutive-day counter in
//! the state file; ok/rate_limited reset it, waf_or_transient holds
//! it. Low-quota sources count only Mon/Thu UTC (workflow passes
//! --weekday). Exit 2 + ALERT_KEYS=... at >= 3 consecutive days.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::process::ExitCode;

const ALERT_AFTER_DAYS: u64 = 3;
// Low daily/weekly no-key quotas (2026-12-19 online leg): GreyNoise
// 25/week, ipapi.is 30/day, iplocate ~50/day, proxycheck 100/day,
// HackerTarget 50/day (2 calls per report). Counted Mon/Thu only.
const LOW_QUOTA: [&str; 5] = [
    "greynoise",
    "ipapiis",
    "iplocate",
    "proxycheck",
    "hackertarget",
];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Class {
    Ok,
    RateLimited,
    Transient,
    Structural,
}

fn classify(ok: bool, err: &str) -> Class {
    if ok {
        return Class::Ok;
    }
    let e = err.to_lowercase();
    // proxycheck v3 quota exhaustion is HTTP 403 + "denied" text
    // (100/day no-key), not 429; classify as rate-limited, not
    // structural/transient (2026-12-19 online leg).
    if e.contains("429")
        || e.contains("too many requests")
        || e.contains("rate limit")
        || e.contains("denied")
        || e.contains("quota")
    {
        return Class::RateLimited;
    }
    // Structural heads win over transient hints quoted inside them.
    let structural = [
        "http 404",
        "http 410",
        "http 400",
        "http 422",
        "missing",
        "invalid",
        "schema",
        "parse",
        "ip mismatch",
        "skipped",
    ];
    let transient = [
        "timeout",
        "timed out",
        "deadline",
        "connection",
        "dns",
        "resolve",
        "http 401",
        "http 403",
        "http 408",
        "http 425",
        "http 5",
        "challenge",
        "eof",
        "unreachable",
        "temporarily",
        "service unavailable",
        "reset",
    ];
    // "skipped" = source not attempted (quota/config), never counts.
    if e == "skipped"
        || e.contains("error sending request")
        || e.contains("list download failed")
        || e.contains("operation timed out")
    {
        return Class::Transient;
    }
    if structural.iter().any(|h| e.contains(h)) && !transient.iter().any(|h| e.starts_with(h)) {
        return Class::Structural;
    }
    if transient.iter().any(|h| e.contains(h)) {
        return Class::Transient;
    }
    Class::Structural
}

fn sources_of(path: &str) -> Result<BTreeMap<String, Class>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(text.trim()).map_err(|e| e.to_string())?;
    let obj = v
        .get("sources")
        .and_then(Value::as_object)
        .ok_or("no sources object in probe output")?;
    Ok(obj
        .iter()
        .map(|(k, s)| {
            (
                k.clone(),
                classify(
                    s.get("ok").and_then(Value::as_bool).unwrap_or(false),
                    s.get("err").and_then(Value::as_str).unwrap_or(""),
                ),
            )
        })
        .collect())
}

fn next_count(prev: u64, class: Class) -> u64 {
    match class {
        Class::Ok | Class::RateLimited => 0,
        Class::Transient => prev,
        // State file is untrusted input: a corrupt/huge counter must
        // saturate, never overflow-panic (debug) or wrap to 0 and
        // silently clear the alert streak (release).
        Class::Structural => prev.saturating_add(1),
    }
}

struct ProbeArgs {
    state_path: String,
    weekday: u32,
    inputs: Vec<String>,
}

fn parse_args(argv: &[String]) -> Result<ProbeArgs, String> {
    let mut state_path = ".source-probe-state.json".to_string();
    let mut weekday: u32 = 1; // Mon=0..Sun=6; default counts low-quota
    let mut inputs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--state" => {
                i += 1;
                state_path = argv
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .ok_or("--state requires a PATH value")?;
            }
            "--weekday" => {
                i += 1;
                let raw = argv.get(i).ok_or("--weekday requires a value 0..=6")?;
                weekday = raw
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n <= 6)
                    .ok_or_else(|| format!("--weekday must be 0..=6, got {raw:?}"))?;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option {other:?}"));
            }
            other => inputs.push(other.to_string()),
        }
        i += 1;
    }
    if inputs.is_empty() {
        return Err("no probe input file".to_string());
    }
    Ok(ProbeArgs {
        state_path,
        weekday,
        inputs,
    })
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--self-test") {
        return ExitCode::from(self_test() as u8);
    }
    let ProbeArgs {
        state_path,
        weekday,
        inputs,
    } = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("probe error: {e}");
            eprintln!("usage: source-probe [--state PATH] [--weekday N] probe.json [recheck.json]");
            return ExitCode::from(1);
        }
    };
    let mut merged = match sources_of(&inputs[0]) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("probe error: {e}");
            return ExitCode::from(1);
        }
    };
    // Recheck: a source structural/transient on IP1 but ok on IP2 is ok.
    if let Some(second) = inputs.get(1) {
        match sources_of(second) {
            Ok(m2) => {
                for (k, c) in m2 {
                    let cur = merged.get(&k).copied();
                    if c == Class::Ok
                        || cur.is_none()
                        || (cur == Some(Class::Structural) && c != Class::Structural)
                    {
                        merged.insert(k, c);
                    }
                }
            }
            Err(e) => eprintln!("warning: recheck unreadable: {e}"),
        }
    }
    let mut state: Map<String, Value> = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .and_then(|v: Value| v.as_object().cloned())
        .unwrap_or_default();
    let low_quota_day = matches!(weekday, 0 | 3);
    let mut alerts: Vec<String> = Vec::new();
    for (key, class) in &merged {
        if LOW_QUOTA.contains(&key.as_str()) && !low_quota_day {
            println!("{key}: skipped (low-quota, Mon/Thu only)");
            continue;
        }
        let prev = state.get(key).and_then(Value::as_u64).unwrap_or(0);
        let next = next_count(prev, *class);
        println!("{key}: {class:?} consecutive_structural={next}");
        state.insert(key.clone(), json!(next));
        if next >= ALERT_AFTER_DAYS {
            alerts.push(key.clone());
        }
    }
    if let Err(e) = std::fs::write(
        &state_path,
        serde_json::to_string_pretty(&Value::Object(state)).unwrap(),
    ) {
        eprintln!("probe error: cannot write state: {e}");
        return ExitCode::from(1);
    }
    if alerts.is_empty() {
        ExitCode::from(0)
    } else {
        println!("ALERT_KEYS={}", alerts.join(","));
        ExitCode::from(2)
    }
}

fn self_test() -> i32 {
    let cases = [
        ((true, ""), Class::Ok),
        ((false, "HTTP 429"), Class::RateLimited),
        ((false, "HTTP 403 challenge"), Class::Transient),
        ((false, "timeout"), Class::Transient),
        ((false, "HTTP 404"), Class::Structural),
        (
            (false, "missing field: timeout_ms renamed"),
            Class::Structural,
        ),
        ((false, "skipped"), Class::Transient),
        // proxycheck v3 quota: 403 + denied text = rate-limited.
        (
            (false, "HTTP 403: denied, 100 queries exhausted"),
            Class::RateLimited,
        ),
    ];
    for ((ok, err), want) in cases {
        if classify(ok, err) != want {
            println!("self-test FAIL: {err:?}");
            return 1;
        }
    }
    // Overflow regression: huge state counter saturates, no panic/wrap.
    if next_count(u64::MAX, Class::Structural) != u64::MAX
        || next_count(2, Class::Structural) != 3
        || next_count(u64::MAX, Class::Ok) != 0
    {
        println!("self-test FAIL: next_count saturation");
        return 1;
    }
    // Strict args: missing values / bad weekday / unknown option fail.
    for bad in [
        vec!["--state".to_string()],
        vec!["--weekday".to_string()],
        vec![
            "--weekday".to_string(),
            "x".to_string(),
            "p.json".to_string(),
        ],
        vec![
            "--weekday".to_string(),
            "7".to_string(),
            "p.json".to_string(),
        ],
        vec!["--foo".to_string(), "p.json".to_string()],
        vec![],
    ] {
        if parse_args(&bad).is_ok() {
            println!("self-test FAIL: parse_args accepted {bad:?}");
            return 1;
        }
    }
    if parse_args(&[
        "--weekday".to_string(),
        "0".to_string(),
        "p.json".to_string(),
    ])
    .is_err()
        || !LOW_QUOTA.contains(&"proxycheck")
        || !LOW_QUOTA.contains(&"hackertarget")
    {
        println!("self-test FAIL: parse_args/low-quota roster");
        return 1;
    }
    println!("self-test OK: 4-state classification + saturation + strict args");
    0
}
