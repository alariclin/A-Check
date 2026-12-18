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
const LOW_QUOTA: [&str; 3] = ["greynoise", "ipapiis", "iplocate"];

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
    if e.contains("429") || e.contains("too many requests") || e.contains("rate limit") {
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

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--self-test") {
        return ExitCode::from(self_test() as u8);
    }
    let mut state_path = ".source-probe-state.json".to_string();
    let mut weekday: u32 = 1; // Mon=0..Sun=6; default counts low-quota
    let mut inputs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--state" => {
                i += 1;
                state_path = argv.get(i).cloned().unwrap_or_default();
            }
            "--weekday" => {
                i += 1;
                weekday = argv.get(i).and_then(|s| s.parse().ok()).unwrap_or(1);
            }
            other => inputs.push(other.to_string()),
        }
        i += 1;
    }
    if inputs.is_empty() {
        eprintln!("usage: source-probe [--state PATH] [--weekday N] probe.json [recheck.json]");
        return ExitCode::from(1);
    }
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
        let next = match class {
            Class::Ok | Class::RateLimited => 0,
            Class::Transient => prev,
            Class::Structural => prev + 1,
        };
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
    ];
    for ((ok, err), want) in cases {
        if classify(ok, err) != want {
            println!("self-test FAIL: {err:?}");
            return 1;
        }
    }
    println!("self-test OK: 4-state classification");
    0
}
