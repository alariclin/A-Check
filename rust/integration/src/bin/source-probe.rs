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

/// S06-07: deterministic, order-independent recheck merge. The
/// least-severe observation wins (a source that answered ok /
/// rate-limited on either IP is alive); Transient+RateLimited
/// previously depended on file order.
fn merge_class(a: Class, b: Class) -> Class {
    fn rank(c: Class) -> u8 {
        match c {
            Class::Ok => 0,
            Class::RateLimited => 1,
            Class::Transient => 2,
            Class::Structural => 3,
        }
    }
    if rank(a) <= rank(b) {
        a
    } else {
        b
    }
}

/// UTC epoch day (days since 1970-01-01) and weekday Mon=0..Sun=6.
fn today_epoch_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86400)
        .unwrap_or(0)
}
fn weekday_of(epoch_day: u64) -> u32 {
    // 1970-01-01 was Thursday (=3 with Mon=0).
    ((epoch_day + 3) % 7) as u32
}

/// S06-04: structural counts at most once per UTC day. State per
/// source is {count, last_counted_day}; legacy plain-number state
/// reads as (count, None). Ok/RateLimited reset and clear the
/// counted day; Transient holds both.
fn apply_day(
    prev: u64,
    last_counted_day: Option<u64>,
    today: u64,
    class: Class,
) -> (u64, Option<u64>) {
    match class {
        Class::Ok | Class::RateLimited => (0, None),
        Class::Transient => (prev, last_counted_day),
        Class::Structural => {
            if last_counted_day == Some(today) {
                (prev, last_counted_day)
            } else {
                (prev.saturating_add(1), Some(today))
            }
        }
    }
}
fn state_entry(v: Option<&Value>) -> (u64, Option<u64>) {
    match v {
        Some(Value::Number(n)) => (n.as_u64().unwrap_or(0), None),
        Some(Value::Object(o)) => (
            o.get("count").and_then(Value::as_u64).unwrap_or(0),
            o.get("last_counted_day").and_then(Value::as_u64),
        ),
        _ => (0, None),
    }
}

/// Fail-closed state load (SUPP-06): a missing file starts fresh,
/// but a present-but-corrupt state (unreadable, bad JSON, non-object,
/// garbage counter) is an error -- the old .ok() chain silently
/// zeroed every streak and overwrote the evidence.
fn load_state(path: &str) -> Result<Map<String, Value>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(e) => return Err(format!("cannot read state {path}: {e}")),
    };
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("corrupt state {path}: {e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| format!("corrupt state {path}: not a JSON object"))?;
    for (k, entry) in obj {
        let ok = match entry {
            Value::Number(n) => n.as_u64().is_some(),
            Value::Object(o) => {
                o.get("count").and_then(Value::as_u64).is_some()
                    && match o.get("last_counted_day") {
                        None | Some(Value::Null) => true,
                        Some(v) => v.as_u64().is_some(),
                    }
            }
            _ => false,
        };
        if !ok {
            return Err(format!("corrupt state {path}: bad counter for {k:?}"));
        }
    }
    Ok(obj.clone())
}

fn random_suffix() -> Option<String> {
    let mut buf = [0u8; 12];
    getrandom::getrandom(&mut buf).ok()?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(24);
    for b in buf {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    Some(s)
}

/// Atomic state replace: random O_EXCL temp in the same directory,
/// fsync, rename over the state file, fsync the directory. A crash
/// mid-write previously left a truncated state that the next run
/// silently zeroed.
fn save_state_atomic(path: &str, state: &Map<String, Value>) -> Result<(), String> {
    use std::io::Write;
    let body =
        serde_json::to_string_pretty(&Value::Object(state.clone())).map_err(|e| e.to_string())?;
    let dir = std::path::Path::new(path)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    for _ in 0..64 {
        let suffix = random_suffix().ok_or("no strong randomness")?;
        let tmp = dir.join(format!(".source-probe-state-{suffix}.tmp"));
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write state: {e}")),
        };
        let r = f
            .write_all(body.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("cannot write state: {e}"));
        drop(f);
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot write state: {e}"));
        }
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        return Ok(());
    }
    Err("cannot write state: temp name collisions".into())
}

struct ProbeArgs {
    state_path: String,
    weekday: u32,
    inputs: Vec<String>,
    help: bool,
    self_test: bool,
}

fn parse_args(argv: &[String]) -> Result<ProbeArgs, String> {
    let mut state_path = ".source-probe-state.json".to_string();
    // S06-05: default is today's UTC weekday (Mon=0..Sun=6); the
    // old fixed Tuesday silently never counted low-quota sources.
    let mut weekday: u32 = weekday_of(today_epoch_day());
    let mut inputs: Vec<String> = Vec::new();
    let mut help = false;
    let mut self_test_flag = false;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "-h" | "--help" => help = true,
            "--self-test" => self_test_flag = true,
            "--state" => {
                i += 1;
                // SUPP-06: a value starting with '-' is the next
                // option, not a path (--state --weekday used to
                // create a state file literally named --weekday;
                // --state --self-test hijacked into self-test).
                state_path = argv
                    .get(i)
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .cloned()
                    .ok_or("--state requires a PATH value")?;
            }
            "--weekday" => {
                i += 1;
                let raw = argv
                    .get(i)
                    .filter(|s| !s.starts_with('-'))
                    .ok_or("--weekday requires a value 0..=6")?;
                weekday = raw
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n <= 6)
                    .ok_or_else(|| format!("--weekday must be 0..=6, got {raw:?}"))?;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("unknown option {other:?}"));
            }
            other => inputs.push(other.to_string()),
        }
        i += 1;
    }
    if help || self_test_flag {
        return Ok(ProbeArgs {
            state_path,
            weekday,
            inputs,
            help,
            self_test: self_test_flag,
        });
    }
    if inputs.is_empty() {
        return Err("no probe input file".to_string());
    }
    if inputs.len() > 2 {
        // S06-06: usage is probe.json [recheck.json]; extra inputs
        // were silently ignored.
        return Err(format!(
            "expected at most 2 input files, got {}",
            inputs.len()
        ));
    }
    Ok(ProbeArgs {
        state_path,
        weekday,
        inputs,
        help,
        self_test: self_test_flag,
    })
}

const USAGE: &str = "usage: source-probe [--state PATH] [--weekday N] probe.json [recheck.json]";

fn main() -> ExitCode {
    // args_os + lossy: non-UTF8 argv must not panic.
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let ProbeArgs {
        state_path,
        weekday,
        inputs,
        help,
        self_test: self_test_flag,
    } = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("probe error: {e}");
            eprintln!("{USAGE}");
            return ExitCode::from(1);
        }
    };
    if help {
        println!("{USAGE}");
        println!("options: --state PATH --weekday N(0=Mon..6=Sun) --self-test -h/--help");
        return ExitCode::from(0);
    }
    if self_test_flag {
        return ExitCode::from(self_test() as u8);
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
                    let next = match merged.get(&k).copied() {
                        Some(cur) => merge_class(cur, c),
                        None => c,
                    };
                    merged.insert(k, next);
                }
            }
            Err(e) => eprintln!("warning: recheck unreadable: {e}"),
        }
    }
    let mut state: Map<String, Value> = match load_state(&state_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("probe error: {e}");
            return ExitCode::from(1);
        }
    };
    let low_quota_day = matches!(weekday, 0 | 3);
    let mut alerts: Vec<String> = Vec::new();
    for (key, class) in &merged {
        if LOW_QUOTA.contains(&key.as_str()) && !low_quota_day {
            println!("{key}: skipped (low-quota, Mon/Thu only)");
            continue;
        }
        let (prev, last_day) = state_entry(state.get(key));
        let (next, counted_day) = apply_day(prev, last_day, today_epoch_day(), *class);
        println!("{key}: {class:?} consecutive_structural={next}");
        state.insert(
            key.clone(),
            json!({"count": next, "last_counted_day": counted_day}),
        );
        if next >= ALERT_AFTER_DAYS {
            alerts.push(key.clone());
        }
    }
    if let Err(e) = save_state_atomic(&state_path, &state) {
        eprintln!("probe error: {e}");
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
    // S06-07: merge is commutative for every pair.
    for a in [
        Class::Ok,
        Class::RateLimited,
        Class::Transient,
        Class::Structural,
    ] {
        for b in [
            Class::Ok,
            Class::RateLimited,
            Class::Transient,
            Class::Structural,
        ] {
            if merge_class(a, b) != merge_class(b, a) {
                println!("self-test FAIL: merge_class order {a:?} {b:?}");
                return 1;
            }
        }
    }
    if merge_class(Class::Transient, Class::RateLimited) != Class::RateLimited {
        println!("self-test FAIL: merge Transient/RateLimited");
        return 1;
    }
    // S06-04: same-day structural repeats count once; next day adds.
    let (c1, d1) = apply_day(0, None, 100, Class::Structural);
    let (c2, d2) = apply_day(c1, d1, 100, Class::Structural);
    let (c3, _) = apply_day(c2, d2, 101, Class::Structural);
    if (c1, c2, c3) != (1, 1, 2)
        || apply_day(5, Some(100), 100, Class::Ok) != (0, None)
        || apply_day(5, Some(99), 100, Class::Transient) != (5, Some(99))
        || state_entry(Some(&json!(7))) != (7, None)
        || state_entry(Some(&json!({"count": 2, "last_counted_day": 100}))) != (2, Some(100))
    {
        println!("self-test FAIL: apply_day/state_entry");
        return 1;
    }
    // S06-05/06: weekday math + >2 inputs rejected.
    if weekday_of(0) != 3 || weekday_of(4) != 0 {
        println!("self-test FAIL: weekday_of");
        return 1;
    }
    if parse_args(&["a.json".into(), "b.json".into(), "c.json".into()]).is_ok() {
        println!("self-test FAIL: 3 inputs accepted");
        return 1;
    }
    // SUPP-06: option values may not swallow the next option;
    // -h/--help and --self-test parse as flags, never filenames.
    for bad in [
        vec!["--state".into(), "--weekday".into(), "p.json".into()],
        vec!["--state".into(), "--self-test".into(), "p.json".into()],
        vec!["--weekday".into(), "--state".into(), "p.json".into()],
        vec!["-x".into(), "p.json".into()],
    ] {
        if parse_args(&bad).is_ok() {
            println!("self-test FAIL: parse_args accepted {bad:?}");
            return 1;
        }
    }
    if !parse_args(&["-h".into()]).map(|a| a.help).unwrap_or(false)
        || !parse_args(&["--help".into()])
            .map(|a| a.help)
            .unwrap_or(false)
        || !parse_args(&["--self-test".into()])
            .map(|a| a.self_test)
            .unwrap_or(false)
    {
        println!("self-test FAIL: help/self-test flags");
        return 1;
    }
    // SUPP-06: corrupt state fails closed, never silently zeroes;
    // missing state starts fresh; atomic save round-trips.
    {
        let dir = std::env::temp_dir().join(format!(
            "source-probe-selftest-{}",
            random_suffix().unwrap_or_default()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let sp = dir.join("state.json");
        let sp_s = sp.to_string_lossy().into_owned();
        let mut ok = load_state(&sp_s).map(|m| m.is_empty()).unwrap_or(false);
        for corrupt in [
            "CORRUPT{",
            "[1,2]",
            "{\"x\": \"garbage\"}",
            "{\"x\": {\"count\": -1}}",
            "{\"x\": {\"count\": 1, \"last_counted_day\": \"soon\"}}",
        ] {
            // Sweep-A A9: IO failure is a FAIL, not a panic.
            ok = ok && std::fs::write(&sp, corrupt).is_ok() && load_state(&sp_s).is_err();
        }
        let mut m = Map::new();
        m.insert("x".into(), json!({"count": 2, "last_counted_day": 100}));
        ok = ok && save_state_atomic(&sp_s, &m).is_ok();
        ok = ok
            && load_state(&sp_s)
                .map(|back| state_entry(back.get("x")) == (2, Some(100)))
                .unwrap_or(false);
        // No temp residue beside the state file.
        ok = ok
            && std::fs::read_dir(&dir)
                .map(|rd| rd.count() == 1)
                .unwrap_or(false);
        let _ = std::fs::remove_dir_all(&dir);
        if !ok {
            println!("self-test FAIL: load_state/save_state_atomic");
            return 1;
        }
    }
    println!("self-test OK: 4-state classification + saturation + strict args + day-count/merge + corrupt-state/atomic-save");
    0
}
