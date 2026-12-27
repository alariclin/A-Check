//! Offline backtest evaluator (no network access). Rust port of the
//! former backtest/evaluate.py (removed 2026-12-18, pure-Rust repo);
//! gate semantics unchanged: exit 3 on FPR/recall/accuracy breach,
//! NA metric, missing/extra results, or malformed rows. --type-only
//! waives only NA breaches for purely type-only labelled sets.

use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::process::ExitCode;

fn verdict_map(v: &str) -> &str {
    match v {
        "● 未发现明确风险信号"
        | "● No clear risk signals"
        | "● 未發現明確風險信號"
        | "● 明確なリスクシグナルなし"
        | "● Явных признаков риска нет"
        | "● سیگنال خطر مشخصی یافت نشد" => "clean",
        "● 轻微风险"
        | "● Minor risk"
        | "● 輕微風險"
        | "● 軽微なリスク"
        | "● Незначительный риск"
        | "● ریسک جزئی" => "low",
        "● 中等风险"
        | "● Moderate risk"
        | "● 中等風險"
        | "● 中程度のリスク"
        | "● Средний риск"
        | "● ریسک متوسط" => "medium",
        "● 高风险"
        | "● High risk"
        | "● 高風險"
        | "● 高リスク"
        | "● Высокий риск"
        | "● ریسک بالا" => "high",
        "● 证据不足"
        | "● Insufficient evidence"
        | "● 證據不足"
        | "● 証拠不十分"
        | "● Недостаточно данных"
        | "● شواهد ناکافی" => "insufficient",
        "● 发现单源强信号待核实（其余源未证实）"
        | "● 發現單源強訊號待核實（其餘源未證實）"
        | "● Single-source strong signal, unverified by other sources"
        | "● 単一ソースの強い信号（他ソース未確認）"
        | "● Сильный сигнал одного источника, другими не подтверждён"
        | "● سیگنال قوی تک‌منبعی، توسط منابع دیگر تأیید نشده" => {
            "strong_signal"
        }
        other => other,
    }
}

/// Flagged-class membership: medium/high/strong_signal are
/// flagged; clean/low are not; insufficient/unknown/missing is
/// unscored (None) and must never count as TN/FN.
fn flagged(v: &str) -> Option<bool> {
    match verdict_map(v) {
        "medium" | "high" | "strong_signal" => Some(true),
        "clean" | "low" => Some(false),
        _ => None,
    }
}

/// Expected verdict may be a pipe-separated class set
/// ("clean|low", "medium|high"): ground truth for range/infra
/// labels is the flagged class, not the exact band, which depends
/// on source coverage. Accuracy hits on any member; the
/// flagged-class gate uses the set only when every member agrees.
fn verdict_set(v: &str) -> Vec<&str> {
    v.split('|').map(str::trim).collect()
}

fn expected_flagged(v: &str) -> Option<bool> {
    let mut seen: Option<bool> = None;
    for member in verdict_set(v) {
        match flagged(member) {
            Some(f) if seen.is_none() || seen == Some(f) => seen = Some(f),
            _ => return None,
        }
    }
    seen
}

/// Result verdict: prefer the stable `verdict_code` enum from
/// --json (SUPP-06); localized `verdict` text is only a fallback
/// for old result files. A present-but-unknown code stays unknown
/// (unscored gate failure), never masked by the display text.
fn result_verdict(r: &Value) -> String {
    // DS2: a present-but-corrupt verdict_code (empty/blank/
    // non-string) must not fall back to display text; only a
    // missing or null code is an old-format result.
    match r.get("verdict_code") {
        // Adapter: a raw product --json row carries the code at
        // top level and summary.verdict_code; accept the latter
        // when the former is absent (never when it is corrupt).
        None | Some(Value::Null) => {
            if let Some(code) = r
                .get("summary")
                .and_then(|s| s.get("verdict_code"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return code.to_ascii_lowercase();
            }
        }
        Some(v) => {
            return match v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(code) => code.to_ascii_lowercase(),
                None => "unknown".to_string(),
            };
        }
    }
    verdict_map(r.get("verdict").and_then(Value::as_str).unwrap_or("None")).to_string()
}

/// Days since 1970-01-01 for a civil date (Hinnant's algorithm).
/// Result type adapter: backtest rows use `type`; a raw product
/// --json row carries summary.ip_type (and assessment.label).
/// Without this, feeding product JSON to the evaluator scored
/// every type row as missing.
fn result_type(r: &Value) -> Option<String> {
    norm_type(r.get("type"))
        .or_else(|| norm_type(r.get("summary").and_then(|s| s.get("ip_type"))))
        .or_else(|| norm_type(r.get("assessment").and_then(|a| a.get("label"))))
}

/// Days since 1970-01-01 for a civil date (Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Strict YYYY-MM-DD -> epoch day; rejects impossible dates.
fn parse_labelled_on(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1970..=9999).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][(m - 1) as usize];
    if d == 0 || d > dim {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn today_epoch_day() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64)
        .unwrap_or(0)
}

/// Epoch day -> YYYY-MM-DD (for self-test fixtures that must stay
/// inside the 90-day label window whenever they run).
fn format_epoch_day(z: i64) -> String {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn norm_type(t: Option<&Value>) -> Option<String> {
    let s = t?.as_str()?.trim().to_lowercase();
    if s.is_empty() {
        return None; // S06-02: ""/whitespace is not a usable type
    }
    Some(
        match s.as_str() {
            "hosting" | "dc" | "data_center" => "datacenter",
            "isp" => "residential",
            // Legacy pseudo-types (Neon C2/C3): the product
            // ip_type vocabulary is only residential/datacenter/
            // unknown, so old result files naming a coverage
            // bucket map onto it instead of never matching.
            // Samples themselves are gate-validated against the
            // product vocabulary (see evaluate), so this adapter
            // cannot resurrect pseudo-type labels there.
            "cellular" | "mobile" => "residential",
            "vpn" | "proxy" | "tor" | "malicious" | "broadcast" | "clean-other" | "clean_other" => {
                "datacenter"
            }
            "education" => "unknown",
            _ => return Some(s),
        }
        .to_string(),
    )
}

fn load_jsonl(path: &str) -> Result<Vec<Value>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let row: Value =
            serde_json::from_str(line).map_err(|e| format!("{path}:{}: {e}", i + 1))?;
        if !row.is_object() {
            return Err(format!("{path}:{}: row is not a JSON object", i + 1));
        }
        rows.push(row);
    }
    Ok(rows)
}

fn id_key(v: Option<&Value>) -> Option<String> {
    match v? {
        // Empty/whitespace ids silently alias distinct rows.
        Value::String(s) if !s.trim().is_empty() => Some(format!("s:{s}")),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(format!("n:{n}")),
        _ => None,
    }
}

struct Args {
    samples: String,
    results: Option<String>,
    max_fpr: f64,
    min_recall: f64,
    min_accuracy: f64,
    type_only: bool,
    self_test: bool,
    help: bool,
}

fn parse_args() -> Result<Args, String> {
    // args_os + lossy: non-UTF8 argv must not panic.
    parse_args_from(
        &std::env::args_os()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
    )
}

fn parse_args_from(argv_in: &[String]) -> Result<Args, String> {
    let mut a = Args {
        samples: "backtest/samples.jsonl".into(),
        results: None,
        max_fpr: 0.10,
        min_recall: 0.80,
        min_accuracy: 0.80,
        type_only: false,
        self_test: false,
        help: false,
    };
    let argv: Vec<String> = argv_in.to_vec();
    let mut i = 0;
    while i < argv.len() {
        let (flag, inline) = match argv[i].split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (argv[i].clone(), None),
        };
        let val = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            *i += 1;
            // SUPP-06: --samples --results used to swallow the
            // next option as the samples path. Inline --flag=-x
            // stays available for genuinely dash-leading values.
            argv.get(*i)
                .filter(|s| !s.starts_with('-'))
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--samples" => a.samples = val(&mut i)?,
            "--results" => a.results = Some(val(&mut i)?),
            "--max-fpr" => a.max_fpr = val(&mut i)?.parse().map_err(|_| "bad --max-fpr")?,
            "--min-recall" => {
                a.min_recall = val(&mut i)?.parse().map_err(|_| "bad --min-recall")?
            }
            "--min-accuracy" => {
                a.min_accuracy = val(&mut i)?.parse().map_err(|_| "bad --min-accuracy")?
            }
            // S06-03: boolean switches reject explicit values;
            // --type-only=false must not silently enable it.
            "--type-only" if inline.is_none() => a.type_only = true,
            "--self-test" if inline.is_none() => a.self_test = true,
            "--help" | "-h" if inline.is_none() => a.help = true,
            "--type-only" | "--self-test" | "--help" | "-h" => {
                return Err(format!("{flag} takes no value"));
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    for (name, v) in [
        ("max-fpr", a.max_fpr),
        ("min-recall", a.min_recall),
        ("min-accuracy", a.min_accuracy),
    ] {
        if !v.is_finite() || !(0.0..=1.0).contains(&v) {
            return Err(format!(
                "--{name} must be a finite number in [0, 1], got {v}"
            ));
        }
    }
    Ok(a)
}

fn evaluate(a: &Args) -> i32 {
    let samples = match load_jsonl(&a.samples) {
        Ok(s) => s,
        Err(e) => {
            println!("GATE FAIL: cannot load samples: {e}");
            return 3;
        }
    };
    let bad_status: Vec<String> = samples
        .iter()
        .filter(|s| {
            !matches!(
                s.get("status").and_then(Value::as_str),
                Some("labelled" | "placeholder")
            )
        })
        .map(|s| format!("{:?}", s.get("status")))
        .collect();
    if !bad_status.is_empty() {
        println!("GATE FAIL: sample status must be labelled/placeholder, got {bad_status:?}");
        return 3;
    }
    let labelled: Vec<&Value> = samples
        .iter()
        .filter(|s| s.get("status").and_then(Value::as_str) == Some("labelled"))
        .collect();
    let bad_verdict: Vec<String> = labelled
        .iter()
        .filter(|s| {
            !matches!(
                s.get("expected_verdict"),
                None | Some(Value::Null) | Some(Value::String(_))
            ) || matches!(s.get("expected_verdict").and_then(Value::as_str),
                Some(v) if verdict_set(v).iter().any(|m| !matches!(*m,
                    "clean"|"low"|"medium"|"high"|"insufficient"|"strong_signal")))
        })
        .map(|s| format!("{:?}", s.get("expected_verdict")))
        .collect();
    if !bad_verdict.is_empty() {
        println!(
            "GATE FAIL: expected_verdict outside clean/low/medium/high/insufficient/strong_signal (pipe sets allowed)/null: {bad_verdict:?}"
        );
        return 3;
    }
    // C2/C3: labelled expected_type must be product vocabulary
    // (residential/datacenter/unknown) or null. Pseudo-types
    // (mobile/vpn/tor/malicious/clean-other/broadcast/education)
    // can never equal summary.ip_type and made 55/78 rows
    // mathematically unhittable; kind keeps the coverage bucket.
    let bad_type: Vec<String> = labelled
        .iter()
        .filter(|s| {
            matches!(s.get("expected_type"), Some(v) if !v.is_null()
                && !matches!(v.as_str().map(|x| x.trim().to_ascii_lowercase()).as_deref(),
                    Some("residential" | "datacenter" | "unknown")))
        })
        .map(|s| format!("{:?}", s.get("expected_type")))
        .collect();
    if !bad_type.is_empty() {
        println!(
            "GATE FAIL: expected_type outside residential/datacenter/unknown/null: {bad_type:?}"
        );
        return 3;
    }
    let mut ids: HashSet<String> = HashSet::new();
    for s in &labelled {
        match id_key(s.get("id")) {
            Some(k) if s.get("kind").and_then(Value::as_str).is_some() => {
                if !ids.insert(k) {
                    println!("GATE FAIL: duplicate labelled sample ids");
                    return 3;
                }
            }
            _ => {
                println!("GATE FAIL: labelled rows need an id and a string kind");
                return 3;
            }
        }
    }
    // Labelled rows must carry a valid, unique IP and a fresh
    // labelled_on date (SUPP-12): duplicate addresses double-count
    // in every metric (canonical form, so 0:0::1 == ::1), and
    // labels older than 90 days are stale -- IPs change hands, so
    // the row must be re-verified before it gates anything.
    {
        let mut ips: HashSet<std::net::IpAddr> = HashSet::new();
        let today = today_epoch_day();
        for s in &labelled {
            let ip = s
                .get("ip")
                .and_then(Value::as_str)
                .and_then(|raw| raw.trim().parse::<std::net::IpAddr>().ok());
            // DS2: fold IPv4-mapped IPv6 to IPv4 so 1.2.3.4 and
            // ::ffff:1.2.3.4 cannot double-count as two samples.
            let ip = ip.map(|ip| match ip {
                std::net::IpAddr::V6(v6) => {
                    v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip)
                }
                v4 => v4,
            });
            match ip {
                Some(ip) if ips.insert(ip) => {}
                Some(ip) => {
                    println!("GATE FAIL: duplicate labelled sample ip {ip}");
                    return 3;
                }
                None => {
                    println!(
                        "GATE FAIL: labelled rows need a valid ip, got {:?}",
                        s.get("ip")
                    );
                    return 3;
                }
            }
            let labelled_day = s
                .get("labelled_on")
                .and_then(Value::as_str)
                .and_then(parse_labelled_on);
            match labelled_day {
                Some(day) if (0..=90).contains(&(today - day)) => {}
                Some(day) => {
                    println!(
                        "GATE FAIL: labelled_on {} is {} days old (90-day limit); re-verify the label",
                        s.get("labelled_on").and_then(Value::as_str).unwrap_or("?"),
                        today - day
                    );
                    return 3;
                }
                None => {
                    println!(
                        "GATE FAIL: labelled rows need labelled_on YYYY-MM-DD, got {:?}",
                        s.get("labelled_on")
                    );
                    return 3;
                }
            }
        }
    }
    println!(
        "samples: {} total, {} labelled, {} placeholder （待填充）",
        samples.len(),
        labelled.len(),
        samples.len() - labelled.len()
    );
    if labelled.is_empty() {
        println!("nothing to evaluate yet: fill placeholders with verified IPs");
        return if a.results.is_some() || a.type_only {
            3
        } else {
            0
        };
    }
    let Some(results_path) = &a.results else {
        println!(
            "labelled samples present but no --results given; produce results with the build under test first"
        );
        // DS2: labelled samples without results can never pass,
        // with or without --type-only.
        return 3;
    };
    let result_rows = match load_jsonl(results_path) {
        Ok(r) => r,
        Err(e) => {
            println!("GATE FAIL: cannot load results: {e}");
            return 3;
        }
    };
    let mut results: HashMap<String, &Value> = HashMap::new();
    for r in &result_rows {
        match id_key(r.get("id")) {
            Some(k) => {
                if results.insert(k, r).is_some() {
                    println!(
                        "GATE FAIL: duplicate result ids (later rows would silently overwrite earlier ones)"
                    );
                    return 3;
                }
            }
            None => {
                println!("GATE FAIL: results rows need an id");
                return 3;
            }
        }
    }
    let extra: Vec<&String> = results.keys().filter(|k| !ids.contains(*k)).collect();

    let mut per_kind: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut confusion: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut missing = 0usize;
    let (mut tp, mut fp, mut fn_, mut tn) = (0usize, 0usize, 0usize, 0usize);
    let mut unscored = 0usize;
    for s in &labelled {
        let Some(r) = results.get(&id_key(s.get("id")).unwrap()) else {
            missing += 1;
            continue;
        };
        let expected = s.get("expected_verdict").and_then(Value::as_str);
        let (want, got) = match expected {
            None => (
                format!(
                    "type:{}",
                    norm_type(s.get("expected_type")).unwrap_or_else(|| "None".into())
                ),
                format!("type:{}", result_type(r).unwrap_or_else(|| "None".into())),
            ),
            Some(v) => (v.to_string(), result_verdict(r)),
        };
        let ok = match expected {
            Some(v) => verdict_set(v).contains(&got.as_str()),
            None => want == got,
        };
        let e = per_kind.entry(s["kind"].as_str().unwrap()).or_default();
        e.0 += ok as usize;
        e.1 += 1;
        if !ok {
            *confusion.entry((want, got)).or_default() += 1;
        }
        if let Some(v) = expected {
            match (expected_flagged(v), flagged(&result_verdict(r))) {
                (Some(true), Some(true)) => tp += 1,
                (Some(false), Some(true)) => fp += 1,
                (Some(true), Some(false)) => fn_ += 1,
                (Some(false), Some(false)) => tn += 1,
                // Expected insufficient: accuracy-only row.
                (None, _) => {}
                // Got insufficient/unknown: unscored, never TN.
                (Some(_), None) => unscored += 1,
            }
        }
    }
    let total_ok: usize = per_kind.values().map(|v| v.0).sum();
    let total: usize = per_kind.values().map(|v| v.1).sum();
    for (kind, (ok, n)) in &per_kind {
        println!(
            "{kind:<14} {ok}/{n} ({:.0}%)",
            if *n > 0 {
                100.0 * *ok as f64 / *n as f64
            } else {
                0.0
            }
        );
    }
    println!(
        "overall: {total_ok}/{total} ({:.1}%), missing results: {missing}",
        if total > 0 {
            100.0 * total_ok as f64 / total as f64
        } else {
            0.0
        }
    );
    for ((want, got), n) in &confusion {
        println!("confusion: expected {want}, got {got} x{n}");
    }
    let fpr = (fp + tn > 0).then_some(fp as f64 / (fp + tn) as f64);
    let recall = (tp + fn_ > 0).then_some(tp as f64 / (tp + fn_) as f64);
    let accuracy = (total > 0).then_some(total_ok as f64 / total as f64);
    let fmt = |v: Option<f64>| v.map_or("NA".into(), |x| format!("{x:.3}"));
    println!(
        "flagged-class: TP={tp} FP={fp} FN={fn_} TN={tn} false_positive_rate={} recall={} accuracy={}",
        fmt(fpr),
        fmt(recall),
        fmt(accuracy)
    );
    let mut breaches: Vec<String> = Vec::new();
    if missing > 0 {
        breaches.push(format!("missing results: {missing}"));
    }
    if unscored > 0 {
        breaches.push(format!(
            "unscored verdicts (insufficient/unknown): {unscored}"
        ));
    }
    if !extra.is_empty() {
        breaches.push(format!(
            "extra results with no labelled sample: {}",
            extra.len()
        ));
    }
    if a.type_only
        && labelled
            .iter()
            .any(|s| s.get("expected_verdict").and_then(Value::as_str).is_some())
    {
        breaches.push(
            "--type-only given but labelled rows carry expected_verdict; NA waiver not applicable"
                .into(),
        );
    }
    // S06-01: in EVERY mode a labelled row without expected_verdict
    // is scored by type, so it must carry a usable expected_type;
    // otherwise missing==missing counted as a correct prediction.
    if labelled.iter().any(|s| {
        s.get("expected_verdict").and_then(Value::as_str).is_none()
            && norm_type(s.get("expected_type")).is_none()
    }) {
        breaches.push("labelled rows without expected_verdict lack a usable expected_type".into());
    }
    match fpr {
        None if !a.type_only => breaches.push("FPR NA (no negative samples)".into()),
        Some(v) if v > a.max_fpr => breaches.push(format!("FPR {v:.3} > {:.3}", a.max_fpr)),
        _ => {}
    }
    match recall {
        None if !a.type_only => breaches.push("recall NA (no flagged samples)".into()),
        Some(v) if v < a.min_recall => {
            breaches.push(format!("recall {v:.3} < {:.3}", a.min_recall))
        }
        _ => {}
    }
    match accuracy {
        None => breaches.push("accuracy NA (no scored samples)".into()),
        Some(v) if v < a.min_accuracy => {
            breaches.push(format!("accuracy {v:.3} < {:.3}", a.min_accuracy))
        }
        _ => {}
    }
    if !breaches.is_empty() {
        println!("GATE FAIL: {}", breaches.join("; "));
        return 3;
    }
    if a.type_only {
        println!(
            "GATE PASS (type-only: NA FPR/recall waived by explicit --type-only; accuracy/missing gated)"
        );
    } else {
        println!("GATE PASS");
    }
    0
}

fn self_test() -> i32 {
    // In-process fixtures mirroring the former evaluate.py --self-test.
    // Random temp dir (SUPP-06): the old predictable
    // /tmp/backtest-eval-selftest-<pid> could be pre-planted as a
    // symlink by another local user.
    let dir = {
        let mut found = None;
        for _ in 0..64 {
            let mut buf = [0u8; 12];
            if getrandom::fill(&mut buf).is_err() {
                break;
            }
            let suffix: String = buf.iter().map(|b| format!("{b:02x}")).collect();
            let cand = std::env::temp_dir().join(format!("backtest-eval-selftest-{suffix}"));
            if std::fs::create_dir(&cand).is_ok() {
                found = Some(cand);
                break;
            }
        }
        match found {
            Some(d) => d,
            None => {
                println!("self-test FAIL: cannot create random temp dir");
                return 1;
            }
        }
    };
    let run = |samples: &str, results: Option<&str>, type_only: bool| -> i32 {
        // Fixture shorthand: labelled rows without ip/labelled_on
        // get a unique IP and today's date injected (explicit
        // ip/labelled_on in a fixture is left untouched so the
        // validation cases below can exercise the gate).
        let mut injected = String::new();
        for (n, line) in samples.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            // Sweep-A A9: fixture/IO failures report self-test
            // FAIL (rc 1, distinct from evaluate's 0/3), not panic.
            let mut row: Value = match serde_json::from_str(line) {
                Ok(r) => r,
                Err(e) => {
                    println!("self-test FAIL: fixture parse: {e}");
                    return 1;
                }
            };
            if row.get("status").and_then(Value::as_str) == Some("labelled") {
                if row.get("ip").is_none() {
                    row["ip"] = Value::String(format!("10.0.0.{}", n + 1));
                }
                if row.get("labelled_on").is_none() {
                    row["labelled_on"] = Value::String(format_epoch_day(today_epoch_day()));
                }
            }
            injected.push_str(&row.to_string());
            injected.push('\n');
        }
        let sp = dir.join("samples.jsonl");
        if let Err(e) = std::fs::write(&sp, injected) {
            println!("self-test FAIL: write samples fixture: {e}");
            return 1;
        }
        let mut a = Args {
            samples: sp.to_string_lossy().into(),
            results: None,
            max_fpr: 0.10,
            min_recall: 0.80,
            min_accuracy: 0.80,
            type_only,
            self_test: false,
            help: false,
        };
        if let Some(r) = results {
            let rp = dir.join("results.jsonl");
            if let Err(e) = std::fs::write(&rp, r) {
                println!("self-test FAIL: write results fixture: {e}");
                return 1;
            }
            a.results = Some(rp.to_string_lossy().into());
        }
        evaluate(&a)
    };
    let type_row = r#"{"id":"t1","kind":"datacenter","expected_verdict":null,"expected_type":"datacenter","status":"labelled"}"#;
    let type_ok = r#"{"id":"t1","verdict":"clean","type":"datacenter"}"#;
    let verdict_rows = concat!(
        r#"{"id":"v1","kind":"malicious","expected_verdict":"high","expected_type":"datacenter","status":"labelled"}"#,
        "\n",
        r#"{"id":"v2","kind":"residential","expected_verdict":"clean","expected_type":"residential","status":"labelled"}"#
    );
    let verdict_ok = concat!(
        r#"{"id":"v1","verdict":"high","type":"datacenter"}"#,
        "\n",
        r#"{"id":"v2","verdict":"clean","type":"residential"}"#
    );
    // DS2: strong_signal/insufficient fixtures padded with 9
    // correct rows so accuracy (0.9) cannot be the failure cause:
    // strong must pass via recall TP, insufficient must fail via
    // the unscored gate alone.
    let pad_samples: String = (1..=9)
        .map(|i| format!(
            "{{\"id\":\"c{i}\",\"kind\":\"residential\",\"expected_verdict\":\"clean\",\"expected_type\":\"residential\",\"status\":\"labelled\"}}"
        ))
        .collect::<Vec<_>>()
        .join("\n");
    let pad_results: String = (1..=9)
        .map(|i| format!("{{\"id\":\"c{i}\",\"verdict\":\"clean\",\"type\":\"residential\"}}"))
        .collect::<Vec<_>>()
        .join("\n");
    let cases: Vec<(i32, i32, &str)> = vec![
        (run(type_row, Some(type_ok), false), 3, "strict NA"),
        (run(type_row, Some(type_ok), true), 0, "type-only pass"),
        (
            run(type_row, Some(r#"{"id":"t1","type":"residential"}"#), true),
            3,
            "accuracy",
        ),
        (run(type_row, Some(""), true), 3, "missing"),
        (
            run(verdict_rows, Some(verdict_ok), true),
            3,
            "type-only misuse",
        ),
        (run(verdict_rows, Some(verdict_ok), false), 0, "strict pass"),
        (
            run(
                r#"{"id":"p1","kind":"datacenter","status":"placeholder"}"#,
                None,
                false,
            ),
            0,
            "empty bare",
        ),
        (
            run(
                r#"{"id":"p1","kind":"datacenter","status":"placeholder"}"#,
                Some(type_ok),
                false,
            ),
            3,
            "empty+results",
        ),
        (
            run(type_row, Some(r#"{"id":"t1","verdict":"clean"}"#), true),
            3,
            "missing type",
        ),
        // S06-01: normal mode, row with neither verdict nor type and
        // result without type must gate-fail, not count correct.
        (
            run(
                &format!(
                    "{verdict_rows}\n{}",
                    r#"{"id":"x1","kind":"datacenter","expected_verdict":null,"status":"labelled"}"#
                ),
                Some(&format!(
                    "{verdict_ok}\n{}",
                    r#"{"id":"x1","verdict":"clean"}"#
                )),
                false,
            ),
            3,
            "s06-01 no verdict no type",
        ),
        // S06-02: empty-string types on both sides are not a match.
        (
            run(
                &format!(
                    "{verdict_rows}\n{}",
                    r#"{"id":"x1","kind":"datacenter","expected_verdict":null,"expected_type":"  ","status":"labelled"}"#
                ),
                Some(&format!(
                    "{verdict_ok}\n{}",
                    r#"{"id":"x1","verdict":"clean","type":""}"#
                )),
                false,
            ),
            3,
            "s06-02 empty type",
        ),
        // Neon-D/DS2: strong_signal is flagged (TP): with 9/10
        // exact accuracy this passes only if recall counts it.
        (
            run(
                &format!(
                    "{}\n{pad_samples}",
                    r#"{"id":"v1","kind":"malicious","expected_verdict":"high","expected_type":"datacenter","status":"labelled"}"#
                ),
                Some(&format!(
                    "{}\n{pad_results}",
                    r#"{"id":"v1","verdict":"strong_signal","type":"datacenter"}"#
                )),
                false,
            ),
            0,
            "strong_signal counts TP (recall sole gate)",
        ),
        // Neon-D/DS2: insufficient is unscored, not TN: accuracy
        // 9/10 and FPR/recall fine, unscored gate alone fails it.
        (
            run(
                &format!(
                    "{}\n{}\n{}",
                    r#"{"id":"v1","kind":"malicious","expected_verdict":"high","expected_type":"datacenter","status":"labelled"}"#,
                    r#"{"id":"v2","kind":"residential","expected_verdict":"clean","expected_type":"residential","status":"labelled"}"#,
                    (1..=8).map(|i| format!(
                        "{{\"id\":\"c{i}\",\"kind\":\"residential\",\"expected_verdict\":\"clean\",\"expected_type\":\"residential\",\"status\":\"labelled\"}}"
                    )).collect::<Vec<_>>().join("\n")
                ),
                Some(&format!(
                    "{}\n{}\n{}",
                    r#"{"id":"v1","verdict":"high","type":"datacenter"}"#,
                    r#"{"id":"v2","verdict":"insufficient","type":"residential"}"#,
                    (1..=8).map(|i| format!(
                        "{{\"id\":\"c{i}\",\"verdict\":\"clean\",\"type\":\"residential\"}}"
                    )).collect::<Vec<_>>().join("\n")
                )),
                false,
            ),
            3,
            "insufficient unscored (sole gate)",
        ),
        // C2/C3: pipe verdict class set hits on any member and
        // drives FPR/recall as a class.
        (
            run(
                concat!(
                    r#"{"id":"v1","kind":"tor","expected_verdict":"medium|high","expected_type":"datacenter","status":"labelled"}"#,
                    "\n",
                    r#"{"id":"v2","kind":"education","expected_verdict":"clean|low","expected_type":"unknown","status":"labelled"}"#
                ),
                Some(concat!(
                    r#"{"id":"v1","verdict_code":"medium","type":"datacenter"}"#,
                    "\n",
                    r#"{"id":"v2","verdict_code":"low","type":"unknown"}"#
                )),
                false,
            ),
            0,
            "pipe verdict set pass",
        ),
        // C2/C3: raw product --json row adapter (summary.ip_type
        // + summary.verdict_code, no type/verdict_code top keys
        // beyond summary).
        (
            run(
                concat!(
                    r#"{"id":"t1","kind":"mobile","expected_verdict":null,"expected_type":"residential","status":"labelled"}"#,
                    "\n",
                    r#"{"id":"v1","kind":"tor","expected_verdict":"medium|high","expected_type":"datacenter","status":"labelled"}"#,
                    "\n",
                    r#"{"id":"v2","kind":"education","expected_verdict":"clean|low","expected_type":"unknown","status":"labelled"}"#
                ),
                Some(concat!(
                    r#"{"id":"t1","summary":{"ip_type":"residential","verdict_code":"clean"}}"#,
                    "\n",
                    r#"{"id":"v1","summary":{"ip_type":"datacenter","verdict_code":"high"}}"#,
                    "\n",
                    r#"{"id":"v2","summary":{"ip_type":"unknown","verdict_code":"clean"}}"#
                )),
                false,
            ),
            0,
            "product json adapter",
        ),
        // C2/C3: pseudo-type expected_type gate-fails in samples.
        (
            run(
                r#"{"id":"t1","kind":"vpn","expected_verdict":null,"expected_type":"vpn","status":"labelled"}"#,
                Some(r#"{"id":"t1","type":"datacenter"}"#),
                true,
            ),
            3,
            "pseudo expected_type rejected",
        ),
        // C2/C3: legacy pseudo-type on the RESULT side maps onto
        // product vocabulary instead of never matching.
        (
            run(
                type_row,
                Some(r#"{"id":"t1","type":"vpn"}"#),
                true,
            ),
            0,
            "legacy result type adapter",
        ),
        // DS2: labelled samples without --results never pass.
        (run(verdict_rows, None, false), 3, "labelled no results"),
        (run(verdict_rows, None, true), 3, "labelled no results type-only"),
        // DS2: corrupt verdict_code does not fall back to verdict.
        (
            run(
                verdict_rows,
                Some(concat!(
                    r#"{"id":"v1","verdict_code":" ","verdict":"high","type":"datacenter"}"#,
                    "\n",
                    r#"{"id":"v2","verdict_code":42,"verdict":"clean","type":"residential"}"#
                )),
                false,
            ),
            3,
            "corrupt verdict_code unscored",
        ),
        // DS2: IPv4-mapped duplicate of a labelled IPv4.
        (
            run(
                concat!(
                    r#"{"id":"d1","kind":"datacenter","expected_verdict":null,"expected_type":"datacenter","status":"labelled","ip":"1.2.3.4"}"#,
                    "\n",
                    r#"{"id":"d2","kind":"datacenter","expected_verdict":null,"expected_type":"datacenter","status":"labelled","ip":"::ffff:1.2.3.4"}"#
                ),
                Some(concat!(
                    r#"{"id":"d1","verdict_code":"clean","type":"datacenter"}"#,
                    "\n",
                    r#"{"id":"d2","verdict_code":"clean","type":"datacenter"}"#
                )),
                true,
            ),
            3,
            "ipv4-mapped duplicate ip",
        ),
        // SUPP-06: verdict_code wins over changed localized text.
        (
            run(
                verdict_rows,
                Some(concat!(
                    r#"{"id":"v1","verdict_code":"high","verdict":"localized-changed","type":"datacenter"}"#,
                    "\n",
                    r#"{"id":"v2","verdict_code":"clean","verdict":"localized-changed","type":"residential"}"#
                )),
                false,
            ),
            0,
            "verdict_code priority",
        ),
        // SUPP-06: empty/whitespace ids gate-fail.
        (
            run(
                r#"{"id":"  ","kind":"malicious","expected_verdict":"high","status":"labelled"}"#,
                Some(r#"{"id":"  ","verdict_code":"high"}"#),
                false,
            ),
            3,
            "whitespace id",
        ),
        // SUPP-12: stale labelled_on (>90 days) gate-fails.
        (
            run(
                &format!(
                    r#"{{"id":"s1","kind":"datacenter","expected_verdict":null,"expected_type":"datacenter","status":"labelled","ip":"10.9.9.9","labelled_on":"{}"}}"#,
                    format_epoch_day(today_epoch_day() - 91)
                ),
                Some(r#"{"id":"s1","verdict_code":"clean","type":"datacenter"}"#),
                true,
            ),
            3,
            "stale labelled_on",
        ),
        // SUPP-12: canonical duplicate IPs gate-fail (::1 forms).
        (
            run(
                concat!(
                    r#"{"id":"d1","kind":"datacenter","expected_verdict":null,"expected_type":"datacenter","status":"labelled","ip":"::1"}"#,
                    "\n",
                    r#"{"id":"d2","kind":"datacenter","expected_verdict":null,"expected_type":"datacenter","status":"labelled","ip":"0:0:0:0:0:0:0:1"}"#
                ),
                Some(concat!(
                    r#"{"id":"d1","verdict_code":"clean","type":"datacenter"}"#,
                    "\n",
                    r#"{"id":"d2","verdict_code":"clean","type":"datacenter"}"#
                )),
                true,
            ),
            3,
            "canonical duplicate ip",
        ),
        // SUPP-12: labelled row without a valid ip gate-fails.
        (
            run(
                r#"{"id":"n1","kind":"datacenter","expected_verdict":null,"expected_type":"datacenter","status":"labelled","ip":null}"#,
                Some(r#"{"id":"n1","verdict_code":"clean","type":"datacenter"}"#),
                true,
            ),
            3,
            "missing ip",
        ),
    ];
    let _ = std::fs::remove_dir_all(&dir);
    for (got, want, name) in &cases {
        if got != want {
            println!("self-test FAIL: {name} rc={got} want {want}");
            return 1;
        }
    }
    println!(
        "self-test OK: strict NA gate + explicit --type-only waiver + empty labelled set + missing type"
    );
    0
}

const USAGE: &str = "usage: backtest-eval [--samples PATH] [--results PATH] \
[--max-fpr F] [--min-recall F] [--min-accuracy F] [--type-only] [--self-test]";

fn main() -> ExitCode {
    match parse_args() {
        Ok(a) if a.help => {
            println!("{USAGE}");
            ExitCode::from(0)
        }
        Ok(a) if a.self_test => ExitCode::from(self_test() as u8),
        Ok(a) => ExitCode::from(evaluate(&a) as u8),
        Err(e) => {
            eprintln!("{e}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod astra_tests {
    use super::*;
    #[test]
    fn s06_02_empty_type_is_none() {
        assert_eq!(norm_type(Some(&Value::String(String::new()))), None);
        assert_eq!(norm_type(Some(&Value::String("  ".into()))), None);
        assert_eq!(
            norm_type(Some(&Value::String(" Hosting ".into()))).as_deref(),
            Some("datacenter")
        );
    }
    #[test]
    fn neon_d_flagged_class_strong_and_insufficient() {
        // strong_signal (code + localized) is flagged, not TN/FN.
        assert_eq!(flagged("strong_signal"), Some(true));
        assert_eq!(
            flagged("● Single-source strong signal, unverified by other sources"),
            Some(true)
        );
        assert_eq!(flagged("medium"), Some(true));
        assert_eq!(flagged("clean"), Some(false));
        // insufficient / unknown / missing verdict is unscored:
        // never TN (would inflate the FPR denominator).
        assert_eq!(flagged("insufficient"), None);
        assert_eq!(flagged(""), None);
        assert_eq!(flagged("garbage"), None);
    }
    #[test]
    fn supp06_args_help_and_dash_values() {
        assert!(parse_args_from(&["--help".into()]).unwrap().help);
        assert!(parse_args_from(&["-h".into()]).unwrap().help);
        // --samples must not swallow --results as its path.
        assert!(
            parse_args_from(&["--samples".into(), "--results".into(), "r.jsonl".into()]).is_err()
        );
        assert!(parse_args_from(&["--results".into(), "--type-only".into()]).is_err());
        // Inline dash-leading value stays explicit and allowed.
        assert_eq!(
            parse_args_from(&["--samples=-odd.jsonl".into()])
                .unwrap()
                .samples,
            "-odd.jsonl"
        );
    }
    #[test]
    fn supp06_id_key_and_verdict_code() {
        assert_eq!(id_key(Some(&Value::String(String::new()))), None);
        assert_eq!(id_key(Some(&Value::String("  ".into()))), None);
        assert!(id_key(Some(&Value::String("v1".into()))).is_some());
        let r = serde_json::json!({"verdict_code": "HIGH", "verdict": "localized"});
        assert_eq!(result_verdict(&r), "high");
        let r = serde_json::json!({"verdict": "● 高风险"});
        assert_eq!(result_verdict(&r), "high");
        let r = serde_json::json!({"verdict_code": "bogus", "verdict": "● 高风险"});
        assert_eq!(result_verdict(&r), "bogus");
    }
    #[test]
    fn supp12_labelled_on_date_math() {
        assert_eq!(parse_labelled_on("1970-01-01"), Some(0));
        assert_eq!(parse_labelled_on("2026-12-24"), Some(20811));
        assert_eq!(parse_labelled_on("2024-02-29"), Some(19782));
        assert_eq!(parse_labelled_on("2023-02-29"), None);
        assert_eq!(parse_labelled_on("2026-13-01"), None);
        assert_eq!(parse_labelled_on("2026-12-24x"), None);
        assert_eq!(parse_labelled_on(""), None);
        for day in [0, 11017, 19782, 20811] {
            assert_eq!(parse_labelled_on(&format_epoch_day(day)), Some(day));
        }
        assert_eq!(format_epoch_day(20811), "2026-12-24");
    }
    #[test]
    fn s06_03_boolean_switch_rejects_value() {
        for f in ["--type-only=false", "--self-test=false", "--type-only=true"] {
            assert!(parse_args_from(&[f.to_string()]).is_err(), "{f}");
        }
        assert!(
            parse_args_from(&["--type-only".to_string()])
                .unwrap()
                .type_only
        );
        assert!(
            parse_args_from(&["--self-test".to_string()])
                .unwrap()
                .self_test
        );
    }
}
