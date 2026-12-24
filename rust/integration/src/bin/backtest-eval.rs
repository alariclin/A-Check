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
        other => other,
    }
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
            "cellular" => "mobile",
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
        Value::String(s) => Some(format!("s:{s}")),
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
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(&std::env::args().skip(1).collect::<Vec<_>>())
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
            argv.get(*i)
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
            "--type-only" | "--self-test" => {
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
                Some(v) if !matches!(v, "clean"|"low"|"medium"|"high"|"insufficient"))
        })
        .map(|s| format!("{:?}", s.get("expected_verdict")))
        .collect();
    if !bad_verdict.is_empty() {
        println!("GATE FAIL: expected_verdict outside clean/low/medium/high/insufficient/null: {bad_verdict:?}");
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
        println!("labelled samples present but no --results given; produce results with the build under test first");
        return if a.type_only { 3 } else { 0 };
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
                    println!("GATE FAIL: duplicate result ids (later rows would silently overwrite earlier ones)");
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
                format!(
                    "type:{}",
                    norm_type(r.get("type")).unwrap_or_else(|| "None".into())
                ),
            ),
            Some(v) => (
                v.to_string(),
                verdict_map(r.get("verdict").and_then(Value::as_str).unwrap_or("None")).to_string(),
            ),
        };
        let ok = want == got;
        let e = per_kind.entry(s["kind"].as_str().unwrap()).or_default();
        e.0 += ok as usize;
        e.1 += 1;
        if !ok {
            *confusion.entry((want, got)).or_default() += 1;
        }
        if let Some(v) = expected {
            let want_pos = matches!(v, "medium" | "high");
            let got_pos = matches!(
                verdict_map(r.get("verdict").and_then(Value::as_str).unwrap_or("")),
                "medium" | "high"
            );
            match (want_pos, got_pos) {
                (true, true) => tp += 1,
                (false, true) => fp += 1,
                (true, false) => fn_ += 1,
                (false, false) => tn += 1,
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
        println!("GATE PASS (type-only: NA FPR/recall waived by explicit --type-only; accuracy/missing gated)");
    } else {
        println!("GATE PASS");
    }
    0
}

fn self_test() -> i32 {
    // In-process fixtures mirroring the former evaluate.py --self-test.
    let dir = std::env::temp_dir().join(format!("backtest-eval-selftest-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let run = |samples: &str, results: Option<&str>, type_only: bool| -> i32 {
        let sp = dir.join("samples.jsonl");
        std::fs::write(&sp, samples).unwrap();
        let mut a = Args {
            samples: sp.to_string_lossy().into(),
            results: None,
            max_fpr: 0.10,
            min_recall: 0.80,
            min_accuracy: 0.80,
            type_only,
            self_test: false,
        };
        if let Some(r) = results {
            let rp = dir.join("results.jsonl");
            std::fs::write(&rp, r).unwrap();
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
    ];
    let _ = std::fs::remove_dir_all(&dir);
    for (got, want, name) in &cases {
        if got != want {
            println!("self-test FAIL: {name} rc={got} want {want}");
            return 1;
        }
    }
    println!("self-test OK: strict NA gate + explicit --type-only waiver + empty labelled set + missing type");
    0
}

fn main() -> ExitCode {
    match parse_args() {
        Ok(a) if a.self_test => ExitCode::from(self_test() as u8),
        Ok(a) => ExitCode::from(evaluate(&a) as u8),
        Err(e) => {
            eprintln!("{e}");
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
