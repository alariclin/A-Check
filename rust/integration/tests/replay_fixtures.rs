//! Real replay execution of every fixture in rust/replay/fixtures
//! (Neon H16: the 57 fixtures were frozen but executed by nothing,
//! so route collisions / missing routes / stale list floors rotted
//! silently). Runs only with `--features replay`, which is how CI
//! invokes the workspace tests; without the feature the binary has
//! no ACHECK_REPLAY_FILE switch and this test is compiled out.
#![cfg(feature = "replay")]

use std::path::PathBuf;
use std::process::Command;

#[test]
fn all_replay_fixtures_execute_offline() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../replay/fixtures");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 57, "fixture count drifted: {files:?}");

    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let ip = doc["ip"].as_str().expect("fixture ip");
        let out = Command::new(env!("CARGO_BIN_EXE_acheck-rs"))
            .args(["--json", "--no-speed", ip])
            .env("ACHECK_REPLAY_FILE", path)
            .env("ACHECK_NO_GEO_UPDATE", "1")
            .env("NO_COLOR", "1")
            .output()
            .unwrap_or_else(|e| panic!("{name}: spawn: {e}"));
        let rc = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let report: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{name}: stdout not JSON ({e}): {stdout:.300}"));
        assert!(
            report["verdict_code"].is_string(),
            "{name}: no verdict_code: {stdout:.300}"
        );
        // Schema symmetry: ipv6 bool present for both families.
        assert_eq!(
            report["ipv6"],
            serde_json::json!(report["ip_version"] == 6),
            "{name}: ipv6/ip_version mismatch: {report}"
        );
        // A missing route means the fixture no longer covers the
        // provider set (the blackbox/rdap-fallback rot H16 found);
        // provider failures must come from fixture error routes,
        // never from "replay: no route".
        if let Some(sources) = report["sources"].as_object() {
            for (key, src) in sources {
                let err = src["err"].as_str().unwrap_or("");
                assert!(
                    !err.contains("no route"),
                    "{name}: source {key} has no replay route: {err}"
                );
            }
        }
        if name.contains("allfail") {
            assert_eq!(rc, 1, "{name}: allfail must exit 1");
            assert_eq!(report["verdict_code"], "insufficient", "{name}");
            // DeepSeek-1: unknown is not clean. Summary-only
            // consumers must see null risk/cleanliness and
            // uncertain=true, never cleanliness=100.
            assert!(
                report["summary"]["cleanliness"].is_null(),
                "{name}: {report}"
            );
            assert!(
                report["summary"]["combined_risk"].is_null(),
                "{name}: {report}"
            );
            assert_eq!(report["assessment"]["uncertain"], true, "{name}: {report}");
            assert_eq!(report["summary"]["confidence"], 0, "{name}: {report}");
        } else {
            assert_eq!(
                rc,
                0,
                "{name}: rc={rc} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if name.contains("full") {
            assert_eq!(
                report["completeness"]["pct"], 100,
                "{name}: full fixture must answer every source: {}",
                report["completeness"]
            );
        }
    }
}
