use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use leg_update_pack::update::*;
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("legd-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Signer {
    kp: Ed25519KeyPair,
    key: TrustedKey,
}
fn signer(key_id: &str) -> Signer {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(kp.public_key().as_ref());
    Signer {
        kp,
        key: TrustedKey {
            key_id: key_id.into(),
            pubkey,
        },
    }
}

fn manifest(seq: u64, version: &str, issued: i64, expires: i64, key_id: &str) -> Vec<u8> {
    serde_json::json!({
        "format_version": 1, "seq": seq, "version": version,
        "issued_at": issued, "expires_at": expires, "key_id": key_id,
        "assets": [{"name": "acheck-macos-universal.zip",
                    "sha256": sha256_hex(b"asset-bytes"), "size": 11,
                    "url": "https://example.invalid/a.zip"}]
    })
    .to_string()
    .into_bytes()
}

#[test]
fn version_parse_baseline_edges() {
    assert_eq!(parse_version("1.2.3"), Some(vec![1, 2, 3]));
    assert_eq!(parse_version(" 4.15 "), Some(vec![4, 15]));
    assert_eq!(parse_version("xx1.2.3"), None);
    assert_eq!(parse_version("1.2.3.4.5"), None);
    assert_eq!(parse_version("1..2"), None);
    assert_eq!(parse_version("12345678901"), None); // >10 chars
    assert_eq!(parse_version(""), None);
    assert_eq!(parse_version("4.17.13-rc1"), None);
}

#[test]
fn github_classify_baseline() {
    let cur_owned = format!("4.{}.{}", 16, 2);
    let cur = cur_owned.as_str();
    assert_eq!(
        classify_github_latest(format!(r#"{{"tag_name":"v4.{}.0"}}"#, 17).as_bytes(), cur),
        UpdateStatus::Available {
            latest: format!("4.{}.0", 17)
        }
    );
    assert_eq!(
        classify_github_latest(format!(r#"{{"tag_name":"v{}"}}"#, cur).as_bytes(), cur),
        UpdateStatus::Latest
    );
    assert_eq!(
        classify_github_latest(format!(r#"{{"tag_name":"4.15.{}"}}"#, 1).as_bytes(), cur),
        UpdateStatus::Ahead {
            latest: format!("4.15.{}", 1)
        }
    );
    // vv stripped once -> invalid -> response
    assert_eq!(
        classify_github_latest(format!(r#"{{"tag_name":"vv4.{}.0"}}"#, 17).as_bytes(), cur),
        UpdateStatus::Failed {
            cause: Cause::Response
        }
    );
    assert_eq!(
        classify_github_latest(b"[]", cur),
        UpdateStatus::Failed {
            cause: Cause::Response
        }
    );
    assert_eq!(
        classify_github_latest(br#"{"tag_name":123}"#, cur),
        UpdateStatus::Failed {
            cause: Cause::Response
        }
    );
    assert_eq!(Cause::Http(403).as_str(), "http_403");
}

#[test]
fn signed_manifest_accept_then_rollback_rejected() {
    let dir = tmpdir("rollback");
    let state = dir.join("update-state.json");
    let s = signer("release-2026");
    let ring = vec![s.key.clone()];
    let now = 1_800_000_000;

    let m2 = manifest(
        2,
        &format!("4.{}.0", 16),
        now - 60,
        now + 86400,
        "release-2026",
    );
    let sig2 = b64_encode(s.kp.sign(&m2).as_ref());
    let accepted =
        accept_and_persist(&m2, &sig2, &ring, &[], now, &format!("4.{}.0", 15), &state).unwrap();
    assert_eq!(accepted.seq, 2);
    assert!(verify_asset(&accepted.assets[0], b"asset-bytes"));
    assert!(!verify_asset(&accepted.assets[0], b"asset-bytex"));
    assert!(!verify_asset(&accepted.assets[0], b"short"));

    // Older seq, valid signature, newer-looking version: rollback.
    let m1 = manifest(1, "9.9.9", now - 60, now + 86400, "release-2026");
    let sig1 = b64_encode(s.kp.sign(&m1).as_ref());
    assert_eq!(
        accept_and_persist(&m1, &sig1, &ring, &[], now, &format!("4.{}.0", 15), &state),
        Err(Reject::Rollback {
            offered: 1,
            accepted: 2
        })
    );
    // Same seq, different bytes: seq reuse.
    let m2b = manifest(
        2,
        &format!("4.{}.1", 16),
        now - 60,
        now + 86400,
        "release-2026",
    );
    let sig2b = b64_encode(s.kp.sign(&m2b).as_ref());
    assert_eq!(
        accept_and_persist(
            &m2b,
            &sig2b,
            &ring,
            &[],
            now,
            &format!("4.{}.0", 15),
            &state
        ),
        Err(Reject::SeqReuse { seq: 2 })
    );
    // Same seq, identical bytes: idempotent re-check succeeds even when
    // the client already runs that version (M3).
    let again =
        accept_and_persist(&m2, &sig2, &ring, &[], now, &format!("4.{}.0", 16), &state).unwrap();
    assert_eq!(again.seq, 2);
    // Newer seq advances.
    let m3 = manifest(
        3,
        &format!("4.{}.0", 17),
        now - 60,
        now + 86400,
        "release-2026",
    );
    let sig3 = b64_encode(s.kp.sign(&m3).as_ref());
    assert!(
        accept_and_persist(&m3, &sig3, &ring, &[], now, &format!("4.{}.0", 16), &state).is_ok()
    );
    assert_eq!(load_seq_state(&state).unwrap().unwrap().accepted_seq, 3);
}

#[test]
fn expiry_future_revoked_unknown_badsig() {
    let s = signer("k1");
    let ring = vec![s.key.clone()];
    let now = 1_800_000_000;
    let sign = |m: &[u8]| b64_encode(s.kp.sign(m).as_ref());

    let expired = manifest(5, &format!("4.{}.0", 16), now - 90000, now - 1, "k1");
    assert_eq!(
        verify_manifest_signature(&expired, &sign(&expired), &ring, &[], now),
        Err(Reject::Expired)
    );
    let future = manifest(5, &format!("4.{}.0", 16), now + 3600, now + 90000, "k1");
    assert_eq!(
        verify_manifest_signature(&future, &sign(&future), &ring, &[], now),
        Err(Reject::IssuedInFuture)
    );
    let ok = manifest(5, &format!("4.{}.0", 16), now - 60, now + 86400, "k1");
    let revoked = vec![pubkey_fingerprint(&s.key.pubkey)];
    assert_eq!(
        verify_manifest_signature(&ok, &sign(&ok), &ring, &revoked, now),
        Err(Reject::RevokedKey)
    );
    // H10: fingerprint comparison is case-insensitive.
    let revoked_upper = vec![pubkey_fingerprint(&s.key.pubkey).to_uppercase()];
    assert_eq!(
        verify_manifest_signature(&ok, &sign(&ok), &ring, &revoked_upper, now),
        Err(Reject::RevokedKey)
    );
    let unknown = manifest(5, &format!("4.{}.0", 16), now - 60, now + 86400, "other");
    assert_eq!(
        verify_manifest_signature(&unknown, &sign(&unknown), &ring, &[], now),
        Err(Reject::UnknownKey)
    );
    // Tampered bytes after signing.
    let tampered = String::from_utf8(ok.clone())
        .unwrap()
        .replace(&format!("4.{}.0", 16), &format!("4.{}.9", 16))
        .into_bytes();
    assert_eq!(
        verify_manifest_signature(&tampered, &sign(&ok), &ring, &[], now),
        Err(Reject::BadSignature)
    );
    assert_eq!(
        verify_manifest_signature(&ok, "not-base64!!", &ring, &[], now),
        Err(Reject::BadSignature)
    );
    // http asset URL refused at parse time.
    let http = String::from_utf8(ok.clone())
        .unwrap()
        .replace("https://", "http://");
    assert!(matches!(
        verify_manifest_signature(http.as_bytes(), &sign(http.as_bytes()), &ring, &[], now),
        Err(Reject::BadField("assets[].url"))
    ));
}

#[test]
fn corrupt_seq_state_fail_closed() {
    let dir = tmpdir("corrupt");
    let state = dir.join("update-state.json");
    std::fs::write(&state, b"{not json").unwrap();
    assert_eq!(load_seq_state(&state), Err(Reject::StateCorrupt));
    let s = signer("k1");
    let now = 1_800_000_000;
    let m = manifest(1, &format!("4.{}.0", 16), now - 60, now + 86400, "k1");
    let sig = b64_encode(s.kp.sign(&m).as_ref());
    assert_eq!(
        accept_and_persist(&m, &sig, &[s.key], &[], now, &format!("4.{}.0", 15), &state),
        Err(Reject::StateCorrupt)
    );
}

#[test]
fn b64_roundtrip() {
    for data in [&b""[..], b"a", b"ab", b"abc", &[0xffu8; 64][..]] {
        if data.is_empty() {
            continue;
        }
        assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
    }
    assert_eq!(b64_decode("===="), None);
    assert_eq!(b64_decode("abc"), None);
}

#[test]
fn neon3b_save_seq_state_no_unix_only_paths() {
    // Windows has no /dev/urandom or /dev/null: save path must use a
    // cross-platform RNG and must not placeholder-open a unix device.
    for f in ["src/update.rs", "src/shortcut.rs"] {
        let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f))
            .unwrap();
        assert!(!src.contains("/dev/urandom"), "{f} uses /dev/urandom");
        assert!(!src.contains("/dev/null"), "{f} uses /dev/null");
    }
    let dir = tmpdir("seqwin");
    let path = dir.join("state.json");
    let st = SeqState {
        accepted_seq: 7,
        manifest_sha256_hex: "a".repeat(64),
    };
    save_seq_state(&path, &st).unwrap();
    assert_eq!(load_seq_state(&path).unwrap(), Some(st));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn neon4_b64_rejects_interior_padding() {
    use leg_update_pack::update::b64_decode;
    assert_eq!(b64_decode("QQ==").unwrap(), b"A");
    assert_eq!(b64_decode("QUI=").unwrap(), b"AB");
    for bad in ["QQ==QQ==", "QQ=Q", "Q===", "====", "QQ==\nQQ==", "Q Q=="] {
        assert!(b64_decode(bad).is_none(), "{bad:?} must be rejected");
    }
}

#[test]
fn self_audit_b64_rejects_noncanonical_pad_bits() {
    // "QR==" differs from canonical "QQ==" only in pad bits; a strict
    // decoder must not accept two encodings of the same signature bytes.
    assert_eq!(b64_decode("QQ==").unwrap(), b"A");
    assert!(b64_decode("QR==").is_none());
    assert!(b64_decode("QV==").is_none());
    assert_eq!(b64_decode("QUI=").unwrap(), b"AB");
    assert!(b64_decode("QUJ=").is_none());
}

#[test]
fn self_audit_load_seq_state_rejects_corrupt_hash_and_zero_seq() {
    let dir = tmpdir("seqcorrupt");
    let path = dir.join("state.json");
    for body in [
        format!(
            "{{\"accepted_seq\":3,\"manifest_sha256\":\"{}\"}}",
            "Z".repeat(64)
        ),
        format!(
            "{{\"accepted_seq\":0,\"manifest_sha256\":\"{}\"}}",
            "a".repeat(64)
        ),
        format!(
            "{{\"accepted_seq\":3,\"manifest_sha256\":\"{}\"}}",
            "A".repeat(64)
        ),
    ] {
        std::fs::write(&path, &body).unwrap();
        assert_eq!(load_seq_state(&path), Err(Reject::StateCorrupt), "{body}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn self_audit_load_seq_state_bounded_on_oversize_file() {
    // An oversize REGULAR state file must fail closed promptly, not
    // read unboundedly into memory. (The old form used a symlink to
    // /dev/zero, which the symlink refusal rejects before any read
    // -- it passed even if the size cap was removed entirely.)
    let dir = tmpdir("seqzero");
    let path = dir.join("state.json");
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(64 * 1024 + 1).unwrap();
    drop(f);
    assert_eq!(load_seq_state(&path), Err(Reject::StateCorrupt));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn self_audit_seq_lock_wait_is_bounded() {
    // Doc: bounded wait ~5s, then fail closed. Hold the flock from this
    // process via a second fd; save_seq_state must error, not hang.
    use std::os::unix::io::AsRawFd;
    let dir = tmpdir("seqlockbound");
    let path = dir.join("state.json");
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    let p2 = path.clone();
    std::thread::spawn(move || {
        let st = SeqState {
            accepted_seq: 1,
            manifest_sha256_hex: "a".repeat(64),
        };
        let _ = tx.send(save_seq_state(&p2, &st).is_err());
    });
    let is_err = rx
        .recv_timeout(std::time::Duration::from_secs(8))
        .expect("save_seq_state must fail closed within ~5s, not hang");
    assert!(is_err);
    unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_UN) };
    drop(held);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn neon10_version_leading_zero_and_manifest_edges() {
    assert_eq!(parse_version("05.16.2"), None);
    assert_eq!(parse_version("5.06.2"), None);
    assert_eq!(parse_version("0.1"), Some(vec![0, 1]));
    let now = 1_800_000_000i64;
    let s = signer("k1");
    let ring = vec![s.key.clone()];
    let sign = |b: &[u8]| b64_encode(s.kp.sign(b).as_ref());
    // unknown top-level field
    let mut v: serde_json::Value =
        serde_json::from_slice(&manifest(1, "9.9.9", now - 60, now + 86400, "k1")).unwrap();
    v["extra"] = serde_json::json!(1);
    let b = v.to_string().into_bytes();
    assert!(matches!(
        verify_manifest_signature(&b, &sign(&b), &ring, &[], now),
        Err(Reject::BadField("manifest"))
    ));
    // duplicate asset name (case-insensitive)
    let mut v: serde_json::Value =
        serde_json::from_slice(&manifest(1, "9.9.9", now - 60, now + 86400, "k1")).unwrap();
    let a = v["assets"][0].clone();
    let mut a2 = a.clone();
    a2["name"] = serde_json::json!("ACHECK-MACOS-UNIVERSAL.ZIP");
    v["assets"] = serde_json::json!([a, a2]);
    let b = v.to_string().into_bytes();
    assert!(matches!(
        verify_manifest_signature(&b, &sign(&b), &ring, &[], now),
        Err(Reject::BadField("assets[].name"))
    ));
    // userinfo asset URL
    let mut v: serde_json::Value =
        serde_json::from_slice(&manifest(1, "9.9.9", now - 60, now + 86400, "k1")).unwrap();
    v["assets"][0]["url"] = serde_json::json!("https://user:pass@example.invalid/a.zip");
    let b = v.to_string().into_bytes();
    assert!(matches!(
        verify_manifest_signature(&b, &sign(&b), &ring, &[], now),
        Err(Reject::BadField("assets[].url"))
    ));
    // seq state symlink refused (unix)
    #[cfg(unix)]
    {
        let d = tmpdir("neon10-link");
        let real = d.join("real.json");
        std::fs::write(
            &real,
            format!(
                "{{\"accepted_seq\":3,\"manifest_sha256\":\"{}\"}}",
                "a".repeat(64)
            ),
        )
        .unwrap();
        let link = d.join("state.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(load_seq_state(&link).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
