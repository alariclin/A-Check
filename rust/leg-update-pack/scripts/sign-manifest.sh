#!/bin/bash
# Sign an update manifest (detached Ed25519, base64 raw 64-byte sig —
# same wire form as A-Box SIGNING). Release-side only; the private key
# is read from $SIGNING_KEY_FILE (PEM, CI secret file) and never printed.
# Usage: SIGNING_KEY_FILE=/path/key.pem ./sign-manifest.sh manifest.json
# Writes manifest.json.sig. Refuses to overwrite an existing .sig
# (re-signing different bytes under one seq is exactly what the
# client's seq-reuse check rejects; bump seq instead).
set -euo pipefail
MANIFEST="${1:?usage: sign-manifest.sh manifest.json}"
: "${SIGNING_KEY_FILE:?set SIGNING_KEY_FILE to the Ed25519 private key PEM}"
[ -f "$MANIFEST" ] || { echo "no manifest: $MANIFEST" >&2; exit 1; }
[ -f "$SIGNING_KEY_FILE" ] || { echo "no signing key file" >&2; exit 1; }
[ ! -e "$MANIFEST.sig" ] || { echo "refusing to overwrite $MANIFEST.sig" >&2; exit 1; }
# Snapshot the manifest ONCE into a 0600 temp and validate, sign
# and verify only the snapshot: validating $MANIFEST by path and
# then letting openssl re-open the same path let a concurrent swap
# get unvalidated bytes signed. If the original is swapped after
# the snapshot, the .sig simply will not match it (fail closed).
TMP_MANIFEST="$(mktemp "$MANIFEST.tmp.XXXXXX")"
TMP_SIG="$(mktemp "$MANIFEST.sig.tmp.XXXXXX")"
TMP_SIG_BIN="$(mktemp "$MANIFEST.sigbin.tmp.XXXXXX")"
TMP_PUB="$(mktemp "$MANIFEST.pub.tmp.XXXXXX")"
trap 'rm -f "$TMP_MANIFEST" "$TMP_SIG" "$TMP_SIG_BIN" "$TMP_PUB"' EXIT
# M30: mktemp already creates 0600, but make it explicit so a
# future mktemp/umask change cannot widen the snapshot/sig temps.
chmod 600 "$TMP_MANIFEST" "$TMP_SIG" "$TMP_SIG_BIN" "$TMP_PUB"
# Warn (not fail: CI secret files are sometimes 0644 by platform
# design) when the private key is group/world-readable.
KEY_MODE="$(python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$SIGNING_KEY_FILE")"
case "$KEY_MODE" in
    0o600|0o400) ;;
    *) echo "warning: signing key file mode is $KEY_MODE (want 0600)" >&2 ;;
esac
python3 - "$MANIFEST" "$TMP_MANIFEST" <<'PYEOF2'
import sys
raw = open(sys.argv[1], "rb").read(256 * 1024 + 1)
with open(sys.argv[2], "wb") as f:
    f.write(raw)
PYEOF2
python3 - "$TMP_MANIFEST" <<'PY'
import json, re, sys, time
# Explicit req()/sys.exit(1), never assert: PYTHONOPTIMIZE=1 strips
# assert statements and would sign an unvalidated manifest.
# Sweep-A A6: mirror the client's parse_manifest/verify rules
# (leg-update-pack/src/update.rs) exactly, so we never sign a
# manifest the client will reject after the seq is burned.
def req(cond, msg):
    if not cond:
        print("manifest invalid:", msg, file=sys.stderr); sys.exit(1)
raw = open(sys.argv[1], "rb").read()
req(len(raw) <= 256 * 1024, "manifest too large")
m = json.loads(raw)
req(isinstance(m, dict), "manifest must be an object")
req(set(m) <= {"format_version", "seq", "version", "issued_at",
               "expires_at", "key_id", "assets"},
    "unknown top-level field")
req(type(m.get("format_version")) is int and m["format_version"] == 1,
    "bad format_version")
# type() is int, not isinstance: bool is an int subclass (seq=true).
req(type(m.get("seq")) is int and 0 < m["seq"] <= 2**64 - 1, "bad seq")
def version_ok(v):
    if not isinstance(v, str):
        return False
    pieces = v.strip().split(".")
    return 1 <= len(pieces) <= 4 and all(
        p and len(p) <= 10 and p.isascii() and p.isdigit()
        and not (len(p) > 1 and p[0] == "0") for p in pieces)
req(version_ok(m.get("version")), "bad version")
req(isinstance(m.get("key_id"), str) and m["key_id"]
    and len(m["key_id"]) <= 64
    and re.fullmatch(r"[A-Za-z0-9._-]+", m["key_id"]), "bad key_id")
req(type(m.get("issued_at")) is int and type(m.get("expires_at")) is int
    and -(2**63) <= m["issued_at"] <= 2**63 - 1
    and -(2**63) <= m["expires_at"] <= 2**63 - 1,
    "issued_at/expires_at must be i64 ints")
req(m["expires_at"] > m["issued_at"], "expires_at must exceed issued_at")
now = int(time.time())
req(m["expires_at"] > now, "manifest already expired")
req(m["issued_at"] <= now + 300, "issued_at in future (client CLOCK_SKEW_SECS=300)")
req(isinstance(m.get("assets"), list) and 1 <= len(m["assets"]) <= 64,
    "assets required (1..64)")
RESERVED = {"CON", "PRN", "AUX", "NUL"} | \
    {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}
def name_ok(n):
    return (isinstance(n, str) and n and len(n) <= 128 and n.isascii()
            and not any(c in n for c in '/\\:<>"|?*')
            and ".." not in n and n != "."
            and not n.endswith(".") and not n.endswith(" ")
            and not any(ord(c) < 0x20 or ord(c) == 0x7f for c in n)
            and n.split(".")[0].upper() not in RESERVED)
def url_ok(u):
    # Mirror the client's valid_asset_url (update.rs) exactly:
    # authority ends at the first '/' or '?', empty host and
    # userinfo refused, bracketed host must be an IPv6 literal,
    # reg-name host is [A-Za-z0-9.-] only, port digits <= 65535
    # (port 0 is accepted by the client, so it is accepted here).
    # The old prefix-only check signed manifests the client
    # always rejects, burning a monotonic seq (A4).
    if not (isinstance(u, str) and u.startswith("https://")
            and len(u) <= 2048 and "#" not in u
            and not any(c.isspace() or ord(c) < 0x20 for c in u)):
        return False
    rest = u[8:]
    authority = re.split(r"[/?]", rest, maxsplit=1)[0]
    if not authority or "@" in authority:
        return False
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return False
        host, tail = authority[:end + 1], authority[end + 1:]
        if tail == "":
            port = None
        elif tail.startswith(":"):
            port = tail[1:]
        else:
            return False
        import ipaddress
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return False
    else:
        if ":" in authority:
            host, port = authority.rsplit(":", 1)
        else:
            host, port = authority, None
        if not host or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return False
    if port is None:
        return True
    return port.isascii() and port.isdigit() and int(port) <= 65535
names = set()
for a in m["assets"]:
    req(isinstance(a, dict), "asset must be an object")
    req(set(a) <= {"name", "sha256", "size", "url"}, "unknown asset field")
    req(name_ok(a.get("name")), "bad asset name")
    req(a["name"].lower() not in names, "duplicate asset name")
    names.add(a["name"].lower())
    req(isinstance(a.get("sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", a["sha256"]),
        "sha256 must be lowercase hex")
    req(type(a.get("size")) is int and 0 < a["size"] <= 2**64 - 1,
        "bad asset size")
    req(url_ok(a.get("url")), "asset url must pass client valid_asset_url (https, valid host/port, no userinfo/fragment/whitespace, <=2048)")
print(f"manifest ok: seq={m['seq']} version={m['version']} assets={len(m['assets'])}")
PY
openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY_FILE" -in "$TMP_MANIFEST" \
    | base64 | tr -d '\n' > "$TMP_SIG"
printf '\n' >> "$TMP_SIG"
# Verify our own signature before publishing it: decode, require
# 64 bytes, then cryptographically verify against the public key.
# $SIGNING_PUBKEY_FILE pins the EXPECTED release key (a wrong
# private key then fails here); without it the pubkey is derived
# from the private key, which still catches corrupt/truncated
# signatures the old length-only check waved through.
python3 - "$TMP_SIG" "$TMP_SIG_BIN" <<'PYEOF'
import base64, sys
sig = base64.b64decode(open(sys.argv[1]).read().strip(), validate=True)
if len(sig) != 64:
    print(f"Ed25519 sig must be 64 bytes, got {len(sig)}", file=sys.stderr)
    sys.exit(1)
open(sys.argv[2], "wb").write(sig)
PYEOF
if [ -n "${SIGNING_PUBKEY_FILE:-}" ]; then
    [ -f "$SIGNING_PUBKEY_FILE" ] || { echo "no signing pubkey file" >&2; exit 1; }
    cp "$SIGNING_PUBKEY_FILE" "$TMP_PUB"
else
    openssl pkey -in "$SIGNING_KEY_FILE" -pubout -out "$TMP_PUB" 2>/dev/null
fi
openssl pkeyutl -verify -pubin -rawin -inkey "$TMP_PUB" \
    -sigfile "$TMP_SIG_BIN" -in "$TMP_MANIFEST" >/dev/null \
    || { echo "signature does not verify against public key" >&2; exit 1; }
# M30: the published .sig is a public artifact -- 0644, not the
# temp's 0600 (a 0600 .sig broke release upload/read by other
# users). ln preserves no-overwrite; filesystems without hard
# links (FAT/exFAT, some network mounts) fall back to an O_EXCL
# copy with the same refuse-if-exists semantics.
chmod 644 "$TMP_SIG"
if ! ln "$TMP_SIG" "$MANIFEST.sig" 2>/dev/null; then
    python3 - "$TMP_SIG" "$MANIFEST.sig" <<'PYEOF3'
import os, sys
data = open(sys.argv[1], "rb").read()
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, "wb") as f:
    f.write(data)
PYEOF3
fi
rm -f "$TMP_MANIFEST" "$TMP_SIG" "$TMP_SIG_BIN" "$TMP_PUB"
trap - EXIT
echo "signed: $MANIFEST.sig"
