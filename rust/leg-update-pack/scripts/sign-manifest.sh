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
python3 - "$MANIFEST" <<'PY'
import json, re, sys, time
# Explicit req()/sys.exit(1), never assert: PYTHONOPTIMIZE=1 strips
# assert statements and would sign an unvalidated manifest.
def req(cond, msg):
    if not cond:
        print("manifest invalid:", msg, file=sys.stderr); sys.exit(1)
m = json.load(open(sys.argv[1], "rb"))
req(isinstance(m, dict), "manifest must be an object")
req(m.get("format_version") == 1, "bad format_version")
# type() is int, not isinstance: bool is an int subclass (seq=true).
req(type(m.get("seq")) is int and m["seq"] > 0, "bad seq")
req(isinstance(m.get("version"), str) and m["version"], "bad version")
req(isinstance(m.get("key_id"), str) and m["key_id"], "bad key_id")
req(type(m.get("issued_at")) is int and type(m.get("expires_at")) is int,
    "issued_at/expires_at must be ints")
req(m["expires_at"] > m["issued_at"], "expires_at must exceed issued_at")
req(m["expires_at"] > int(time.time()), "manifest already expired")
req(isinstance(m.get("assets"), list) and m["assets"], "assets required")
names = set()
for a in m["assets"]:
    req(isinstance(a, dict), "asset must be an object")
    req(isinstance(a.get("name"), str) and a["name"]
        and "/" not in a["name"] and "\\" not in a["name"], "bad asset name")
    req(a["name"] not in names, "duplicate asset name")
    names.add(a["name"])
    req(isinstance(a.get("sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", a["sha256"]),
        "sha256 must be lowercase hex")
    req(type(a.get("size")) is int and a["size"] > 0, "bad asset size")
    req(isinstance(a.get("url"), str) and a["url"].startswith("https://"),
        "asset url must be https")
print(f"manifest ok: seq={m['seq']} version={m['version']} assets={len(m['assets'])}")
PY
TMP_SIG="$(mktemp "$MANIFEST.sig.tmp.XXXXXX")"
trap 'rm -f "$TMP_SIG"' EXIT
openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY_FILE" -in "$MANIFEST" \
    | base64 | tr -d '\n' > "$TMP_SIG"
printf '\n' >> "$TMP_SIG"
# Verify our own signature before publishing it.
python3 - "$TMP_SIG" <<'PYEOF'
import base64, sys
sig = base64.b64decode(open(sys.argv[1]).read().strip(), validate=True)
if len(sig) != 64:
    print(f"Ed25519 sig must be 64 bytes, got {len(sig)}", file=sys.stderr)
    sys.exit(1)
PYEOF
ln "$TMP_SIG" "$MANIFEST.sig"  # fails if .sig appeared meanwhile
rm -f "$TMP_SIG"
trap - EXIT
echo "signed: $MANIFEST.sig"
