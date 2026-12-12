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
import json, sys
m = json.load(open(sys.argv[1], "rb"))
import re, time
assert isinstance(m, dict), "manifest must be an object"
assert m["format_version"] == 1, "bad format_version"
assert isinstance(m["seq"], int) and m["seq"] > 0, "bad seq"
assert isinstance(m["version"], str) and m["version"], "bad version"
assert isinstance(m["key_id"], str) and m["key_id"], "bad key_id"
assert isinstance(m["issued_at"], int) and isinstance(m["expires_at"], int)
assert m["expires_at"] > m["issued_at"], "expires_at must exceed issued_at"
assert m["expires_at"] > int(time.time()), "manifest already expired"
assert isinstance(m["assets"], list) and m["assets"], "assets required"
names = set()
for a in m["assets"]:
    assert isinstance(a["name"], str) and a["name"] and "/" not in a["name"] and "\\" not in a["name"]
    assert a["name"] not in names, "duplicate asset name"
    names.add(a["name"])
    assert re.fullmatch(r"[0-9a-f]{64}", a["sha256"]), "sha256 must be lowercase hex"
    assert isinstance(a["size"], int) and a["size"] > 0
    assert a["url"].startswith("https://"), "asset url must be https"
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
assert len(sig) == 64, f"Ed25519 sig must be 64 bytes, got {len(sig)}"
PYEOF
ln "$TMP_SIG" "$MANIFEST.sig"  # fails if .sig appeared meanwhile
rm -f "$TMP_SIG"
trap - EXIT
echo "signed: $MANIFEST.sig"
