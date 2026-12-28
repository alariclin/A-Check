#!/usr/bin/env python3
"""A4 regression: sign-manifest url_ok mirrors client valid_asset_url.

Bad URLs must be refused at manifest validation (before signing,
so no seq is burned); good URLs must reach "manifest ok" (signing
then fails on the dummy key -- validation is what is under test).
Port 0 is accepted by the client, so it is accepted here too.
Run from rust/leg-update-pack/ (validate-packaging.sh does).
"""
import json
import os
import subprocess
import sys
import tempfile
import time

BAD = [
    "https:///path",
    "https://example.com:99999/x",
    "https://exa_mple.com/x",
    "https://[junk]/x",
    "https://user@example.com/x",
    "https://example.com/x#frag",
    "http://example.com/x",
    "https://:443/x",
    "https://example.com:abc/x",
    "https://exa mple.com/x",
]
GOOD = [
    "https://example.com/x",
    "https://example.com:0/x",
    "https://example.com:65535/x",
    "https://[::1]/x",
    "https://example.com?x=@y",
]


def main() -> int:
    now = int(time.time())
    with tempfile.TemporaryDirectory() as d:
        key = os.path.join(d, "key.pem")
        with open(key, "w") as f:
            f.write("dummy")
        os.chmod(key, 0o600)
        for url in BAD + GOOD:
            man = {
                "format_version": 1,
                "seq": 1,
                "version": "1.0.0",
                "issued_at": now - 60,
                "expires_at": now + 3600,
                "key_id": "test",
                "assets": [
                    {"name": "a.zip", "sha256": "0" * 64, "size": 1, "url": url}
                ],
            }
            path = os.path.join(d, "manifest.json")
            with open(path, "w") as f:
                json.dump(man, f)
            env = dict(os.environ, SIGNING_KEY_FILE=key)
            r = subprocess.run(
                ["bash", "scripts/sign-manifest.sh", path],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            out = r.stdout + r.stderr
            if url in BAD and "manifest invalid" not in out:
                print("FAIL: bad url accepted:", url, out)
                return 1
            if url in GOOD and "manifest ok" not in out:
                print("FAIL: good url refused:", url, out)
                return 1
            if os.path.exists(path + ".sig"):
                os.remove(path + ".sig")
    print("url_ok matrix ok:", len(BAD), "bad refused,", len(GOOD), "good accepted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
