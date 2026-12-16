<div align="center">
  <img src="icon.webp" width="230" alt="A-Check">
  <h1>A-Check</h1>
  <p><b>IP cleanliness &amp; egress quality checker</b> — residential or datacenter, proxy/VPN/Tor, risk score · self-check or look up any IP</p>
  <p>
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="license">
    <img src="https://img.shields.io/badge/Rust%20default-Python%20fallback-green" alt="Rust default, Python fallback">
    <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-orange" alt="platform">
  </p>
  <p>
    <a href="README.md">English</a> ·
    <a href="README.zh.md">简体中文</a> ·
    <a href="README.zh-TW.md">繁體中文</a> ·
    <a href="README.ja.md">日本語</a> ·
    <a href="README.ru.md">Русский</a> ·
    <a href="README.fa.md">فارسی</a>
  </p>
</div>

- **Multi-source**: 30+ public sources cross-checked, conflicts shown, not hidden
- **Dual mode**: self-check (streaming, DNS, speed) or passive lookup (no packets to target)
- **Six languages**, macOS / Windows / Linux, zero dependencies

---

## Screenshots

Main menu (the banner shows live system / hardware / network status; 13 features in four groups):

![Main menu](docs/showcase-menu-en.png)

IP report (sample output — fictional data):

![Report](docs/showcase-report-en.png)

IPv6 report (prefix-level: geo / ASN / type / per-source reputation signals + scores with IPv4 weights/thresholds, threat/reputation calibrated for fewer IPv6 sources (prefix-level estimates)):

![IPv6 report](docs/showcase-ipv6-en.png)

Self-check scope picker (auto dual-stack / IPv4 only / IPv6 only):

![Self-check scope](docs/showcase-scope-en.png)

Batch node speed test & ranking:

![Batch test](docs/showcase-batch-en.png)

## What it is

A-Check evaluates the **reputation and cleanliness** of an IP address and checks your own network's **egress quality**. Since v4.16.2, the default build is a native Rust binary (`acheck-rs`, bundled in the release packages — no Python required); a single-file Python edition (`acheck.py`, standard library only, zero external dependencies, Python 3.8+) is kept as a fallback and as a one-file alternative for any system. It queries 32 public data sources and cross-checks them in a single report. Scores are multi-source aggregates, but a single high-risk signal can still move the verdict — for example a high Scamalytics fraud score, or a hit on a malicious-IP list, which forces at least a Minor risk verdict. That is a deliberate safety floor, not a vote.

## Dual mode

| Mode | Purpose | Behaviour |
|---|---|---|
| **Self-check (active)** | Inspect your current egress IP and local network | Full reputation check of the egress IP, local system/hardware info, measured streaming unlock tests, DNS test & recommendations, port 25 connectivity, multi-region speed test |
| **Look up any IP (passive)** | Vet an IP before buying a VPS or renting a proxy | Queries public intelligence APIs only — **sends no packets to the target IP** |

## Report structure

A passive report is printed in numbered sections:

- **[1] Basics** — location, ISP / organisation, AS number; **IP type attributes** (datacentre / residential / mobile / proxy / VPN / Tor flags from multiple sources); a **geolocation group** (country-code badge first: location, timezone, coordinates, map link, coordinate reverse lookup, multi-source location comparison — every distinct verdict on its own labelled row); active mode appends local system info
- **[2] Risk factors** — proxy / VPN / Tor / server / blacklist / malicious-record: six factors, each with a bar showing the share of sources that flagged the IP
- **[3] Fraud & dimension scores** — fraud score, threat behaviour, historical reputation, platform compatibility and the combined score, ending with **cleanliness** and a risk level (a lower combined score means a cleaner IP)
- **[4] Streaming & platform availability** — **measured** unlock results in self-check mode; **inferred** from reputation signals (with a stated confidence) when looking up an arbitrary IP
- **[5] DNS recommendations** — nearby resolvers chosen by the IP's location (passive mode)
- **[6] Data completeness & confidence** — how many sources actually answered and whether the core sources are present, so the report makes it visible when data is thin

The list above is the IPv4 passive report ([1]–[6]; IP type attributes are an unnumbered subsection of [1], and [4] is inference only — measured streaming belongs to self-check). An IPv6 passive report is shorter: [1] basics, [2] risk factors, [3] per-source reputation signals, [4] fraud & dimension scores, [5] data completeness — no streaming inference and no DNS recommendations.

Self-check mode numbers its sections too. IPv4 runs **[1]–[7]**: measured streaming [4], a full DNS test (26 UDP / 15 DoH / 12 DoT resolvers, latency-ranked with a fastest pick) plus recommendations [5], the speed test [6] and port 25 & DNSBL checks [7]. When an IPv6 egress exists, a dual-stack verdict [8] and a complete IPv6 stack follow as **[9]–[16]** — the IPv6 report with per-source reputation signals, an IPv6 DNS test (UDP / DoH / DoT, fastest pick included), IPv6 streaming and IPv6 speed — and the two egresses are compared for leak risk. Completeness closes the report: IPv4 [17], IPv6 [18].

## The 13 menu features

| # | Feature | Description |
|---|---|---|
| 1 | Self-check (full egress check) | Full active-mode scan; dual-stack (IPv4 + IPv6) when an IPv6 egress exists |
| 2 | Look up any IP | Enter a public IPv4 or IPv6 for a passive report; returns to the main menu automatically |
| 3 | Streaming unlock test | Measured unlock status for 18 platforms |
| 4 | System info & IO test | System / CPU / memory / disk details plus disk read-write speed |
| 5 | Language | 简体中文 / 繁體中文 / English / 日本語 / Русский / فارسی |
| 6 | Check for updates | Compares against the latest GitHub Release |
| 7 | Proxy diagnostics (SOCKS5) | Six steps: handshake → proxy egress IP → egress reputation → DNS egress consistency → TCP latency → throughput via the proxy (fastest of 5 regional hubs) |
| 8 | DNS egress consistency check | Compares the system resolver's egress ASN with the direct egress ASN (DNS egress consistency only; it does not test DNS inside a proxy, UDP, IPv6, or WebRTC). For WebRTC/DNS leak checks, please verify with a browser tool. |
| 9 | TCP latency test | Latency / jitter / packet loss to any host:port (min / avg / max) |
| 10 | Scoring rules | Full explanation of score dimensions, deductions and levels |
| 11 | Batch node speed ranking | Paste multiple host:port entries or SOCKS5 proxies; concurrent latency & availability checks, ranked output with the best node in green, plus a measured download throughput for the best proxy |
| 12 | Network speed test (regions) | Download table for 28 regional nodes (multi-connection peak) |
| 13 | Manage command shortcuts | Install / check / rename / remove the `acheck` / `ac` command shortcuts (`--shortcut`, `--names` / `--old-name` / `--new-name`) |

Measured streaming coverage spans 18 platforms: AI (ChatGPT / Gemini / Claude / Grok / DeepSeek / GitHub), video (TikTok / Disney+ / Netflix / YouTube / Amazon Prime Video / Apple TV+), social & more (Facebook / Instagram / Reddit / X / WhatsApp / Line), reporting a native unlock only when the platform accepts the egress IP directly; when DNS unlocking cannot be distinguished from legitimate multi-PoP GeoDNS the result is reported as unknown, never as a DNS unlock.

- Debian 10 is not supported by the Python build (it ships Python 3.7, below the 3.8+ floor, with no official newer package); on Debian 10 use the Rust musl static build instead.

## Quick start

Download the package for your system from [Releases](https://github.com/alariclin/A-Check/releases), unzip, and run the launcher:

- **macOS**: double-click `run.command` (or `bash run.command`)
- **Windows**: double-click `run.bat`
- **Linux / VPS**: `bash run.sh`

**One-click run** (copy & paste — downloads the current release package and starts it):

macOS (Apple Silicon):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.16.2/A-Check-v4.16.2-mac-arm64.zip -o acheck.zip && python3 -c "import zipfile; zipfile.ZipFile('acheck.zip').extractall()" && cd acheck-mac-arm64 && chmod +x acheck-rs run.command && bash run.command
```

macOS (Intel):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.16.2/A-Check-v4.16.2-mac-x64.zip -o acheck.zip && python3 -c "import zipfile; zipfile.ZipFile('acheck.zip').extractall()" && cd acheck-mac-x64 && chmod +x acheck-rs run.command && bash run.command
```

macOS app (universal, double-click):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.16.2/A-Check-v4.16.2-mac-app.zip -o acheck-app.zip && ditto -x -k acheck-app.zip . && open A-Check.app
```

Linux / VPS (x64):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.16.2/A-Check-v4.16.2-linux-x64.zip -o acheck.zip && python3 -c "import zipfile; zipfile.ZipFile('acheck.zip').extractall()" && cd acheck-linux-x64 && chmod +x acheck-rs run.sh && bash run.sh
```

Linux / VPS (arm64):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.16.2/A-Check-v4.16.2-linux-arm64.zip -o acheck.zip && python3 -c "import zipfile; zipfile.ZipFile('acheck.zip').extractall()" && cd acheck-linux-arm64 && chmod +x acheck-rs run.sh && bash run.sh
```

Windows (PowerShell 5.1+):
```
Invoke-WebRequest https://github.com/alariclin/A-Check/releases/download/v4.16.2/A-Check-v4.16.2-windows-x64.zip -OutFile acheck.zip; Expand-Archive acheck.zip -DestinationPath . -Force; cd acheck-windows-x64; .\run.bat
```

Any system (single file, Python 3.8+):
```
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Check/v4.16.2/acheck.py -o acheck.py && python3 acheck.py
```

**CDN mirror — for regions where GitHub is hard to reach (e.g. mainland China). Single file, full features:**
gh-proxy (mainland China direct):
```
curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/alariclin/A-Check/v4.16.2/acheck.py -o acheck.py && python3 acheck.py
```
jsDelivr:
```
curl -fsSL https://cdn.jsdelivr.net/gh/alariclin/A-Check@v4.16.2/acheck.py -o acheck.py && python3 acheck.py
```
Or run the script directly (Python 3.8+):

```
python3 acheck.py            # interactive menu
python3 acheck.py 8.8.8.8    # look up one IP
```

## Command line

```
python3 acheck.py [IP] [options]
```

| Option | Description |
|---|---|
| `IP` | Passive lookup of a public IP (IPv4 or IPv6) |
| `--active` | Active mode: full self-check of your egress |
| `--ipv4-only` | With `--active`: IPv4 only (skip IPv6) |
| `--ipv6-only` | With `--active`: IPv6 only |
| `--proxy HOST:PORT` | Proxy diagnostics (add `--proxy-user` / `--proxy-pass` if needed) |
| `--batch LIST` | Batch node ranking (comma-separated host:port or socks5:// proxies) |
| `--speed` | Multi-region speed table |
| `--no-speed` | With `--active`: skip the speed test (interactive self-checks ask first by default) |
| `--with-speed` | With `--active`: force the speed test (interactive self-checks ask first by default) |
| `--shortcut install/status/change/remove` | Manage command shortcuts (add `--names` for install, `--old-name` / `--new-name` for change; `--system` for system-wide locations) |
| `--accept-ac-risk` | Accept the known naming risk of ac (required for non-interactive ac install) |
| `--explain` | Print the scoring rules |
| `--json` | JSON output (combinable with an IP / --active / --proxy / --speed / --batch / --explain; --shortcut status only) |
| `--geo-update` | Force a synchronous offline geo data refresh |
| `--no-geo-update` | Disable automatic offline geo data updates |
| `-h` / `--help` | Show help |
| `--zh / --zh-tw / --en / --ja / --ru / --fa` | Output language |

### JSON output for scripts & AI agents

`acheck-rs --json <IP>` (or `python3 acheck.py --json <IP>`) prints one JSON object, schema v1. Top-level keys: `schema_version`, `tool_version`, `ip`, `ip_version`, `profile`, `sources` (per-source raw results), `scores`, `completeness`, `verdict` (localized display text), `verdict_code` (stable enum: `insufficient` | `strong_signal` | `clean` | `low` | `medium` | `high`), `summary`, `strong_signal`, `assessment`, `ts`. Prefer `summary` — `combined_risk` (lower is cleaner), `cleanliness` (= 100 − combined_risk), `verdict_code`, `ip_type` (`residential` | `datacenter` | `unknown`), `native`, `operator` (proxy/VPN operator attribution), `attribution_conflict`, `certainty`, `confidence`, `completeness_pct`, `sources_ok`/`sources_total` — and do not parse the localized `verdict` string. Thin data yields `verdict_code: "insufficient"`, never a false "clean". Exit codes: 0 = report with ≥1 source answering, 1 = invalid/non-public IP or all sources failed (JSON still printed), 2 = usage conflict. See also [`llms.txt`](llms.txt).

## Data sources

Multi-source aggregation with per-source attribution, mainly:

- **Geolocation & ownership**: ipwho.is, ipwhois.app, ipinfo.io, FreeIPAPI, ipapi.is, ip.guide, GeoJS, DB-IP, RIPEstat, iplocate.io, ipquery.io, ipapi.co, 2ip.io, HackerTarget, country.is, RDAP, PTR/FCrDNS reverse lookup
- **Reputation & fraud**: Scamalytics, proxycheck.io, Shodan InternetDB, GreyNoise, SANS ISC, StopForumSpam, urlscan.io, AlienVault OTX, blocklist.de
- **Offline geo fallback**: IP Geolocation by DB-IP (https://db-ip.com) — used only to fill in the country code or ASN missing from online results; never overwrites values already provided. Fallback source: RIR delegated statistics (APNIC, RIPE NCC, ARIN, AFRINIC, LACNIC).
- **Threats & lists**: Spamhaus DROP, Feodo Tracker, Emerging Threats, Tor exit node list, IPsum, X4BNet VPN ranges

Factors and scores are multi-source aggregates, with one deliberate exception: a single high-risk signal (a high Scamalytics fraud score, or a malicious-list hit) can raise the verdict on its own as a safety floor, so one source's false positive can matter — check the per-source evidence in the report.

## Privacy

A-Check has no account, telemetry, or analytics. Opening the interactive menu already probes your own egress before you pick a feature: the banner queries egress-IP echo services (api4.ipify.org / api6.ipify.org, 4.ipw.cn / 6.ipw.cn, ipv4.icanhazip.com / ipv6.icanhazip.com, checkip.amazonaws.com, ipinfo.io) and then ipwho.is for the egress location, and the offline geo database may be refreshed in the background from DB-IP / RIR mirrors (disable with `--no-geo-update`). To build a report it sends the looked-up IP address to the third-party data sources listed above (geolocation, reputation, and threat-list APIs); in self-check mode that is your own egress IP, which is also visible to the streaming, DNS, and speed-test endpoints it probes. Passive lookup sends no packets to the target IP, but your own egress IP is still visible as the source address to every API it queries. Coordinates from those sources are reverse-geocoded via Nominatim (OpenStreetMap) and place names may be looked up on Wikidata. Feature-specific traffic: the DNS egress check resolves whoami.akamai.net through your system resolver, proxy diagnostics connect through the proxy to clients3.google.com:80, and self-check queries DNSBL zones (the reversed egress IP under each blacklist zone, via DNS) and opens TCP connections to mail providers' MX servers on port 25. The update check only reads the GitHub Releases API and compares version numbers — it downloads and installs nothing. The ASN of the looked-up IP is also sent to PeeringDB (peeringdb.com) for network-type classification; targets you specify yourself (batch nodes, proxy host, TCP-ping host) and the DoH/DoT/system nameservers are contacted as part of those features. That is the complete list of outbound traffic — if that disclosure matters for an IP, do not look it up.

## Notes

- Passive lookup accepts public IPv4 and IPv6; private / reserved addresses are rejected with an explanation. IPv6 reports are prefix/operator-level (geo / ASN / type / blocklist, per-source reputation signals and scores with IPv4 weights/thresholds, threat/reputation calibrated for fewer IPv6 sources, as prefix-level estimates). Self-check is dual-stack: when an IPv6 egress exists it is tested alongside IPv4, with a leak warning if the two egresses sit on different networks
- Inferred mode (streaming availability for an arbitrary IP) is derived from reputation signals and may differ from measured results — go by the confidence stated in the report
- Speed tests use multi-connection peak throughput, which reflects link peak capacity rather than sustained single-connection speed
- Speed tests generate real download traffic: interactive self-checks ask for confirmation first, every node is capped at 200 MB, actual traffic is printed per stack, and `--no-speed` skips the test entirely
- A terminal width of ≥ 60 columns is recommended; plain-text environments (pipes / no colour) degrade gracefully to colourless output
- For self-checks and operations assessment only; please respect each data source's terms of service

## If the system blocks the first launch

- **macOS**: A-Check.app is not signed with an Apple Developer certificate, so the first launch may be blocked ("unidentified developer"). Allow it under System Settings → Privacy & Security (needed once only). On older macOS versions (before Sequoia), you can also right-click `A-Check.app` (or `run.command`) → Open → confirm with Open again.
- **macOS Terminal control permission (Automation / TCC)**: `A-Check.app` opens Terminal via Apple Events, so on first launch macOS asks whether to allow A-Check to control Terminal — click "Allow". If you clicked "Don't Allow", double-clicking later appears to do nothing; re-enable it under System Settings → Privacy & Security → Automation → A-Check → Terminal. `run.command` needs no Automation permission and is the fallback.
- **macOS terminal width**: the main menu is 82 columns wide in English/Farsi, while a default Terminal window is 80 columns, so lines wrap. Widen the window to at least 82 columns (Terminal → Settings → Window → Columns, or just drag it wider).
- **Windows**: the first run of `run.bat` may trigger a SmartScreen prompt — click "More info" → "Run anyway"

## License

MIT License
