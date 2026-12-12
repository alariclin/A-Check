# Phase2 leg-network progress
- 2026-12-10 23:20 PST start. Baseline acheck.py v4.15.2 (24263 lines), contracts acheck-cli.md + acheck-egress.md/json, phase1 sample read.
- Scope: only this crate. 32 enabled providers (+1 disabled ipapi, zero egress), egress v4/v6, streaming 18, DNS plain/DoH/DoT (v4+v6 tables), mail/DNSBL 29, speed 28+11, socks5h diag, batch, tcp_ping.
- Design: sync Transport trait injected (integration wires reqwest/rustls from phase1 stack; offline mock in tests). Real sockets for DNS-UDP, SOCKS5, TCP ping, mail TCP/25, speed byte streams. Zero new endpoints: all URLs/hosts copied from baseline/egress contract.
- Status: writing modules.
- Done: 10 modules, 3041 lines src + 369 tests. cargo test --offline 12/12 PASS, 0 warnings, cargo fmt applied.
- Endpoint audit: 84 URL hosts in src; 81 in egress literal_url_hosts, 3 are baseline egress-v6 f-string sources in contract egress.v6. Zero new endpoints.
- Sandbox blocks UDP send (EPERM loopback verified in Python too): PTR/DNSBL tested via mock Resolver + wire codec; live UDP deferred to integration.
- Uncovered: real HTTPS/TLS opening (Transport injection point), per-provider field-exact parse vs scoring shape, concurrency pools/singleflight, full streaming HTML visible-text rules, DNS-leak/unlock-compare execution, system-NS reading. See README.md.
