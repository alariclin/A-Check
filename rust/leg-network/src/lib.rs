//! A-Check leg C — network/providers.
//! Baseline acheck.py (pre-Rust baseline); contracts acheck-cli.md / acheck-egress.md.
//! Zero new egress endpoints: every URL/host below is copied from baseline.
//! HTTPS/TLS opening is injected via transport::Transport (integration wires
//! Phase1 reqwest+rustls, strict verify, family pinning, env-proxy split);
//! DNS-UDP, SOCKS5, TCP ping, mail TCP/25 are real socket code here.
pub mod batch;
pub mod dns;
pub mod egress;
pub mod mail;
pub mod pool;
pub mod providers;
pub mod socks;
pub mod speed;
pub mod streaming;
pub mod tcp_ping;
pub mod transport;
