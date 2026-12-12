//! A-Check Rust rewrite Phase2, leg A: scoring + cache + Geo.
//!
//! Pure-computation port of acheck.py v4.15.2 (24263 lines). No I/O, no
//! network, no clock reads except `build_geo_bytes`' optional timestamp.
//! Each module header cites the Python line ranges it ports; evidence
//! strings and the GeoDB binary format are byte-compatible with Python.

pub mod cache;
pub mod geo;
pub mod ip;
pub mod profile;
pub mod scoring;
pub mod tables;
pub mod value;

#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
