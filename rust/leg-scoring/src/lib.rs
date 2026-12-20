//! A-Check Rust rewrite , leg A: scoring + Geo.
//!
//! Pure-computation port of acheck.py (pre-Rust baseline) (24263 lines). No I/O, no
//! network, no clock reads except `build_geo_bytes`' optional timestamp.
//! Each module header cites the Python line ranges it ports; evidence
//! strings and the GeoDB binary format are byte-compatible with Python.

pub mod geo;
pub mod ip;
pub mod profile;
pub mod scoring;
pub mod tables;
pub mod value;
