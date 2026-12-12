//! Single source of truth lives in leg-network::providers (sunk 2026-12-11
//! Neon review); this shim keeps integration call sites stable.
pub use acheck_leg_network::providers::{check_one, now_iso, Ctx};
