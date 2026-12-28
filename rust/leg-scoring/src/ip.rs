//! IP validation ported from acheck.py `validate_ip` (L2587), `_q_ip`
//! (L2609), `parse_any_ip` (L2619) and `_is_public_unicast` (L10462).
//!
//! Python's `ipaddress` `is_global`/`is_private`/`is_reserved` follow the
//! IANA special-purpose registries; Rust std has no stable equivalent, so
//! the registries are spelled out below exactly as CPython 3.12 defines
//! them (the baseline additionally hardens 192.0.0.0/24 and 198.18.0.0/15
//! for older CPython, which we keep verbatim).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn v4_in(ip: Ipv4Addr, base: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(base)) & mask)
}

fn v6_in(ip: Ipv6Addr, base: u128, prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(ip) & mask) == (base & mask)
}

/// CPython IPv4 `_private_networks` + exceptions; `is_private`.
fn v4_is_private(ip: Ipv4Addr) -> bool {
    const NETS: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 0, 170], 31),
        ([192, 0, 2, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([240, 0, 0, 0], 4),
        ([255, 255, 255, 255], 32),
    ];
    if ip == Ipv4Addr::new(192, 0, 0, 9) || ip == Ipv4Addr::new(192, 0, 0, 10) {
        return false; // _private_networks_exceptions
    }
    NETS.iter().any(|(b, p)| v4_in(ip, *b, *p))
}

/// CPython IPv4 `is_global`: not in 100.64.0.0/10 and not private.
/// (100.64/10 is neither private nor global.)
pub fn v4_is_global(ip: Ipv4Addr) -> bool {
    !v4_in(ip, [100, 64, 0, 0], 10) && !v4_is_private(ip)
}

pub fn v4_is_reserved(ip: Ipv4Addr) -> bool {
    v4_in(ip, [240, 0, 0, 0], 4)
}

pub fn v4_is_multicast(ip: Ipv4Addr) -> bool {
    v4_in(ip, [224, 0, 0, 0], 4)
}

fn v6_is_private(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ipv4_mapped(ip) {
        return v4_is_private(mapped);
    }
    const NETS: &[(u128, u32)] = &[
        (1, 128),               // ::1/128
        (0, 128),               // ::/128
        (0xffff_0000_0000, 96), // ::ffff:0:0/96 (mapped base)
        // M22: IPv4-translated ::ffff:0:0:0/96 (SIIT): ffff sits
        // one group earlier than the mapped base; the old
        // constant was 16 bits short, so translated addresses
        // (incl. CGNAT/private embeds) read as global.
        (0x0000_0000_0000_0000_ffff_0000_0000_0000, 96), // ::ffff:0:0:0/96
        (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48), // 64:ff9b:1::/48
        (0x0100_0000_0000_0000_0000_0000_0000_0000, 64), // 100::/64
        (0x2001_0000_0000_0000_0000_0000_0000_0000, 23), // 2001::/23
        (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32), // 2001:db8::/32
        (0x2002_0000_0000_0000_0000_0000_0000_0000, 16), // 2002::/16
        (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),  // fc00::/7
        (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10), // fe80::/10
    ];
    const EXCEPTIONS: &[(u128, u32)] = &[
        (0x2001_0001_0000_0000_0000_0000_0000_0001, 128), // 2001:1::1
        (0x2001_0001_0000_0000_0000_0000_0000_0002, 128), // 2001:1::2
        (0x2001_0003_0000_0000_0000_0000_0000_0000, 32),  // 2001:3::/32
        (0x2001_0004_0112_0000_0000_0000_0000_0000, 48),  // 2001:4:112::/48
        (0x2001_0020_0000_0000_0000_0000_0000_0000, 28),  // 2001:20::/28
        (0x2001_0030_0000_0000_0000_0000_0000_0000, 28),  // 2001:30::/28
    ];
    NETS.iter().any(|(b, p)| v6_in(ip, *b, *p))
        && !EXCEPTIONS.iter().any(|(b, p)| v6_in(ip, *b, *p))
}

pub fn v6_is_global(ip: Ipv6Addr) -> bool {
    // M22: a mapped address inherits the IPv4 global verdict.
    // v6_is_private delegates to v4_is_private, which is false
    // for CGNAT 100.64/10, so ::ffff:100.64.0.1 read global=true
    // while 100.64.0.1 itself is not global.
    if let Some(mapped) = ipv4_mapped(ip) {
        return v4_is_global(mapped);
    }
    !v6_is_private(ip)
}

pub fn v6_is_reserved(ip: Ipv6Addr) -> bool {
    // CPython _reserved_networks: everything outside 2000::/3 global unicast
    // space, enumerated as ::/8, 100::/8, 200::/7, ... f800::/6, fe00::/9.
    const NETS: &[(u128, u32)] = &[
        (0x0000_0000_0000_0000_0000_0000_0000_0000, 8),
        (0x0100_0000_0000_0000_0000_0000_0000_0000, 8),
        (0x0200_0000_0000_0000_0000_0000_0000_0000, 7),
        (0x0400_0000_0000_0000_0000_0000_0000_0000, 6),
        (0x0800_0000_0000_0000_0000_0000_0000_0000, 5),
        (0x1000_0000_0000_0000_0000_0000_0000_0000, 4),
        (0x4000_0000_0000_0000_0000_0000_0000_0000, 3),
        (0x6000_0000_0000_0000_0000_0000_0000_0000, 3),
        (0x8000_0000_0000_0000_0000_0000_0000_0000, 3),
        (0xa000_0000_0000_0000_0000_0000_0000_0000, 3),
        (0xc000_0000_0000_0000_0000_0000_0000_0000, 3),
        (0xe000_0000_0000_0000_0000_0000_0000_0000, 4),
        (0xf000_0000_0000_0000_0000_0000_0000_0000, 5),
        (0xf800_0000_0000_0000_0000_0000_0000_0000, 6),
        (0xfe00_0000_0000_0000_0000_0000_0000_0000, 9),
    ];
    NETS.iter().any(|(b, p)| v6_in(ip, *b, *p))
}

pub fn v6_is_multicast(ip: Ipv6Addr) -> bool {
    v6_in(ip, 0xff00_0000_0000_0000_0000_0000_0000_0000, 8)
}

pub fn v6_is_site_local(ip: Ipv6Addr) -> bool {
    v6_in(ip, 0xfec0_0000_0000_0000_0000_0000_0000_0000, 10)
}

/// `IPv6Address.ipv4_mapped`: ::ffff:a.b.c.d only.
pub fn ipv4_mapped(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let n = u128::from(ip);
    if n >> 32 == 0xffff {
        Some(Ipv4Addr::from(n as u32))
    } else {
        None
    }
}

fn v4_public_ok(ip: Ipv4Addr) -> bool {
    // 192.88.99.0/24: deprecated 6to4 relay anycast (RFC 7526),
    // IANA special-purpose, not a routable query target. CPython
    // is_global/reserved both miss it, so v4_is_reserved keeps
    // CPython parity and the exclusion lives here + unicast.
    !v4_in(ip, [192, 88, 99, 0], 24)
        && v4_is_global(ip)
        && !v4_is_multicast(ip)
        && !v4_is_reserved(ip)
        && !v4_in(ip, [198, 18, 0, 0], 15)
        && !(v4_in(ip, [192, 0, 0, 0], 24)
            && ip != Ipv4Addr::new(192, 0, 0, 9)
            && ip != Ipv4Addr::new(192, 0, 0, 10))
}

/// `validate_ip` (L2587): public IPv4 only; IPv6 input -> None.
/// Input is stripped first (Python `str(s).strip()`); parse is strict —
/// Rust rejects leading-zero octets and shorthand forms like Python.
pub fn validate_ip(s: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = s.trim().parse().ok()?;
    if v4_public_ok(ip) { Some(ip) } else { None }
}

/// `_q_ip` (L2609): percent-encode everything except unreserved + ':'.
/// Mirrors `urllib.parse.quote(s, safe=":")`: always-safe set is
/// A-Za-z0-9_.-~ plus the safe chars.
pub fn q_ip(ip: &str) -> String {
    let mut out = String::with_capacity(ip.len());
    for b in ip.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~' | b':') {
            out.push(b as char);
        } else {
            // OPT-16: hex lookup table instead of a format!
            // allocation per escaped byte (pure equivalent).
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// `parse_any_ip` (L2619): Ok((ip, 4|6)) or Err(i18n key).
/// Any '%' (scope id / injection) -> "invalid_ip". IPv4-mapped IPv6 is
/// unwrapped to its IPv4 and judged by the v4 rules.
pub fn parse_any_ip(s: &str) -> Result<(IpAddr, u8), &'static str> {
    if s.contains('%') {
        return Err("invalid_ip");
    }
    let ip: IpAddr = s.trim().parse().map_err(|_| "invalid_ip")?;
    match ip {
        IpAddr::V6(v6) => {
            if let Some(mapped) = ipv4_mapped(v6) {
                if v4_public_ok(mapped) {
                    Ok((IpAddr::V4(mapped), 4))
                } else {
                    Err("private_ip")
                }
            } else if v6_is_global(v6)
                && !v6_in(v6, 0x3fff_0000_0000_0000_0000_0000_0000_0000, 20) // 3fff::/20 documentation
                // audit3 E-3: baseline also excludes ORCHIDv2
                // 2001:20::/28 (is_global exception in the CPython
                // registry, but not a routable query target).
                && !v6_in(v6, 0x2001_0020_0000_0000_0000_0000_0000_0000, 28)
                // Drone Remote ID 2001:30::/28 is the same kind of
                // non-routable identifier space as ORCHIDv2; the
                // old split (exception in v6_is_private, accepted
                // here) sent it to network queries (A12).
                && !v6_in(v6, 0x2001_0030_0000_0000_0000_0000_0000_0000, 28)
                && !v6_is_multicast(v6)
                && !v6_is_reserved(v6)
                && !v6_is_site_local(v6)
            {
                Ok((ip, 6))
            } else {
                Err("private_ip")
            }
        }
        IpAddr::V4(v4) => {
            if v4_public_ok(v4) {
                Ok((ip, 4))
            } else {
                Err("private_ip")
            }
        }
    }
}

/// `_is_public_unicast` (L10462): stricter than parse_any_ip — NAT64
/// 64:ff9b::/96 unwraps and rechecks the embedded IPv4 (public embedded
/// passes), while local-NAT64/6to4/Teredo/translation/doc prefixes are
/// rejected outright.
pub fn is_public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4_in(v4, [192, 88, 99, 0], 24)
                && !v4_is_multicast(v4)
                && v4_is_global(v4)
                && !v4_is_reserved(v4)
                && !v4_in(v4, [198, 18, 0, 0], 15)
                && !(v4_in(v4, [192, 0, 0, 0], 24)
                    && v4 != Ipv4Addr::new(192, 0, 0, 9)
                    && v4 != Ipv4Addr::new(192, 0, 0, 10))
        }
        IpAddr::V6(v6) => {
            if v6_is_multicast(v6) || v6_is_site_local(v6) {
                return false;
            }
            if let Some(mapped) = ipv4_mapped(v6) {
                return is_public_unicast(IpAddr::V4(mapped));
            }
            if v6_in(v6, 0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96) {
                return is_public_unicast(IpAddr::V4(Ipv4Addr::from(u128::from(v6) as u32)));
            }
            const REJECT: &[(u128, u32)] = &[
                (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48), // 64:ff9b:1::/48
                (0x2002_0000_0000_0000_0000_0000_0000_0000, 16), // 2002::/16
                (0x2001_0000_0000_0000_0000_0000_0000_0000, 32), // 2001::/32
                (0x0000_0000_0000_0000_ffff_0000_0000_0000, 96), // ::ffff:0:0:0/96 translated (M22: was 16 bits short = mapped base, already handled above)
                (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20), // 3fff::/20
                (0x2001_0020_0000_0000_0000_0000_0000_0000, 28), // 2001:20::/28 ORCHIDv2 (audit3 E-3)
                (0x2001_0030_0000_0000_0000_0000_0000_0000, 28), // 2001:30::/28 Drone Remote ID (A12)
            ];
            if REJECT.iter().any(|(b, p)| v6_in(v6, *b, *p)) {
                return false;
            }
            v6_is_global(v6) && !v6_is_reserved(v6)
        }
    }
}
