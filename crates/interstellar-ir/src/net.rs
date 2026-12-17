//! IPv4 / CIDR parsing and normalization utilities.

/// Parse an IPv4 dotted quad into a `u32`.
pub fn ipv4_to_u32(ip: &str) -> Option<u32> {
    let parts: Vec<&str> = ip.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut acc: u32 = 0;
    for p in parts {
        let octet: u8 = p.parse().ok()?;
        acc = (acc << 8) | (octet as u32);
    }
    Some(acc)
}

/// Convert a dotted IPv4 netmask (e.g. `255.255.255.0`) into a CIDR prefix length (`24`).
/// Returns `None` if `mask` is not a valid contiguous IPv4 netmask.
pub fn mask_to_prefix(mask: &str) -> Option<u8> {
    let v = ipv4_to_u32(mask)?;
    if v == 0 {
        return Some(0);
    }
    let ones = v.leading_ones() as u8;
    let reconstructed = u32::MAX.checked_shl(32 - ones as u32).unwrap_or(0);
    if v == reconstructed {
        Some(ones)
    } else {
        None
    }
}

/// Normalize an IP/mask or IP/prefix into canonical CIDR notation.
///
/// Examples:
/// - `("10.0.0.0", Some("255.255.255.0"))` -> `"10.0.0.0/24"`
/// - `("10.0.0.0/255.255.255.0", None)` -> `"10.0.0.0/24"`
/// - `("10.0.0.1", None)` -> `"10.0.0.1/32"`
/// - `("2001:db8::/32", None)` -> `"2001:db8::/32"`
pub fn normalize_cidr(ip: &str, mask_or_prefix: Option<&str>) -> String {
    let ip = ip.trim();
    if let Some(m) = mask_or_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(prefix) = m.parse::<u8>() {
            if (ip.contains(':') && prefix <= 128) || (!ip.contains(':') && prefix <= 32) {
                let host = ip.split('/').next().unwrap_or(ip).trim();
                return format!("{host}/{prefix}");
            }
        }
        if let Some(prefix) = mask_to_prefix(m) {
            let host = ip.split('/').next().unwrap_or(ip).trim();
            return format!("{host}/{prefix}");
        }
        let host = ip.split('/').next().unwrap_or(ip).trim();
        return format!("{host}/{m}");
    }

    if let Some((addr, suffix)) = ip.split_once('/') {
        let addr = addr.trim();
        let suffix = suffix.trim();
        if let Ok(prefix) = suffix.parse::<u8>() {
            return format!("{addr}/{prefix}");
        }
        if let Some(prefix) = mask_to_prefix(suffix) {
            return format!("{addr}/{prefix}");
        }
        return format!("{addr}/{suffix}");
    }

    if ipv4_to_u32(ip).is_some() {
        format!("{ip}/32")
    } else {
        ip.to_string()
    }
}

/// Convert an IPv4 CIDR (or single IPv4) into an inclusive `(start, end)` `u32` range.
pub fn cidr_to_range(cidr: &str) -> Option<(u32, u32)> {
    let s = cidr.trim();
    if let Some((ip_part, mask_part)) = s.split_once('/') {
        let base = ipv4_to_u32(ip_part)?;
        let prefix = if let Ok(p) = mask_part.trim().parse::<u8>() {
            p
        } else {
            mask_to_prefix(mask_part)?
        };
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let start = base & mask;
        let end = start | !mask;
        Some((start, end))
    } else {
        let ip = ipv4_to_u32(s)?;
        Some((ip, ip))
    }
}

/// Validate whether a string is a well-formed IPv4 or IPv6 CIDR (or host IP).
pub fn is_valid_ip_netmask(s: &str) -> bool {
    let s = s.trim();
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        if let Ok(prefix) = prefix_part.trim().parse::<u8>() {
            if ipv4_to_u32(ip_part).is_some() {
                return prefix <= 32;
            }
            if ip_part.contains(':') {
                return prefix <= 128;
            }
        }
        false
    } else {
        ipv4_to_u32(s).is_some() || s.contains(':')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_masks_to_prefix() {
        assert_eq!(mask_to_prefix("255.255.255.0"), Some(24));
        assert_eq!(mask_to_prefix("255.255.255.255"), Some(32));
        assert_eq!(mask_to_prefix("0.0.0.0"), Some(0));
        assert_eq!(mask_to_prefix("255.255.254.0"), Some(23));
        assert_eq!(mask_to_prefix("255.0.255.0"), None);
    }

    #[test]
    fn normalizes_cidrs() {
        assert_eq!(
            normalize_cidr("10.0.0.0", Some("255.255.255.0")),
            "10.0.0.0/24"
        );
        assert_eq!(normalize_cidr("10.0.0.0/255.255.255.0", None), "10.0.0.0/24");
        assert_eq!(normalize_cidr("10.1.1.10", None), "10.1.1.10/32");
        assert_eq!(normalize_cidr("2001:db8::/32", None), "2001:db8::/32");
    }

    #[test]
    fn computes_cidr_ranges() {
        assert_eq!(
            cidr_to_range("10.0.0.0/24"),
            Some((0x0a00_0000, 0x0a00_00ff))
        );
        assert_eq!(cidr_to_range("0.0.0.0/0"), Some((0, u32::MAX)));
    }
}
