//! ASCII endpoint validation. Unicode/IDNA and all DNS/TLS remain in Python.
use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const HOST_CAP: usize = 253;

/// Fixed-size C ABI structures, no borrowed/raw pointers or NUL-termination.
/// Only bounded ASCII endpoint text, a declared length and numeric port cross.
#[repr(C)]
pub struct EndpointInput {
    pub len: u32,
    pub port: u32,
    pub mapped_dotted: u32,
    pub host: [u8; HOST_CAP],
}
#[repr(C)]
pub struct EndpointOutput {
    pub ok: u32,
    pub len: u32,
    pub port: u32,
    pub host: [u8; HOST_CAP],
}

impl EndpointOutput {
    fn rejected() -> Self {
        Self { ok: 0, len: 0, port: 0, host: [0; HOST_CAP] }
    }
}

// Leftmost longest zero run, minimum length two; hex form for IPv4-mapped
// addresses matches older Python ipaddress; newer patch versions choose dotted
// style via the explicit compatibility flag.
fn canonical_v6(ip: Ipv6Addr) -> String {
    let parts = ip.segments();
    let (mut best_start, mut best_len) = (0, 0);
    let mut i = 0;
    while i < parts.len() {
        let start = i;
        while i < parts.len() && parts[i] == 0 { i += 1; }
        if i - start > best_len {
            best_start = start;
            best_len = i - start;
        }
        if i == start { i += 1; }
    }
    let mut res = String::new();
    let mut i = 0;
    while i < 8 {
        if i == best_start && best_len >= 2 {
            res.push_str("::");
            i += best_len;
        } else {
            if !res.is_empty() && !res.ends_with(':') { res.push(':'); }
            let _ = write!(res, "{:x}", parts[i]);
            i += 1;
        }
    }
    res
}

fn valid_scope(scope: &str) -> bool {
    (1..=32).contains(&scope.len())
        && scope.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn numeric_label(label: &str) -> bool {
    label.bytes().all(|b| b.is_ascii_digit())
        || label.strip_prefix("0x").is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Returns canonical ASCII hostname or literal IP, including a preserved zone
/// only on IPv6. No resolver, IDNA conversion or certificate identity checks.
pub fn normalize_ascii(raw: &[u8], port: u32, mapped_dotted: bool) -> Option<String> {
    if raw.is_empty() || raw.len() > HOST_CAP || !(1..=65535).contains(&port)
        || raw.iter().any(|b| !b.is_ascii() || b.is_ascii_control()) {
        return None;
    }
    let host = std::str::from_utf8(raw).ok()?.trim_matches(' ');
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() { return None; }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip.to_string());
    }
    let (addr, scope) = match host.split_once('%') {
        Some((addr, scope)) if valid_scope(scope) => (addr, Some(scope)),
        Some(_) => return None,
        None => (host, None),
    };
    if let Ok(ip) = addr.parse::<Ipv6Addr>() {
        let mut canonical = if mapped_dotted {
            match ip.to_ipv4_mapped() {
                Some(v4) => format!("::ffff:{v4}"),
                None => canonical_v6(ip),
            }
        } else {
            canonical_v6(ip)
        };
        if let Some(scope) = scope {
            canonical.push('%');
            canonical.push_str(scope);
        }
        return Some(canonical);
    }
    if host.contains(':') || scope.is_some() {
        return None;
    }
    let canonical = host.to_ascii_lowercase();
    let labels = canonical.split('.');
    if !labels.clone().all(|label| {
        let bytes = label.as_bytes();
        (1..=63).contains(&bytes.len())
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len()-1].is_ascii_alphanumeric()
            && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    }) || labels.clone().all(numeric_label) {
        return None;
    }
    Some(canonical)
}

#[no_mangle]
pub extern "C" fn cw_normalize_ascii(input: EndpointInput) -> EndpointOutput {
    // Invalid declared lengths refuse before slicing the fixed array.
    let Some(raw) = input.host.get(..input.len as usize) else {
        return EndpointOutput::rejected();
    };
    if input.mapped_dotted > 1 { return EndpointOutput::rejected(); }
    let Some(canonical) = normalize_ascii(raw, input.port, input.mapped_dotted == 1) else {
        return EndpointOutput::rejected();
    };
    let mut result = EndpointOutput::rejected();
    let Some(dest) = result.host.get_mut(..canonical.len()) else {
        return result;
    };
    dest.copy_from_slice(canonical.as_bytes());
    result.ok = 1;
    result.len = canonical.len() as u32;
    result.port = input.port;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_literals_and_dns() {
        for (raw, expected) in [
            (" Example.TEST. ", "example.test"), ("::", "::"),
            ("::ffff:192.0.2.4", "::ffff:c000:204"),
            ("2001:0:0:1:0:0:1:1", "2001::1:0:0:1:1"),
            ("fe80:0:0:0:0:0:0:1%If_1", "fe80::1%If_1"),
            ("1.example.test", "1.example.test"),
        ] {
            assert_eq!(normalize_ascii(raw.as_bytes(), 443, false).as_deref(), Some(expected));
        }
    }
    #[test]
    fn mapped_spelling_follows_explicit_python_compatibility() {
        for (raw, hex, dotted) in [
            ("::ffff:192.0.2.4", "::ffff:c000:204", "::ffff:192.0.2.4"),
            ("::ffff:c000:204%If_1", "::ffff:c000:204%If_1", "::ffff:192.0.2.4%If_1"),
            ("::192.0.2.4", "::c000:204", "::c000:204"),
        ] {
            assert_eq!(normalize_ascii(raw.as_bytes(), 443, false).as_deref(), Some(hex));
            assert_eq!(normalize_ascii(raw.as_bytes(), 443, true).as_deref(), Some(dotted));
        }
    }
    #[test]
    fn rejects_controls_aliases_and_bad_abi_length() {
        for raw in ["127.1", "001.0.0.1", "0x7f000001", "4..test", "https://a.test",
                    "a.test\t", "a\0b", "::1%a%b", "::1%a/b", "пример.рф"] {
            assert_eq!(normalize_ascii(raw.as_bytes(), 443, false), None);
        }
        assert_eq!(normalize_ascii(b"example.test", 65536, false), None);
        assert_eq!(cw_normalize_ascii(EndpointInput{len: u32::MAX, port:443, mapped_dotted:0, host:[0; HOST_CAP]}).ok,0);
    }
}
