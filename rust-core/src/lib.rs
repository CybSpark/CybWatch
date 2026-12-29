//! CybWatch policy preview: pure decisions over bounded, validated facts.
//!
//! No sockets, clocks, files, certificate parsing, TLS hostname matching, trust
//! validation, DNS, globals, callbacks, allocator ownership or raw pointers.
//! Stage 2 adds bounded ASCII endpoint normalization via fixed C ABI structs.
mod endpoint;
pub use endpoint::{cw_normalize_ascii, normalize_ascii, EndpointInput, EndpointOutput};
const DAY_US: i64 = 86_400_000_000;
const LIMIT_US: i64 = 315_537_897_599_999_999;
const INVALID_CLASS: i64 = i64::MIN;
const INVALID_EVENT: u32 = u32::MAX;

const HEALTHY: u8 = 1;
const WARNING: u8 = 2;
const EXPIRED: u8 = 3;
const NOT_YET_VALID: u8 = 4;
const UNTRUSTED: u8 = 5;
const UNREACHABLE: u8 = 6;
const FIRST: u32 = 1;
const STATUS: u32 = 2;
const CERTIFICATE: u32 = 4;
const ALERT: u32 = 8;
const REMEMBER: u32 = 16;

#[no_mangle]
pub extern "C" fn cw_policy_abi() -> u32 {
    2
}

/// start/end are microseconds relative to the observation time, not Unix time.
/// Returns days * 8 + status, decodable using Euclidean quotient/remainder.
#[no_mangle]
pub extern "C" fn cw_classify(start: i64, end: i64, trusted: u8, warn_days: u16) -> i64 {
    if !(-LIMIT_US..=LIMIT_US).contains(&start)
        || !(-LIMIT_US..=LIMIT_US).contains(&end)
        || trusted > 1
        || !(1..=365).contains(&warn_days)
    {
        return INVALID_CLASS;
    }
    let days = end.div_euclid(DAY_US) + if end.rem_euclid(DAY_US) != 0 { 1 } else { 0 };
    // Expiry and not-yet-valid take priority over trust. A valid date range
    // cannot convert an unverified chain/hostname into a healthy result.
    let status = if end <= 0 {
        EXPIRED
    } else if start > 0 {
        NOT_YET_VALID
    } else if trusted == 0 {
        UNTRUSTED
    } else if days <= i64::from(warn_days) {
        WARNING
    } else {
        HEALTHY
    };
    (days * 8) + i64::from(status)
}

/// Previous status 0 means no previous result; all other status values are 1..6.
/// The two certificate flags describe independently validated observations;
/// equal is permitted only when both fingerprints are available.
/// Output bits describe first/status/change event, alert and last-cert update.
#[no_mangle]
pub extern "C" fn cw_events(
    previous: u8,
    current: u8,
    previous_cert: u8,
    current_cert: u8,
    equal: u8,
) -> u32 {
    if previous > UNREACHABLE
        || !(HEALTHY..=UNREACHABLE).contains(&current)
        || previous_cert > 1
        || current_cert > 1
        || equal > 1
        || (equal == 1 && (previous_cert == 0 || current_cert == 0))
        || (current == UNREACHABLE && current_cert == 1)
    {
        return INVALID_EVENT;
    }
    let mut flags = if previous == 0 {
        FIRST
    } else if previous != current {
        STATUS
    } else {
        0
    };
    if flags != 0 && current != HEALTHY {
        flags |= ALERT;
    }
    if current_cert == 1 {
        flags |= REMEMBER;
        if previous_cert == 1 && equal == 0 {
            flags |= CERTIFICATE;
        }
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unpack(value: i64) -> (i64, u8) {
        (value.div_euclid(8), value.rem_euclid(8) as u8)
    }

    #[test]
    fn exact_boundaries_and_precedence() {
        for (start, end, trust, expected) in [
            (-1, 0, 1, (0, EXPIRED)),
            (1, -1, 0, (0, EXPIRED)),
            (-1, -DAY_US - 1, 0, (-1, EXPIRED)),
            (-1, DAY_US * 30 + 1, 1, (31, HEALTHY)),
            (-1, DAY_US * 30, 1, (30, WARNING)),
            (1, DAY_US * 30, 0, (30, NOT_YET_VALID)),
            (-1, DAY_US * 30, 0, (30, UNTRUSTED)),
            (-1, 1, 1, (1, WARNING)),
        ] {
            assert_eq!(unpack(cw_classify(start, end, trust, 30)), expected);
        }
        assert_eq!(cw_classify(i64::MAX, 1, 1, 30), INVALID_CLASS);
        assert_eq!(cw_classify(0, 1, 2, 30), INVALID_CLASS);
        assert_eq!(cw_classify(0, 1, 1, 0), INVALID_CLASS);
    }

    #[test]
    fn events_are_independent_of_certificate_trust() {
        assert_eq!(cw_events(0, HEALTHY, 0, 1, 0), FIRST | REMEMBER);
        assert_eq!(cw_events(HEALTHY, UNREACHABLE, 1, 0, 0), STATUS | ALERT);
        assert_eq!(cw_events(UNREACHABLE, HEALTHY, 1, 1, 1), STATUS | REMEMBER);
        assert_eq!(
            cw_events(UNREACHABLE, UNTRUSTED, 1, 1, 0),
            STATUS | ALERT | CERTIFICATE | REMEMBER
        );
        assert_eq!(cw_events(UNTRUSTED, UNTRUSTED, 1, 1, 0), CERTIFICATE | REMEMBER);
        assert_eq!(cw_events(UNTRUSTED, UNTRUSTED, 1, 1, 1), REMEMBER);
        assert_eq!(cw_events(0, 0, 0, 0, 0), INVALID_EVENT);
        assert_eq!(cw_events(0, UNREACHABLE, 0, 1, 0), INVALID_EVENT);
        assert_eq!(cw_events(0, HEALTHY, 0, 1, 1), INVALID_EVENT);
    }
}
