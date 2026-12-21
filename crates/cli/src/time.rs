//! RFC 3339 timestamps for journal times, without a date-time dependency.

use detent_core::journal::Timestamp;

/// Days since 1970-01-01 → (year, month, day), proleptic Gregorian.
/// Howard Hinnant's `civil_from_days`, for non-negative day counts.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// `2026-12-21T09:30:00Z`.
#[must_use]
pub fn rfc3339(t: Timestamp) -> String {
    let (y, mo, d) = civil_from_days(t.0 / 86_400);
    let s = t.0 % 86_400;
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// `2026-12-21`, for people.
#[must_use]
pub fn day(t: Timestamp) -> String {
    let (y, mo, d) = civil_from_days(t.0 / 86_400);
    format!("{y:04}-{mo:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_instants() {
        assert_eq!(rfc3339(Timestamp(0)), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(Timestamp(951_782_400)), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(Timestamp(1_766_000_000)), "2025-12-17T19:33:20Z");
        assert_eq!(rfc3339(Timestamp(4_107_542_399)), "2100-02-28T23:59:59Z");
        assert_eq!(day(Timestamp(1_798_243_200)), "2026-12-26");
    }

    #[test]
    fn every_day_boundary_round_trips_for_a_few_centuries() {
        // Compare with a naive day-by-day walk.
        let mut y = 1970u64;
        let mut m = 1u64;
        let mut d = 1u64;
        for days in 0..(365 * 250) {
            assert_eq!(civil_from_days(days), (y, m, d), "day {days}");
            let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
            let len = match m {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            d += 1;
            if d > len {
                d = 1;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
        }
    }
}
