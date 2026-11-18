//! Duration and timestamp text, kept small so no date crate is needed.
//!
//! Durations are written as one or more `<number><unit>` parts, e.g. `24h`,
//! `1h30m` or `2d 12h`, or a bare `0`. Units: `s`, `m`, `h` (also `hr`), `d`,
//! `w`, and their long forms (`sec`, `min`, `hour`, `day`, `week`, with or
//! without a plural `s`). Fractions, sub-second units, months and years are
//! rejected rather than guessed.

use std::fmt::{self, Write as _};
use std::time::Duration;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const WEEK: u64 = 7 * DAY;

/// A duration string that could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurationError(String);

impl fmt::Display for DurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DurationError {}

fn unit_seconds(unit: &str) -> Option<u64> {
    Some(match unit {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => MINUTE,
        "h" | "hr" | "hrs" | "hour" | "hours" => HOUR,
        "d" | "day" | "days" => DAY,
        "w" | "week" | "weeks" => WEEK,
        _ => return None,
    })
}

/// Parses a duration such as `24h`, `1h30m` or `2 days`.
///
/// # Errors
/// Empty input, a missing number or unit, an unknown unit, or an overflow.
pub fn parse_duration(text: &str) -> Result<Duration, DurationError> {
    let err = |why: &str| DurationError(format!("invalid duration {text:?}: {why}"));
    let mut rest = text.trim();
    if rest.is_empty() {
        return Err(err("empty"));
    }
    if rest == "0" {
        return Ok(Duration::ZERO);
    }
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits == 0 {
            return Err(err("expected a number"));
        }
        let number: u64 = rest[..digits]
            .parse()
            .map_err(|_| err("number too large"))?;
        rest = rest[digits..].trim_start();
        let letters = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        if letters == 0 {
            return Err(err("expected a unit such as s, m, h, d or w"));
        }
        let unit = unit_seconds(&rest[..letters])
            .ok_or_else(|| err(&format!("unknown unit {:?}", &rest[..letters])))?;
        total = number
            .checked_mul(unit)
            .and_then(|part| total.checked_add(part))
            .ok_or_else(|| err("too large"))?;
        rest = rest[letters..].trim_start();
    }
    Ok(Duration::from_secs(total))
}

/// Formats whole seconds of `value` compactly, e.g. `1d`, `1h30m`, `0s`.
/// [`parse_duration`] reads the result back to the same whole seconds.
pub fn format_duration(value: Duration) -> String {
    let mut left = value.as_secs();
    if left == 0 {
        return "0s".to_owned();
    }
    let mut out = String::new();
    for (size, unit) in [
        (WEEK, "w"),
        (DAY, "d"),
        (HOUR, "h"),
        (MINUTE, "m"),
        (1, "s"),
    ] {
        let count = left / size;
        if count > 0 {
            let _ = write!(out, "{count}{unit}");
            left %= size;
        }
    }
    out
}

/// Formats Unix seconds as UTC RFC 3339, e.g. `2026-11-18T09:05:00Z`.
/// Years outside 0000–9999 (only from corrupt data) still print, just not
/// as valid RFC 3339.
pub fn format_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day).
/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    // `day` is 1..=31 and `month` 1..=12, so both fit.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_combined_units() {
        let cases = [
            ("0", 0),
            ("0s", 0),
            ("30s", 30),
            ("30m", 30 * MINUTE),
            ("24h", DAY),
            ("1h30m", HOUR + 30 * MINUTE),
            ("2d 12h", 2 * DAY + 12 * HOUR),
            ("1 week", WEEK),
            ("3days", 3 * DAY),
            ("  45 min ", 45 * MINUTE),
        ];
        for (text, secs) in cases {
            assert_eq!(
                parse_duration(text),
                Ok(Duration::from_secs(secs)),
                "{text}"
            );
        }
    }

    #[test]
    fn rejects_bad_durations() {
        for text in [
            "",
            "  ",
            "h",
            "24",
            "24x",
            "1.5h",
            "1y",
            "1month",
            "500ms",
            "00",
            "-1h",
            "1h-",
            "18446744073709551616s",
            "99999999999999999w",
        ] {
            assert!(parse_duration(text).is_err(), "{text:?} should fail");
        }
    }

    #[test]
    fn format_round_trips() {
        for secs in [
            0,
            1,
            59,
            60,
            3599,
            3600,
            DAY,
            DAY + 1,
            WEEK + DAY + HOUR + MINUTE + 1,
            u64::MAX,
        ] {
            let text = format_duration(Duration::from_secs(secs));
            assert_eq!(
                parse_duration(&text),
                Ok(Duration::from_secs(secs)),
                "{text}"
            );
        }
        assert_eq!(format_duration(Duration::from_secs(DAY)), "1d");
        assert_eq!(format_duration(Duration::from_secs(5400)), "1h30m");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1s");
    }

    #[test]
    fn formats_utc_timestamps() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_utc(1_798_542_245), "2026-12-29T11:04:05Z");
        assert_eq!(format_utc(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(format_utc(-1), "1969-12-31T23:59:59Z");
        assert_eq!(format_utc(253_402_300_800), "10000-01-01T00:00:00Z");
        // Corrupt journal values must print, not panic.
        assert!(format_utc(i64::MIN).ends_with('Z'));
        assert!(format_utc(i64::MAX).ends_with('Z'));
    }
}
