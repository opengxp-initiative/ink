//! RFC 3339 UTC instants as the format writes them (`2026-11-03T14:22:07Z`, optional fraction up to 9 digits), read
//! into Unix milliseconds. Anything else (offsets, lower-case `z`, no such day) is refused.

/// Unix milliseconds of an Ink timestamp, or `None` when the text is not one.
pub fn parse_utc(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if *b.last()? != b'Z' {
        return None;
    }
    let year = digits(&b[0..4])?;
    let month = digits(&b[5..7])?;
    let day = digits(&b[8..10])?;
    let hour = digits(&b[11..13])?;
    let minute = digits(&b[14..16])?;
    let second = digits(&b[17..19])?;
    let millis = fraction_millis(&b[19..b.len() - 1])?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000 + millis)
}

/// `.fff…` (1 to 9 digits) or nothing; truncated to milliseconds.
fn fraction_millis(b: &[u8]) -> Option<i64> {
    if b.is_empty() {
        return Some(0);
    }
    if b[0] != b'.' || b.len() < 2 || b.len() > 10 {
        return None;
    }
    let mut millis = 0;
    for (i, d) in b[1..].iter().enumerate() {
        if !d.is_ascii_digit() {
            return None;
        }
        if i < 3 {
            millis = millis * 10 + i64::from(d - b'0');
        }
    }
    for _ in b.len() - 1..3 {
        millis *= 10;
    }
    Some(millis)
}

fn digits(b: &[u8]) -> Option<i64> {
    b.iter().try_fold(0i64, |acc, d| d.is_ascii_digit().then(|| acc * 10 + i64::from(d - b'0')))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// RFC 3339 text of Unix milliseconds (seconds precision when the milliseconds are zero).
pub fn format_utc(millis: i64) -> String {
    let full = pin_chain::tsa::format_rfc3339_millis(millis);
    match full.strip_suffix(".000Z") {
        Some(seconds) => format!("{seconds}Z"),
        None => full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @req INK-FR-12
    #[test]
    fn utc_instants_parse_and_format_round_trip() {
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc("2026-11-03T14:22:07Z"), Some(1_793_715_727_000));
        assert_eq!(parse_utc("2026-11-03T14:22:07.5Z"), Some(1_793_715_727_500));
        assert_eq!(parse_utc("2026-11-03T14:22:07.123456789Z"), Some(1_793_715_727_123));
        assert_eq!(parse_utc("2028-02-29T00:00:00Z").map(format_utc).as_deref(), Some("2028-02-29T00:00:00Z"));
        assert_eq!(format_utc(1_793_715_727_500), "2026-11-03T14:22:07.500Z");
        for bad in [
            "2026-11-03T14:22:07",
            "2026-11-03T14:22:07+01:00",
            "2026-11-03 14:22:07Z",
            "2026-02-29T00:00:00Z",
            "2026-11-31T00:00:00Z",
            "2026-11-03T24:00:00Z",
            "2026-11-03T14:22:07.Z",
            "2026-11-03T14:22:07.1234567890Z",
            "2026-11-03t14:22:07z",
        ] {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
    }
}
