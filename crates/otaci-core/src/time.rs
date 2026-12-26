use alloc::string::String;

use crate::Error;

/// Parse an RFC 3339 timestamp into UTC Unix seconds (`no_std`, zero dependencies).
pub fn parse_rfc3339_unix(input: &str) -> Result<i64, Error> {
    let err = || Error::InvalidTimestamp(String::from(input));
    let b = input.as_bytes();
    // Minimum length: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
    if b.len() < 20 {
        return Err(err());
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(err());
    }

    let year = parse_u32(&b[0..4]).ok_or_else(err)? as i64;
    let month = parse_u32(&b[5..7]).ok_or_else(err)?;
    let day = parse_u32(&b[8..10]).ok_or_else(err)?;
    let hour = parse_u32(&b[11..13]).ok_or_else(err)?;
    let minute = parse_u32(&b[14..16]).ok_or_else(err)?;
    let second = parse_u32(&b[17..19]).ok_or_else(err)?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(err());
    }

    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return Err(err());
        }
    }

    let offset_secs: i64 = match b.get(idx) {
        Some(b'Z' | b'z') if idx + 1 == b.len() => 0,
        Some(sign @ (b'+' | b'-')) if idx + 6 == b.len() && b[idx + 3] == b':' => {
            let off_h = parse_u32(&b[idx + 1..idx + 3]).ok_or_else(err)?;
            let off_m = parse_u32(&b[idx + 4..idx + 6]).ok_or_else(err)?;
            if off_h > 23 || off_m > 59 {
                return Err(err());
            }
            let total = (off_h as i64) * 3600 + (off_m as i64) * 60;
            if *sign == b'+' { total } else { -total }
        }
        _ => return Err(err()),
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + (second as i64);
    Ok(secs - offset_secs)
}

fn parse_u32(bytes: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &c in bytes {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (c - b'0') as u32;
    }
    Some(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
