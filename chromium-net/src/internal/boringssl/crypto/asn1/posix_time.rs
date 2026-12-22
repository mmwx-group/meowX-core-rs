// Copyright 2022 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/asn1/posix_time.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package asn1 converts between certificate dates and POSIX time.

const SECONDS_PER_HOUR: i64 = 3600;
const SECONDS_PER_DAY: i64 = 24 * SECONDS_PER_HOUR;
pub(super) const MIN_POSIX_TIME: i64 = -62167219200;
pub(super) const MAX_POSIX_TIME: i64 = 253402300799;

/// TM uses the struct tm convention. `year` is relative to 1900 and January is zero.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct TM {
    pub year: i32,
    pub mon: i32,
    pub mday: i32,
    pub hour: i32,
    pub min: i32,
    pub sec: i32,
}

fn is_valid_date(year: i64, month: i64, day: i64) -> bool {
    if day < 1 || month < 1 || year < 0 || year > 9999 {
        return false;
    }
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => day > 0 && day <= 31,
        4 | 6 | 9 | 11 => day > 0 && day <= 30,
        2 => {
            if year % 4 == 0 && year % 100 != 0 || year % 400 == 0 {
                day > 0 && day <= 29
            } else {
                day > 0 && day <= 28
            }
        }
        _ => false,
    }
}

fn is_valid_time(hours: i64, minutes: i64, seconds: i64) -> bool {
    if hours < 0 || minutes < 0 || seconds < 0 || hours > 23 || minutes > 59 || seconds > 59 {
        return false;
    }
    true
}

fn is_valid_posix_time(t: i64) -> bool {
    MIN_POSIX_TIME <= t && t <= MAX_POSIX_TIME
}

fn posix_time_from_utc(
    mut year: i64,
    month: i64,
    day: i64,
    hours: i64,
    minutes: i64,
    seconds: i64,
    out: &mut i64,
) -> bool {
    if !is_valid_date(year, month, day) || !is_valid_time(hours, minutes, seconds) {
        return false;
    }
    if month <= 2 {
        year -= 1; // Begin on March 1 so the leap day is at the end of the year.
    }
    let mut era = year / 400;
    if year < 0 {
        era = (year - 399) / 400;
    }
    let year_of_era = year - era * 400;
    let mut m = month - 3;
    if month <= 2 {
        m = month + 9;
    }
    let day_of_year = (153 * m + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let posix_days = era * 146097 + day_of_era - 719468;
    *out = posix_days * SECONDS_PER_DAY + hours * SECONDS_PER_HOUR + minutes * 60 + seconds;
    true
}

fn utc_from_posix_time(t: i64, out: &mut TM) -> bool {
    if !is_valid_posix_time(t) {
        return false;
    }
    let mut days = t / SECONDS_PER_DAY;
    let mut leftover_seconds = t % SECONDS_PER_DAY;
    if leftover_seconds < 0 {
        days -= 1;
        leftover_seconds += SECONDS_PER_DAY;
    }
    days += 719468; // Shift the epoch to March 1 of year zero.
    let mut era = days / 146097;
    if days <= 0 {
        era = (days - 146096) / 146097;
    }
    let day_of_era = days - era * 146097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    out.year = (year_of_era + era * 400) as i32;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_of_year = (5 * day_of_year + 2) / 153;
    if month_of_year < 10 {
        out.mon = (month_of_year + 3) as i32;
    } else {
        out.mon = (month_of_year - 9) as i32;
    }
    if out.mon <= 2 {
        out.year += 1;
    }
    out.mday = (day_of_year - (153 * month_of_year + 2) / 5 + 1) as i32;
    out.hour = (leftover_seconds / SECONDS_PER_HOUR) as i32;
    leftover_seconds %= SECONDS_PER_HOUR;
    out.min = (leftover_seconds / 60) as i32;
    out.sec = (leftover_seconds % 60) as i32;
    true
}

pub fn tm_to_posix(tm: &TM, out: &mut i64) -> bool {
    posix_time_from_utc(
        i64::from(tm.year) + 1900,
        i64::from(tm.mon) + 1,
        i64::from(tm.mday),
        i64::from(tm.hour),
        i64::from(tm.min),
        i64::from(tm.sec),
        out,
    )
}

pub fn posix_to_tm(t: i64, out: &mut TM) -> bool {
    let mut tmp = TM::default();
    if !utc_from_posix_time(t, &mut tmp) {
        return false;
    }
    tmp.year -= 1900;
    tmp.mon -= 1;
    *out = tmp;
    true
}

/// OPENSSL_timegm has separate time_t widths. Both forms convert to
/// i64 first, then assign the caller's result only after validation.
pub fn time_gm(tm: &TM, out: &mut i64) -> bool {
    let mut posix_time = 0i64;
    if !tm_to_posix(tm, &mut posix_time) {
        return false;
    }
    *out = posix_time;
    true
}

pub fn time_gm32(tm: &TM, out: &mut i32) -> bool {
    let mut posix_time = 0i64;
    if !tm_to_posix(tm, &mut posix_time) {
        return false;
    }
    if posix_time > i64::from(i32::MAX) || posix_time < i64::from(i32::MIN) {
        return false;
    }
    *out = posix_time as i32;
    true
}

pub fn gm_time(t: i64, out: &mut TM) -> Option<&mut TM> {
    let posix_time = t;
    if !posix_to_tm(posix_time, out) {
        return None;
    }
    Some(out)
}

pub fn gm_time_adj(tm: &mut TM, offset_day: i32, offset_sec: i64) -> bool {
    let mut posix_time = 0i64;
    if !tm_to_posix(tm, &mut posix_time) {
        return false;
    }
    posix_time += i64::from(offset_day) * SECONDS_PER_DAY;
    if posix_time > 0 && offset_sec > i64::MAX - posix_time {
        return false;
    }
    if posix_time < 0 && offset_sec < i64::MIN - posix_time {
        return false;
    }
    posix_time += offset_sec;
    posix_to_tm(posix_time, tm)
}

pub fn gm_time_diff(out_days: &mut i32, out_secs: &mut i32, from: &TM, to: &TM) -> bool {
    let mut time_to = 0i64;
    let mut time_from = 0i64;
    if !tm_to_posix(to, &mut time_to) || !tm_to_posix(from, &mut time_from) {
        return false;
    }
    let mut time_diff = time_to - time_from;
    let day_diff = time_diff / SECONDS_PER_DAY;
    time_diff %= SECONDS_PER_DAY;
    *out_secs = time_diff as i32;
    *out_days = day_diff as i32;
    true
}
