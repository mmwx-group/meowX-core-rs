// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/encode_values.cc at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::asn1;

fn write_four_digit(mut value: u16, out: &mut [u8]) -> bool {
    if value >= 10000 {
        return false;
    }
    out[3] = b'0' + (value % 10) as u8;
    value /= 10;
    out[2] = b'0' + (value % 10) as u8;
    value /= 10;
    out[1] = b'0' + (value % 10) as u8;
    value /= 10;
    out[0] = b'0' + value as u8;
    true
}

fn write_two_digit(value: u8, out: &mut [u8]) -> bool {
    if value >= 100 {
        return false;
    }
    out[0] = b'0' + value / 10;
    out[1] = b'0' + value % 10;
    true
}

pub fn encode_posix_time_as_generalized_time(posix_time: i64, generalized_time: &mut GeneralizedTime) -> bool {
    let mut tmp_tm = asn1::TM::default();
    if !asn1::posix_to_tm(posix_time, &mut tmp_tm) {
        return false;
    }
    generalized_time.year = (tmp_tm.year + 1900) as u16;
    generalized_time.month = (tmp_tm.mon + 1) as u8;
    generalized_time.day = tmp_tm.mday as u8;
    generalized_time.hours = tmp_tm.hour as u8;
    generalized_time.minutes = tmp_tm.min as u8;
    generalized_time.seconds = tmp_tm.sec as u8;
    true
}

pub fn generalized_time_to_posix_time(generalized: &GeneralizedTime, result: &mut i64) -> bool {
    let mut tmp_tm = asn1::TM::default();
    tmp_tm.year = i32::from(generalized.year) - 1900;
    tmp_tm.mon = i32::from(generalized.month) - 1;
    tmp_tm.mday = i32::from(generalized.day);
    tmp_tm.hour = i32::from(generalized.hours);
    tmp_tm.min = i32::from(generalized.minutes);
    tmp_tm.sec = i32::from(generalized.seconds);
    if tmp_tm.sec == 60 {
        tmp_tm.sec = 59;
    }
    asn1::tm_to_posix(&tmp_tm, result)
}

pub fn encode_generalized_time(t: &GeneralizedTime, out: &mut [u8; 15]) -> bool {
    if !write_four_digit(t.year, &mut out[..])
        || !write_two_digit(t.month, &mut out[4..])
        || !write_two_digit(t.day, &mut out[6..])
        || !write_two_digit(t.hours, &mut out[8..])
        || !write_two_digit(t.minutes, &mut out[10..])
        || !write_two_digit(t.seconds, &mut out[12..])
    {
        return false;
    }
    out[14] = b'Z';
    true
}

pub fn encode_utc_time(t: &GeneralizedTime, out: &mut [u8; 13]) -> bool {
    if !t.in_utc_time_range() {
        return false;
    }
    let mut year = t.year - 1900;
    if year >= 100 {
        year -= 100;
    }
    if !write_two_digit(year as u8, &mut out[..])
        || !write_two_digit(t.month, &mut out[2..])
        || !write_two_digit(t.day, &mut out[4..])
        || !write_two_digit(t.hours, &mut out[6..])
        || !write_two_digit(t.minutes, &mut out[8..])
        || !write_two_digit(t.seconds, &mut out[10..])
    {
        return false;
    }
    out[12] = b'Z';
    true
}
