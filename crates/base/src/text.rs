// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{BTreeMap, HashMap};
use std::fmt::{Display, Write};

/// The text in double quotes, with what is not printable escaped.
pub fn quote(s: impl AsRef<[u8]>) -> String {
    let mut out = String::from("\"");
    for chunk in s.as_ref().utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x07' => out.push_str("\\a"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\x0b' => out.push_str("\\v"),
                ' '..='~' => out.push(c),
                _ if (c as u32) < 0x80 => _ = write!(out, "\\x{:02x}", c as u32),
                _ if c.escape_debug().len() == 1 => out.push(c),
                _ if (c as u32) < 0x10000 => _ = write!(out, "\\u{:04x}", c as u32),
                _ => _ = write!(out, "\\U{:08x}", c as u32),
            }
        }
        for b in chunk.invalid() {
            _ = write!(out, "\\x{b:02x}");
        }
    }
    out.push('"');
    out
}

/// `[a b c]`.
pub fn list<T: Display>(items: impl IntoIterator<Item = T>) -> String {
    let items: Vec<String> = items.into_iter().map(|i| i.to_string()).collect();
    format!("[{}]", items.join(" "))
}

/// `["a" "b"]`.
pub fn quoted_list<T: AsRef<[u8]>>(items: impl IntoIterator<Item = T>) -> String {
    list(items.into_iter().map(quote))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len().saturating_mul(2)), |mut s, b| {
        _ = write!(s, "{b:02x}");
        s
    })
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs.iter().copied().map(hex_byte).collect()
}

/// Two hex digits, and nothing but digits: `from_str_radix` would take "+1".
pub(crate) fn hex_byte(pair: [u8; 2]) -> Option<u8> {
    let [hi, lo] = pair.map(|c| char::from(c).to_digit(16));
    u8::try_from((hi? << 4) | lo?).ok()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, with padding.
pub fn base64(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3).saturating_mul(4));
    for c in b.chunks(3) {
        let byte = |i: usize| c.get(i).copied().map_or(0, u32::from);
        let n = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            let six = ((n >> shift) & 63) as usize;
            s.push(if i > c.len() { '=' } else { B64.get(six).copied().map_or('=', char::from) });
        }
    }
    s
}

/// The way back. Line ends are skipped, anything else out of place is None.
pub fn unbase64(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !matches!(b, b'\r' | b'\n')).collect();
    let (groups, rest) = clean.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(groups.len().saturating_mul(3));
    let mut padded = false;
    for g in groups {
        let pad = g.iter().rev().take_while(|b| **b == b'=').count();
        if padded || pad > 2 {
            return None;
        }
        padded = pad > 0;
        let mut n = 0u32;
        for (i, b) in g.iter().enumerate() {
            // A '=' before the end is not in the table.
            let end = i >= 4usize.saturating_sub(pad);
            let six = if end { 0 } else { B64.iter().position(|x| x == b)? };
            n = (n << 6) | u32::try_from(six).ok()?;
        }
        out.extend(n.to_be_bytes().into_iter().skip(1).take(3usize.saturating_sub(pad)));
    }
    Some(out)
}

/// A missing key reads as "".
pub trait StrMap {
    fn s(&self, key: &str) -> &str;
}
impl StrMap for BTreeMap<String, String> {
    fn s(&self, key: &str) -> &str {
        self.get(key).map_or("", String::as_str)
    }
}
impl<H: std::hash::BuildHasher> StrMap for HashMap<String, String, H> {
    fn s(&self, key: &str) -> &str {
        self.get(key).map_or("", String::as_str)
    }
}

/// The parts before and after `sep`, and whether it is there.
pub fn cut<'a>(s: &'a str, sep: &str) -> (&'a str, &'a str, bool) {
    match s.split_once(sep) {
        Some((a, b)) => (a, b, true),
        None => (s, "", false),
    }
}

/// A number out of a text: what is no number is 0, and what does not fit is the
/// largest or smallest number. It takes a sign and nothing else around the digits.
pub fn atoi(s: &str) -> i64 {
    use std::num::IntErrorKind::{NegOverflow, PosOverflow};
    s.parse().unwrap_or_else(|e: std::num::ParseIntError| match e.kind() {
        PosOverflow => i64::MAX,
        NegOverflow => i64::MIN,
        _ => 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_and_lists() {
        assert_eq!(quote("a\"b\\\n\x01é\u{ad}\u{1F600}"), "\"a\\\"b\\\\\\n\\x01é\\u00ad\u{1F600}\"");
        assert_eq!(quote(b"ok\xff"), "\"ok\\xff\"");
        assert_eq!(quoted_list(["a", "b"]), "[\"a\" \"b\"]");
        assert_eq!(list([1, 2]), "[1 2]");
        assert_eq!(list(Vec::<i32>::new()), "[]");
    }

    #[test]
    fn base64_text() {
        for (b, s) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("\u{ff}\0", "w78A"),
        ] {
            assert_eq!(base64(b.as_bytes()), s);
            assert_eq!(unbase64(s).as_deref(), Some(b.as_bytes()));
        }
        assert_eq!(unbase64("Zm9v\r\nYg==\n").as_deref(), Some(&b"foob"[..]));
        for bad in ["Z", "Zg", "Zg=", "Z===", "====", "Zg==Zg==", "Zm9 ", "Zm9-"] {
            assert_eq!(unbase64(bad), None, "{bad}");
        }
    }

    #[test]
    fn small_things() {
        assert_eq!(unhex(&hex(&[0, 255, 16])), Some(vec![0, 255, 16]));
        assert_eq!((unhex("0"), unhex("0g"), unhex("+1")), (None, None, None));
        assert_eq!(cut("a=b=c", "="), ("a", "b=c", true));
        assert_eq!((atoi("12"), atoi("-3"), atoi("x"), atoi(" 1")), (12, -3, 0, 0));
        assert_eq!(
            (atoi("99999999999999999999"), atoi("-99999999999999999999"), atoi("+7")),
            (i64::MAX, i64::MIN, 7)
        );
    }
}
