// SPDX-License-Identifier: GPL-2.0-or-later

//! The ways an input is damaged. They know lines, numbers, lengths and JSON, so
//! that much of the input gets past the first check of a parser.

use super::{Parts, Rng};
use std::ops::Range;

/// No part grows beyond it, so that time and memory can have a limit.
const LONGEST: usize = 64 << 10;

const NUMBERS: [&str; 26] = [
    "0",
    "-0",
    "1",
    "-1",
    "+1",
    "127",
    "128",
    "255",
    "256",
    "4095",
    "4096",
    "32767",
    "65535",
    "65536",
    "2147483647",
    "2147483648",
    "-2147483648",
    "4294967295",
    "4294967296",
    "9007199254740993",
    "9223372036854775807",
    "9223372036854775808",
    "-9223372036854775808",
    "18446744073709551616",
    "1e999",
    "0.5",
];
const VALUES: [&str; 16] = [
    "null",
    "true",
    "false",
    "\"\"",
    "[]",
    "{}",
    "[null]",
    "[[]]",
    "{\"\":{}}",
    "\"1\"",
    "-1",
    "1.5",
    "1e400",
    "9223372036854775807",
    "\"\\ud800\"",
    "\"\\u0000\"",
];
/// Texts that are easily taken for something else, or cut in the middle.
const ODD: [&[u8]; 24] = [
    b"\0",
    b"\r",
    b"\n",
    b"\r\n",
    b"\t",
    b"\x0b",
    b" ",
    b"\xc2\xa0",
    "\u{2028}".as_bytes(),
    "\u{fffd}".as_bytes(),
    "\u{130}".as_bytes(),
    "\u{df}".as_bytes(),
    "\u{301}".as_bytes(),
    "\u{1f600}".as_bytes(),
    b"\xff",
    b"\xf0\x9f",
    b"\xed\xa0\x80",
    b"%",
    b"%00",
    b"\\",
    b"'",
    b"\"",
    b"=",
    b"..",
];

pub(super) fn mutate(rng: &mut Rng, seeds: &[Parts], words: &[Vec<u8>], sequence: bool) -> Parts {
    let mut input = rng.pick(seeds).cloned().unwrap_or_default();
    for _ in 0..=rng.below(3) {
        if sequence && rng.one_in(2) {
            messages(rng, &mut input, seeds);
        }
        let i = rng.below(input.len());
        let Some(part) = input.get_mut(i) else { continue };
        for _ in 0..=rng.below(4) {
            // The same argument of another seed
            let other = rng.pick(seeds).and_then(|s| s.get(i).or(s.first()));
            damage(rng, part, other.map_or(&[], Vec::as_slice), words);
            part.truncate(LONGEST);
        }
    }
    input
}

fn messages(rng: &mut Rng, all: &mut Parts, seeds: &[Parts]) {
    let (from, to) = (rng.below(all.len()), rng.below(all.len()));
    match rng.below(4) {
        0 if all.len() > 1 => {
            all.remove(from);
        }
        1 if all.len() > 1 => all.swap(from, to),
        2 => {
            let Some(again) = all.get(from).cloned() else { return };
            let times = if rng.one_in(8) { 200 } else { rng.below(3) };
            all.extend(std::iter::repeat_n(again, times.saturating_add(1)));
        }
        _ => {
            if let Some(other) = rng.pick(seeds) {
                all.extend(rng.pick(other).cloned());
            }
        }
    }
}

fn damage(rng: &mut Rng, p: &mut Vec<u8>, other: &[u8], words: &[Vec<u8>]) {
    let at = rng.below(p.len().saturating_add(1));
    let some = range(rng, p.len());
    match rng.below(19) {
        0 => drop(p.drain(some)),
        1 => p.truncate(at),
        2 => {
            let again = part(p, some);
            let most = LONGEST.saturating_sub(p.len()).checked_div(again.len()).unwrap_or(0);
            let times = if rng.one_in(6) { most } else { rng.below(4).min(most) };
            put(p, at..at, &again.repeat(times));
        }
        3 => {
            for _ in 0..=rng.below(4) {
                let i = rng.below(p.len());
                let value = match rng.below(4) {
                    0 => 0,
                    1 => 0xff,
                    2 => p.get(i).map_or(0, |b| b ^ (1 << rng.below(8))),
                    _ => byte(rng),
                };
                if let Some(b) = p.get_mut(i) {
                    *b = value;
                }
            }
        }
        4 => {
            let new: Vec<u8> = (0..=rng.below(16)).map(|_| byte(rng)).collect();
            put(p, at..at, &new);
        }
        5 | 6 => put(p, at..at, rng.pick(words).map_or(&[], Vec::as_slice)),
        7 | 8 => {
            let to = word(rng, p);
            put(p, to, rng.pick(words).map_or(&[], Vec::as_slice));
        }
        9 | 10 => {
            let digits = near(rng, p, |b| b.is_ascii_digit() || matches!(b, b'-' | b'.'));
            put(p, digits, rng.pick(&NUMBERS).map_or(&[], |n| n.as_bytes()));
        }
        11 => put(p, at..at, rng.pick(&ODD).copied().unwrap_or_default()),
        12 => {
            let from = range(rng, other.len());
            put(p, some, other.get(from).unwrap_or_default());
        }
        13 => {
            let line = near(rng, p, |b| b != b'\n');
            let text = part(p, line.clone());
            match rng.below(3) {
                0 => put(p, line, b""),
                1 => put(p, at..at, &[b"\n", text.as_slice(), b"\n"].concat()),
                _ => put(p, line, &[text.as_slice(), b"\n", &text].concat()),
            }
        }
        14 | 15 => {
            if let Some(value) = json(rng, p) {
                let new = rng.pick(&VALUES).copied().unwrap_or_default();
                match rng.below(6) {
                    0 => nest(rng, p, value),
                    1 => put(p, value, ("\"".to_string() + &"x".repeat(rng.below(5000)) + "\"").as_bytes()),
                    _ => put(p, value, new.as_bytes()),
                }
            }
        }
        16 => nest(rng, p, some),
        17 => {
            // A length that is a bit or much too large, in either byte order
            let fitting = [p.len(), p.len().saturating_sub(at), rng.below(300)];
            let n = match rng.pick(&fitting) {
                Some(n) if !rng.one_in(4) => u32::try_from(*n).unwrap_or(u32::MAX),
                _ => u32::MAX >> rng.below(32),
            };
            let n = n.wrapping_add(u32::from(rng.one_in(2)));
            let mut bytes = if rng.one_in(2) { n.to_be_bytes() } else { n.to_le_bytes() }.to_vec();
            if rng.one_in(2) {
                bytes.retain(|b| *b != 0);
                bytes.truncate(2);
            }
            let end = at.saturating_add(bytes.len()).min(p.len());
            put(p, at..end, &bytes);
        }
        _ => {
            let moved = part(p, some.clone());
            put(p, some, b"");
            let at = at.min(p.len());
            put(p, at..at, &moved);
        }
    }
}

/// `[[[[value]]]]`, around the depth a decoder takes and far deeper.
fn nest(rng: &mut Rng, p: &mut Vec<u8>, at: Range<usize>) {
    const KINDS: [(&str, &str); 4] = [("[", "]"), ("{\"a\":", "}"), ("(", ")"), ("{", "}")];
    let (open, close) = rng.pick(&KINDS).copied().unwrap_or_default();
    let depth = [3, 120, 126, 127, 128, 129, 1000, 10_000].get(rng.below(8)).copied().unwrap_or(1);
    let inner = part(p, at.clone());
    let close = if rng.one_in(3) { String::new() } else { close.repeat(depth) };
    put(p, at, &[open.repeat(depth).as_bytes(), &inner, close.as_bytes()].concat());
}

fn byte(rng: &mut Rng) -> u8 {
    u8::try_from(rng.below(256)).unwrap_or(0)
}

/// A short piece mostly, sometimes any.
fn range(rng: &mut Rng, len: usize) -> Range<usize> {
    let from = rng.below(len);
    let rest = len.saturating_sub(from);
    let n = if rng.one_in(3) { rng.below(rest.saturating_add(1)) } else { rng.below(rest.min(16)) };
    from..from.saturating_add(n.saturating_add(1)).min(len)
}

fn part(p: &[u8], at: Range<usize>) -> Vec<u8> {
    p.get(at).unwrap_or_default().to_vec()
}

fn put(p: &mut Vec<u8>, at: Range<usize>, new: &[u8]) {
    if at.start <= at.end && at.end <= p.len() {
        p.splice(at, new.iter().copied());
    }
}

/// The run of such bytes that starts next to a random place.
fn near(rng: &mut Rng, p: &[u8], is: impl Fn(u8) -> bool) -> Range<usize> {
    let from = rng.below(p.len());
    let find = |range: Range<usize>| {
        let skipped = p.get(range.clone())?.iter().position(|b| is(*b))?;
        Some(range.start.saturating_add(skipped))
    };
    let Some(i) = find(from..p.len()).or_else(|| find(0..from)) else { return from..from };
    let (before, after) = p.split_at_checked(i).unwrap_or((p, &[]));
    let back = before.iter().rev().take_while(|b| is(**b)).count();
    let on = after.iter().take_while(|b| is(**b)).count();
    i.saturating_sub(back)..i.saturating_add(on)
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b >= 0x80 || b"_-.:/".contains(&b)
}
fn word(rng: &mut Rng, p: &[u8]) -> Range<usize> {
    near(rng, p, is_word)
}

/// What the seeds are made of: words, and the signs between them.
pub(super) fn words(seeds: &[Parts]) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = Vec::new();
    for p in seeds.iter().flatten() {
        all.extend(
            p.chunk_by(|a, b| is_word(*a) == is_word(*b)).filter(|w| w.len() <= 64).map(<[u8]>::to_vec),
        );
        all.sort_unstable();
        all.dedup();
        if all.len() > 20_000 {
            break;
        }
    }
    all
}

/// The place of a JSON value, also in a text that is not JSON as a whole.
fn json(rng: &mut Rng, p: &[u8]) -> Option<Range<usize>> {
    let from = rng.below(p.len());
    let start = |b: &u8| matches!(b, b'"' | b'{' | b'[' | b'0'..=b'9' | b'-');
    let from = from.saturating_add(p.get(from..)?.iter().position(start)?);
    let rest = p.get(from..)?;
    let first = *rest.first()?;
    let (mut depth, mut text, mut skip) = (0usize, false, false);
    for (i, b) in rest.iter().enumerate() {
        let end = from.saturating_add(i).saturating_add(1);
        match b {
            _ if skip => skip = false,
            b'\\' if text => skip = true,
            b'"' => {
                text = !text;
                if !text && depth == 0 {
                    return Some(from..end);
                }
            }
            _ if text => {}
            b'{' | b'[' => depth = depth.saturating_add(1),
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(from..end);
                }
            }
            b if depth == 0 && !matches!(first, b'"' | b'{' | b'[') && !is_word(*b) => {
                return Some(from..end.saturating_sub(1));
            }
            _ => {}
        }
    }
    None
}
