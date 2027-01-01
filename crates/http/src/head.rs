// SPDX-License-Identifier: GPL-2.0-or-later

//! The lines before a body.

use base::quote;

pub(crate) type Header = (String, Vec<u8>);

/// The length of the lines up to the empty one. None: more to come.
pub(crate) fn len(b: &[u8]) -> Option<usize> {
    let mut at = 0usize;
    for line in b.split_inclusive(|b| *b == b'\n') {
        at = at.saturating_add(line.len());
        if line == b"\n" || line == b"\r\n" {
            return Some(at);
        }
    }
    None
}

/// The first line and the headers, their names in small letters. A name may
/// have spaces here.
pub(crate) fn split(head: &[u8]) -> (&[u8], Result<Vec<Header>, String>) {
    let mut lines = head.split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines.next().unwrap_or_default();
    (first, headers(lines.take_while(|l| !l.is_empty())))
}

fn headers<'a>(lines: impl Iterator<Item = &'a [u8]>) -> Result<Vec<Header>, String> {
    let mut all: Vec<Header> = Vec::new();
    for l in lines {
        if let [b' ' | b'\t', ..] = l {
            // A long header goes on in the next line
            let Some((_, v)) = all.last_mut() else {
                return Err(format!("malformed MIME header initial line: {}", quote(l)));
            };
            if !v.is_empty() {
                v.push(b' ');
            }
            v.extend_from_slice(l.trim_ascii());
            continue;
        }
        let Some(colon) = l.iter().position(|b| *b == b':') else {
            return Err(format!("malformed MIME header: missing colon: {}", quote(l)));
        };
        let (name, value) = l.split_at_checked(colon).unwrap_or_default();
        let value = value.strip_prefix(b":").unwrap_or(value).trim_ascii();
        let bad = |b: &u8| *b < b' ' && *b != b'\t' || *b == 0x7f;
        if name.is_empty() || !name.iter().all(|b| token(*b) || *b == b' ') || value.iter().any(bad) {
            return Err(format!("malformed MIME header line: {}", quote(l)));
        }
        all.push((String::from_utf8_lossy(name).to_ascii_lowercase(), value.to_vec()));
    }
    Ok(all)
}

pub(crate) fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// All values of a header.
pub(crate) fn all<'a>(headers: &'a [Header], name: &str) -> Vec<&'a [u8]> {
    headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_slice()).collect()
}

/// The Content-Length, None without one. Two that differ are refused: They are
/// how one request is hidden in another.
pub(crate) fn content_length(headers: &[Header]) -> Result<Option<u64>, String> {
    let values = all(headers, "content-length");
    let Some((first, others)) = values.split_first() else { return Ok(None) };
    if others.iter().any(|o| o != first) {
        let list = base::text::quoted_list(&values);
        return Err(format!("http: message cannot contain multiple Content-Length headers; got {list}"));
    }
    let digits = std::str::from_utf8(first).ok().filter(|n| n.bytes().all(|b| b.is_ascii_digit()));
    match digits.and_then(|n| n.parse::<i64>().ok()) {
        Some(n) => Ok(Some(n.unsigned_abs())),
        None => Err(format!("bad Content-Length {}", quote(first))),
    }
}
