// SPDX-License-Identifier: GPL-2.0-or-later

//! What HTTP needs of URLs beyond `base::Url`: request targets, queries and
//! links that lead on from another URL.

use base::text::cut;
use base::{bail, Result, Url};

/// The target of a request. The fragment is part of the path here, and `//x` is
/// a path as well.
pub(crate) fn parse_target(raw: &str) -> Result<Url> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        bail!("net/url: invalid control character in URL");
    }
    let raw = raw.replace('#', "%23");
    if raw == "*" {
        return Ok(Url { path: raw, ..Url::default() });
    }
    if raw.starts_with('/') {
        let (path, query) = split_query(&raw);
        if decode(path, false).is_none() {
            bail!("invalid URL escape");
        }
        return Ok(Url { path: path.into(), query, ..Url::default() });
    }
    let u = Url::parse(&raw)?;
    if u.scheme.is_empty() {
        bail!("invalid URI for request");
    }
    Ok(u)
}

fn split_query(s: &str) -> (&str, Option<String>) {
    match s.split_once('?') {
        Some((p, q)) => (p, Some(q.into())),
        None => (s, None),
    }
}

/// Without percent escapes. None: One of them is broken.
pub(crate) fn decode(s: &str, query: bool) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&c, after)) = rest.split_first() {
        rest = after;
        match c {
            b'%' => {
                let (digits, after) = rest.split_first_chunk::<2>()?;
                let [a, b] = digits.map(|d| char::from(d).to_digit(16).and_then(|d| u8::try_from(d).ok()));
                out.push(a? << 4 | b?);
                rest = after;
            }
            b'+' if query => out.push(b' '),
            c => out.push(c),
        }
    }
    Some(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// The first value of `name`, "" without one. Pairs with a semicolon or a broken
/// escape are skipped.
pub(crate) fn query_get(raw: &str, name: &str) -> String {
    let pairs = raw.split('&').filter(|p| !p.is_empty() && !p.contains(';'));
    let mut pairs = pairs.filter_map(|p| {
        let (k, v, _) = cut(p, "=");
        Some((decode(k, true)?, decode(v, true)?))
    });
    pairs.find(|(k, _)| k == name).unwrap_or_default().1
}

/// Where a link on the page `base` leads.
pub(crate) fn join(base: &Url, link: &str) -> Result<Url> {
    let mut u = Url::parse(link)?;
    if !u.scheme.is_empty() || !u.host.is_empty() || u.user.is_some() {
        if u.scheme.is_empty() {
            u.scheme.clone_from(&base.scheme);
        }
        u.path = resolve_path(&u.path, "");
        return Ok(u);
    }
    u.scheme.clone_from(&base.scheme);
    u.host.clone_from(&base.host);
    u.user.clone_from(&base.user);
    if u.path.is_empty() && u.query.is_none() {
        u.query.clone_from(&base.query);
        if u.fragment.is_none() {
            u.fragment.clone_from(&base.fragment);
        }
    }
    u.path = resolve_path(&base.path, &u.path);
    Ok(u)
}

/// `.` and `..` resolved, a slash at the end stays.
fn resolve_path(base: &str, link: &str) -> String {
    let full = match link {
        "" => base.to_string(),
        l if l.starts_with('/') => l.to_string(),
        l => format!("{}{l}", base.rfind('/').and_then(|i| base.get(..=i)).unwrap_or_default()),
    };
    if full.is_empty() {
        return full;
    }
    let mut parts: Vec<&str> = Vec::new();
    let elems = full.strip_prefix('/').unwrap_or(&full);
    for e in elems.split('/') {
        match e {
            "." => {}
            ".." => _ = parts.pop(),
            e => parts.push(e),
        }
    }
    if matches!(elems.rsplit('/').next(), Some("." | "..")) {
        parts.push("");
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::golden;
    use base::json::json;

    /// Recorded results, not worked out with this code.
    #[test]
    fn golden_targets_and_links() {
        let base = Url::parse("http://user:pw@192.0.2.1:8080/a/b/../inform?x=1#f").unwrap();
        for c in golden::cases("http/url.jsonl") {
            let raw = c.input.as_str().unwrap();
            let target = match parse_target(raw) {
                Ok(u) => {
                    let query = u.query.clone().unwrap_or_default();
                    json!({"host": u.host, "path": decode(&u.path, false), "ec": query_get(&query, "ec")})
                }
                Err(_) => json!(null),
            };
            let joined = join(&base, raw).map_or_else(|_| String::new(), |u| u.to_string());
            assert_eq!(json!({"target": target, "join": joined}), c.output, "{raw:?}");
        }
    }

    #[test]
    fn any_text_is_safe() {
        let good = "http://us%41er:pw@[fe80::1%25br-lan]:8080/a%2fb/../c?ec=%41&x=1;2#f%20g";
        let base = Url::parse(good).unwrap();
        for i in 0..=good.len() {
            let (a, b) = good.split_at(i);
            for c in ["", "%", "[", "]", ":", "@", "/", "?", "#", "é", "%C3", "\0", " "] {
                for s in [format!("{a}{c}{b}"), format!("{a}{c}"), format!("{c}{b}")] {
                    base::ignore(join(&base, &s));
                    if let Ok(u) = parse_target(&s) {
                        base::ignore((
                            u.request_uri(),
                            u.to_string(),
                            query_get(&u.query.unwrap_or_default(), "ec"),
                        ));
                    }
                }
            }
        }
    }
}
