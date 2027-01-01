// SPDX-License-Identifier: GPL-2.0-or-later

//! JSON with the keys of maps sorted (serde_json's Map does that), `<`, `>`,
//! `&`, U+2028 and U+2029 escaped, and one form for floats. unifi-openwrt wrote
//! the same, so the files of an installed router and its reports keep their bytes.

mod decode;

use serde_json::Value;
use std::fmt::Write;

pub use decode::*;
pub use serde_json::{from_slice, from_str, json, Map};

/// A value made of maps, lists and plain values, without spaces.
pub fn marshal(v: &Value) -> String {
    let mut out = String::new();
    plain(&mut out, v);
    out
}

/// The same with line breaks and `indent` for each level.
pub fn marshal_indent(v: &Value, indent: &str) -> String {
    let mut out = String::new();
    pretty(&mut out, v, indent, 0);
    out
}

/// The same for a struct with `#[derive(Serialize)]`. Its fields keep their
/// order, which `Value` would lose.
pub fn escape(serialized: &str) -> String {
    // These characters stand only inside of strings.
    let mut out = String::with_capacity(serialized.len());
    for c in serialized.chars() {
        match c {
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => _ = write!(out, "\\u{:04x}", c as u32),
            _ => out.push(c),
        }
    }
    out
}

/// JSON text with line breaks and two spaces for each level, with the characters
/// above escaped. The fields keep their order.
pub fn indent(json: &str) -> String {
    let line = |out: &mut String, depth: usize| {
        out.push('\n');
        (0..depth).for_each(|_| out.push_str("  "));
    };
    let text = escape(json);
    let mut out = String::with_capacity(text.len());
    let mut depth = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                out.push(c);
                while let Some(c) = chars.next() {
                    out.push(c);
                    match c {
                        '\\' => out.extend(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '{' | '[' => {
                out.push(c);
                while chars.next_if(char::is_ascii_whitespace).is_some() {}
                if let Some(end) = chars.next_if(|c| matches!(c, '}' | ']')) {
                    out.push(end);
                } else {
                    depth = depth.saturating_add(1);
                    line(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                line(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                line(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_ascii_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}

fn plain(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => _ = write!(out, "{b}"),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() => out.push_str(&float(f)),
            _ => _ = write!(out, "{n}"),
        },
        Value::String(s) => string(out, s),
        Value::Array(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                plain(out, v);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(out, k);
                out.push(':');
                plain(out, v);
            }
            out.push('}');
        }
    }
}

fn pretty(out: &mut String, v: &Value, indent: &str, depth: usize) {
    let line = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(&indent.repeat(depth));
    };
    match v {
        Value::Array(a) if !a.is_empty() => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                line(out, depth.saturating_add(1));
                pretty(out, v, indent, depth.saturating_add(1));
            }
            line(out, depth);
            out.push(']');
        }
        Value::Object(m) if !m.is_empty() => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                line(out, depth.saturating_add(1));
                string(out, k);
                out.push_str(": ");
                pretty(out, v, indent, depth.saturating_add(1));
            }
            line(out, depth);
            out.push('}');
        }
        _ => plain(out, v),
    }
}

/// A string with its quotes.
pub fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\x1f' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                _ = write!(out, "\\u{:04x}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out.push('"');
}

/// A float as a whole number, cut off behind the point. None = out of range.
pub fn int(f: f64) -> Option<i64> {
    const END: f64 = 9.223372036854776e18; // 2^63
    #[expect(clippy::cast_possible_truncation, reason = "the range is checked, the fraction goes")]
    (-END..END).contains(&f).then_some(f as i64)
}

/// A float: the shortest digits, an exponent below 1e-6 and from 1e21.
pub fn float(f: f64) -> String {
    let abs = f.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        let s = format!("{f:e}");
        return match s.split_once('e') {
            Some((m, e)) if !e.starts_with('-') => format!("{m}e+{e}"),
            _ => s,
        };
    }
    format!("{f}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marshal_text() {
        let v = json!({"b": [1, -2.5, 1e21, 0.0000001, 3.0], "a": "<é&\n\u{1}\u{2028}>", "c": {}, "d": null});
        assert_eq!(
            marshal(&v),
            r#"{"a":"\u003cé\u0026\n\u0001\u2028\u003e","b":[1,-2.5,1e+21,1e-7,3],"c":{},"d":null}"#
        );
        assert_eq!(
            marshal_indent(&json!({"a": [1, 2], "b": []}), "  "),
            "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": []\n}"
        );
        assert_eq!(escape(r#"{"z":"<a>","a":1}"#), r#"{"z":"\u003ca\u003e","a":1}"#);
    }

    #[test]
    fn indent_text() {
        assert_eq!(
            indent(r#"{"a":{ "z" : [ ] , "b":[1, 2]},"c":"<{\"[,:","d":{}}"#),
            "{\n  \"a\": {\n    \"z\": [],\n    \"b\": [\n      1,\n      2\n    ]\n  },\n  \"c\": \"\\u003c{\\\"[,:\",\n  \"d\": {}\n}"
        );
    }
}
