// SPDX-License-Identifier: GPL-2.0-or-later

//! Reading the fields of a JSON object into a struct: Field names match in any
//! case, `null` leaves a field alone, unknown fields are skipped, a value of
//! another type fails the whole document, and what is no text (bad UTF-8, half
//! a surrogate pair) becomes U+FFFD. The errors keep the words that
//! unifi-openwrt had for them in the log.
//!
//! ```
//! # fn main() -> base::Result<()> {
//! let doc = base::json::repair(br#"{"Name":"a","new":[1],"count":null}"#);
//! let (mut name, mut count) = (String::new(), 5i64);
//! for f in base::json::object(&doc, "openwrt.Thing")? {
//!     match f.name.to_ascii_lowercase().as_str() {
//!         "name" => f.set(&mut name)?,
//!         "count" => f.set(&mut count)?,
//!         _ => {}
//!     }
//! }
//! assert_eq!((name.as_str(), count), ("a", 5));
//! # Ok(())
//! # }
//! ```
//!
//! Skipping needs no stack and no memory, however deep a value is nested. Only
//! `value` is bound to serde_json's depth of 128.

use crate::{bail, Result};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

/// A JSON document as text that serde_json takes: What is no text in it is
/// replaced, see above.
pub fn repair(b: &[u8]) -> Cow<'_, str> {
    let text = repair_text(b);
    match lone_surrogates(&text) {
        Some(fixed) => Cow::Owned(fixed),
        None => text,
    }
}

/// Any JSON value out of the output of a command or a reply.
pub fn value(b: &[u8]) -> Result<Value> {
    Ok(serde_json::from_str(&repair(b))?)
}

/// Text with one U+FFFD for each bad byte. from_utf8_lossy takes several together.
pub fn repair_text(b: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(b) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => Cow::Owned(b.utf8_chunks().fold(String::with_capacity(b.len()), |mut s, c| {
            s.push_str(c.valid());
            s.extend(c.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
            s
        })),
    }
}

/// Replaces each `\ud800` that is not half of a pair. None = there are none.
fn lone_surrogates(text: &str) -> Option<String> {
    if !text.contains("\\ud") && !text.contains("\\uD") {
        return None;
    }
    let unit = |s: &str| {
        let hex = s.strip_prefix("\\u")?.get(..4)?;
        hex.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u16::from_str_radix(hex, 16).ok())?
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, escape)) = rest.find('\\').and_then(|i| rest.split_at_checked(i)) {
        let (len, lone) = match unit(escape) {
            Some(0xd800..=0xdbff) if matches!(escape.get(6..).and_then(unit), Some(0xdc00..=0xdfff)) => {
                (12, false)
            }
            Some(0xd800..=0xdfff) => (6, true),
            Some(_) => (6, false),
            // The character after the backslash may be a second one.
            None => (escape.char_indices().nth(2).map_or(escape.len(), |(i, _)| i), false),
        };
        let (escape, after) = escape.split_at_checked(len).unwrap_or((escape, ""));
        out.push_str(before);
        out.push_str(if lone { "\\ufffd" } else { escape });
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

/// One field of an object. `path` is what an error calls it.
pub struct Field<'a> {
    pub name: String,
    pub raw: &'a str,
    path: String,
}

/// The fields of an object in their order, a repeated one each time. `null`
/// has none. `ty` is the name of the type, for the error.
pub fn object<'a>(text: &'a str, ty: &str) -> Result<Vec<Field<'a>>> {
    let raw: &'a RawValue = serde_json::from_str(text)?;
    match kind(raw.get()) {
        "object" => fields(raw.get(), ty.rsplit('.').next().unwrap_or(ty)),
        "null" => Ok(Vec::new()),
        k => bail!("json: cannot unmarshal {k} into Go value of type {ty}"),
    }
}

/// The items of a list, each as a field without a name. `null` has none.
pub fn list<'a>(text: &'a str, ty: &str) -> Result<Vec<Field<'a>>> {
    let raw: &'a RawValue = serde_json::from_str(text)?;
    match kind(raw.get()) {
        "array" => items(raw.get(), ty),
        "null" => Ok(Vec::new()),
        k => bail!("json: cannot unmarshal {k} into Go value of type {ty}"),
    }
}

fn items<'a>(raw: &'a str, path: &str) -> Result<Vec<Field<'a>>> {
    let items: Vec<&'a RawValue> = serde_json::from_str(raw)?;
    let item = |(i, raw): (usize, &'a RawValue)| Field {
        name: String::new(),
        raw: raw.get(),
        path: format!("{path}.{i}"),
    };
    Ok(items.into_iter().enumerate().map(item).collect())
}

fn fields<'a>(raw: &'a str, path: &str) -> Result<Vec<Field<'a>>> {
    struct V<'p>(&'p str);
    impl<'de> Visitor<'de> for V<'_> {
        type Value = Vec<Field<'de>>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some((name, raw)) = m.next_entry::<String, &'de RawValue>()? {
                let path = format!("{}.{name}", self.0);
                out.push(Field { name, raw: raw.get(), path });
            }
            Ok(out)
        }
    }
    let mut d = serde_json::Deserializer::from_str(raw);
    Ok(d.deserialize_map(V(path))?)
}

impl<'a> Field<'a> {
    /// Whether this is the struct field with the JSON name `name`.
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
    /// Stores the value in the field of a struct.
    pub fn set<T: FromJson>(&self, to: &mut T) -> Result<()> {
        if self.raw != "null" {
            to.read(self)?;
        }
        Ok(())
    }
    /// The fields of an object inside.
    pub fn object(&self) -> Result<Vec<Field<'a>>> {
        match kind(self.raw) {
            "object" => fields(self.raw, &self.path),
            "null" => Ok(Vec::new()),
            _ => self.mismatch("object"),
        }
    }
    fn mismatch<T>(&self, want: &str) -> Result<T> {
        let mut got = kind(self.raw).to_string();
        if got == "number" && matches!(want, "int" | "uint8") {
            got = format!("number {}", self.raw);
        }
        bail!("json: cannot unmarshal {got} into Go struct field {} of type {want}", self.path)
    }
}

fn kind(raw: &str) -> &'static str {
    match raw.bytes().next() {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(b'n') => "null",
        _ => "number",
    }
}

/// Takes the value of a field that is not `null`.
pub trait FromJson: Default {
    fn read(&mut self, f: &Field<'_>) -> Result<()>;
}
impl FromJson for bool {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        *self = match f.raw {
            "true" => true,
            "false" => false,
            _ => return f.mismatch("bool"),
        };
        Ok(())
    }
}
impl FromJson for i64 {
    // 1.0 and 1e3 are no integers
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        *self = f.raw.parse().or_else(|_| f.mismatch("int"))?;
        Ok(())
    }
}
impl FromJson for u8 {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        *self = f.raw.parse().or_else(|_| f.mismatch("uint8"))?;
        Ok(())
    }
}
impl FromJson for String {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        if kind(f.raw) != "string" {
            return f.mismatch("string");
        }
        *self = serde_json::from_str(f.raw)?;
        Ok(())
    }
}
impl<T: FromJson> FromJson for Option<T> {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        self.get_or_insert_default().read(f)
    }
}
impl<T: FromJson> FromJson for Vec<T> {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        if kind(f.raw) != "array" {
            return f.mismatch("[]string");
        }
        self.clear();
        for item in items(f.raw, &f.path)? {
            let mut v = T::default();
            item.set(&mut v)?;
            self.push(v);
        }
        Ok(())
    }
}
/// A map that comes twice in a document is one map in the end.
impl<T: FromJson> FromJson for BTreeMap<String, T> {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        for e in f.object()? {
            let mut v = T::default();
            e.set(&mut v)?;
            self.insert(e.name, v);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repaired_text() {
        for (raw, want) in [
            (&br#"{"a":"plain"}"#[..], r#"{"a":"plain"}"#),
            (br#"["a\ud800b\udc00\ud83d\ude00"]"#, r#"["a\ufffdb\ufffd\ud83d\ude00"]"#),
            (br#"["\ud800\u0041\ud800\ud800\udc00"]"#, r#"["\ufffd\u0041\ufffd\ud800\udc00"]"#),
            (br#"["\\ud800","\\\ud800"]"#, r#"["\\ud800","\\\ufffd"]"#),
            (b"[\"\xff\xfe\xe2\x82b\"]", "[\"\u{fffd}\u{fffd}\u{fffd}\u{fffd}b\"]"),
            // broken documents stay broken and do not end the program
            (br#"["\"#, r#"["\"#),
            (br#"["\ud8"#, r#"["\ud8"#),
            ("[\"\\é\\ud8é".as_bytes(), "[\"\\é\\ud8é"),
        ] {
            assert_eq!(repair(raw), want);
        }
    }

    #[test]
    fn fields_of_an_object() {
        type Read = (i64, String, Option<String>, Vec<String>, BTreeMap<String, i64>);
        let read = |text: &str| -> Result<Read> {
            let mut v = (0, String::new(), None, Vec::new(), BTreeMap::new());
            for f in object(text, "device.Reply")? {
                match f.name.to_ascii_lowercase().as_str() {
                    "interval" => f.set(&mut v.0)?,
                    "_type" => f.set(&mut v.1)?,
                    "blocked_sta" => f.set(&mut v.2)?,
                    "list" => f.set(&mut v.3)?,
                    "guests" => f.set(&mut v.4)?,
                    _ => {}
                }
            }
            Ok(v)
        };
        let ok = |text| read(text).unwrap();
        assert_eq!(ok(r#"{"_TYPE":"x","Interval":-0}"#), (0, "x".into(), None, vec![], BTreeMap::new()));
        assert_eq!(ok(r#"{"interval":5,"INTERVAL":6,"interval":null}"#).0, 6);
        assert_eq!(ok(r#"{"blocked_sta":""}"#).2, Some(String::new()));
        assert_eq!(ok(r#"{"blocked_sta":null}"#).2, None);
        assert_eq!(ok(r#"{"list":["a",null,"b"],"guests":{"a":null}}"#).3, ["a", "", "b"]);
        assert_eq!(ok("null").1, "");
        // An unknown field may hold anything, however large or deep.
        let deep = format!("{{\"x\":{}{},\"y\":1e999,\"_type\":\"ok\"}}", "[".repeat(5000), "]".repeat(5000));
        assert_eq!(ok(&deep).1, "ok");
        for (text, want) in [
            (r#"{"interval":"5"}"#, "json: cannot unmarshal string into Go struct field Reply.interval of type int"),
            (r#"{"interval":1.0}"#, "json: cannot unmarshal number 1.0 into Go struct field Reply.interval of type int"),
            (r#"{"interval":1e3}"#, "json: cannot unmarshal number 1e3 into Go struct field Reply.interval of type int"),
            (r#"{"interval":99999999999999999999}"#, "json: cannot unmarshal number 99999999999999999999 into Go struct field Reply.interval of type int"),
            (r#"{"interval":true}"#, "json: cannot unmarshal bool into Go struct field Reply.interval of type int"),
            (r#"{"_type":5}"#, "json: cannot unmarshal number into Go struct field Reply._type of type string"),
            (r#"{"_type":{"a":1}}"#, "json: cannot unmarshal object into Go struct field Reply._type of type string"),
            ("[]", "json: cannot unmarshal array into Go value of type device.Reply"),
        ] {
            assert_eq!(read(text).unwrap_err().to_string(), want);
        }
        for bad in [
            "",
            "{",
            r#"{"_type":"a"} x"#,
            r#"{"list":["a",5]}"#,
            r#"{"guests":{"b":"x"}}"#,
            r#"{"guests":[1]}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }
}
