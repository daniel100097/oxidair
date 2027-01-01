// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::json::{self, Field};
use crate::{quote, text, Dur, Result, Time, Url};
use std::collections::BTreeMap;

#[global_allocator]
static COUNTING: Counting = Counting;

/// The harness has to find what it looks for.
#[test]
fn robust_finds_faults() {
    let report = |t: Target, f: fn(&[Vec<u8>])| {
        let e = catch_unwind(AssertUnwindSafe(|| t.run(f))).unwrap_err();
        e.downcast_ref::<String>().cloned().unwrap_or_default()
    };
    let seeds = || each(["key=12345 more text", "other=1\nlines=2\n"]);
    let said = report(Target::new("a panic", seeds()), |p| {
        let text = text(p, 0);
        if let Some((_, n)) = text.split_once("=9223372036854775807") {
            assert!(n.is_empty(), "text behind it");
        }
    });
    assert!(said.contains("text behind it") && said.contains("with [b\"=9223372036854775807"), "{said}");
    assert!(said.len() < 400, "not made smaller: {said}");
    let said = report(Target::new("memory", seeds()).memory(1 << 20), |p| {
        ignore(std::hint::black_box(vec![1u8; if text(p, 0).contains('\0') { 2 << 20 } else { 1 }]));
    });
    assert!(said.contains("holds 20") && said.contains("with [b\"\\x00\"]"), "{said}");
    let said = report(Target { time: Duration::from_millis(1), ..Target::new("time", seeds()) }, |p| {
        if p[0].is_empty() {
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(100 * u64::from(SLOW)) {}
        }
    });
    assert!(said.contains("takes longer than") && said.contains("with [b\"\"]"), "{said}");
}

#[test]
fn robust_is_the_same_each_time() {
    let inputs = || {
        let mut all = Vec::new();
        Target::new("same", each(["a b", "{\"c\":[1,2]}"])).sequence().run(|p| all.push(p.to_vec()));
        all
    };
    let (a, b) = (inputs(), inputs());
    assert!(a == b && a.len() > 100);
    let different: std::collections::BTreeSet<_> = a.iter().collect();
    assert!(different.len() > a.len() * 3 / 4, "only {} different inputs", different.len());
}

/// All kinds of fields that the readers of replies and files use.
#[derive(Default)]
struct Doc(
    bool,
    i64,
    u8,
    String,
    Option<String>,
    Vec<String>,
    BTreeMap<String, i64>,
    Vec<BTreeMap<String, String>>,
);

fn read(doc: &mut Doc, f: &Field<'_>) -> Result<()> {
    f.set(&mut doc.0)?;
    f.set(&mut doc.1)
}

fn has_float(v: &Value) -> bool {
    match v {
        Value::Array(a) => a.iter().any(has_float),
        Value::Object(m) => m.values().any(has_float),
        v => v.is_f64(),
    }
}

#[test]
fn robust_json() {
    let mut seeds = unhex(golden("device/state.jsonl", &[]), 0);
    seeds.extend(golden("openwrt/parse_roaming_peers.jsonl", &[]));
    seeds.extend(each([
        r#"{"a":true,"b":-5,"c":200,"d":"x\ud83d\ude00\ud800","e":null,"f":["a",null],"g":{"k":1},"h":[{"a":"b"}]}"#,
        r#"[1e400,-0.0,1E-7,123456789012345678901234567890,"\u2028<&>"]"#,
    ]));
    Target::new("base::json", seeds).run(|p| {
        let raw = p[0].as_slice();
        let doc = json::repair(raw);
        ignore(json::repair_text(raw));
        if let Ok(v) = json::value(raw) {
            let text = json::marshal(&v);
            let again = json::value(text.as_bytes()).unwrap();
            // serde_json reads the last digit of a long float wrong
            assert!(has_float(&v) || json::marshal(&again) == text, "not read back");
            ignore((json::marshal_indent(&v, "  "), json::indent(&text), v.as_f64().and_then(json::int)));
        }
        for f in json::object(&doc, "a.B").into_iter().chain(json::list(&doc, "[]a.B")).flatten() {
            let mut d = Doc::default();
            ignore((read(&mut d, &f), f.set(&mut d.2), f.set(&mut d.3), f.set(&mut d.4)));
            ignore((f.set(&mut d.5), f.set(&mut d.6), f.set(&mut d.7), f.object()));
        }
    });
}

#[test]
fn robust_urls() {
    let mut seeds = golden("base/url.jsonl", &[]);
    seeds.extend(golden("http/url.jsonl", &[]));
    Target::new("base::Url", seeds).run(|p| {
        let text = text(p, 0);
        let Ok(u) = Url::parse(&text) else { return };
        ignore((u.hostname(), u.port(), u.request_uri()));
        ignore(Url::parse(&u.to_string()));
    });
}

#[test]
fn robust_small_formats() {
    let seeds = [
        "02:00:00:00:ab:01",
        "0200.0000.ab01",
        "Zm9vYg==",
        "00ff10",
        "a \"b\" \\n\u{ad}\u{1F600}",
        "1794500000",
    ];
    Target::new("base::text", each(seeds)).run(|p| {
        let (raw, s) = (p[0].as_slice(), text(p, 0));
        ignore((crate::net::parse_mac(&s), crate::net::if_index(&s), quote(raw), text::quoted_list(p)));
        ignore((text::unhex(&s), text::unbase64(&s), text::atoi(&s)));
        assert_eq!(text::unhex(&text::hex(raw)).as_deref(), Some(raw));
        assert_eq!(text::unbase64(&text::base64(raw)).as_deref(), Some(raw));
        let n = number(p, 0);
        for t in [Time::unix(n), Time::unix_milli(n)] {
            ignore((t.utc("%Y-%m-%dT%H:%M:%SZ"), t.local("%a %b %e %H:%M:%S"), t.as_unix_milli()));
            let d = (t + Dur::secs(n)).since(t - Dur::millis(n));
            ignore((d.to_string(), d.std(), d.round(Dur(n)), (d * n / n).seconds(), t.wall().earlier(t)));
        }
    });
}
