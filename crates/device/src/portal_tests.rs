// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use serde_json::json;

const AP: &str = "02:00:00:00:00:01";
const NOW: i64 = 1_794_500_000;

#[test]
fn portal_cookie() {
    let token = new_guest_token().unwrap();
    assert!(token.len() == 32 && token.to_uppercase() == token, "{token}");
    let cookie = json!({"mac": "02:00:00:00:00:a1", "ap": AP, "url": "http://example.com/", "ssid": "GuestWiFi",
        "expire": NOW + 3600, "kicks": 0});
    let ec = encrypt_ec(&token, cookie.as_object().unwrap()).unwrap();
    let m = decrypt_ec(&token, &ec).unwrap();
    assert_eq!(Value::Object(m.clone()), cookie);
    let want = PortalGuest {
        mac: "02:00:00:00:00:a1".into(),
        expire: NOW + 3600,
        url: "http://example.com/".into(),
    };
    assert_eq!(parse_portal_guest(&m, AP, NOW).unwrap(), want);
    assert!(
        parse_portal_guest(&m, "02:00:00:00:00:02", NOW).is_err(),
        "a cookie for another AP must be refused"
    );
    assert!(parse_portal_guest(&m, AP, NOW + 7200).is_err(), "an expired cookie must be refused");
    let other = new_guest_token().unwrap();
    assert!(decrypt_ec(&other, &ec).is_err(), "a cookie under another token must not open");
}

// The cookie's text must be one JSON object with the needed fields.
#[test]
fn portal_cookie_strict() {
    const TOKEN: &str = "00112233445566778899AABBCCDDEEFF";
    let open = |text: &[u8]| {
        let m = decrypt_ec(TOKEN, &encrypt(TOKEN, text).unwrap())?;
        parse_portal_guest(&m, AP, NOW)
    };
    let (mac, ap, exp) =
        (r#""mac":"02:00:00:00:00:a1""#, r#""ap":"02:00:00:00:00:01""#, r#""expire":1794503600"#);
    let all = format!("{mac},{ap},{exp}");
    for (name, text, want) in [
        ("as sent", format!("{{{all}}}\n"), ""),
        (
            "other fields",
            format!("{{{all},\"ssid\":\"Café\",\"kicks\":0,\"x\":{{\"y\":[1,null]}},\"url\":null}}\n"),
            "",
        ),
        ("half a surrogate pair", format!("{{{all},\"ssid\":\"\\ud800\"}}\n"), ""),
        ("expiry as text", format!(r#"{{{mac},{ap},"expire":"1794503600"}}"#), ""),
        ("expiry in ms", format!(r#"{{{mac},{ap},"expire":1794503600000}}"#), ""),
        ("key twice", format!("{{{all},{mac}}}\n"), "ec: a JSON key comes twice"),
        ("text after", format!("{{{all}}}\n{{}}"), "ec: text after the JSON object"),
        ("cut short", format!("{{{all}"), "ec: bad JSON"),
        ("array", format!("[{{{all}}}]"), "ec: not a JSON object"),
        ("null", "null".into(), "ec: not a JSON object"),
        ("empty", String::new(), "ec: not a JSON object"),
        (
            "MAC and more",
            format!(r#"{{"mac":"02:00:00:00:00:a1 x",{ap},{exp}}}"#),
            "cookie mac \"02:00:00:00:00:a1 x\"",
        ),
        ("MAC as list", format!(r#"{{"mac":["02:00:00:00:00:a1"],{ap},{exp}}}"#), "cookie mac \"\""),
        (
            "AP and more",
            format!(r#"{{{mac},"ap":"02:00:00:00:00:01 x",{exp}}}"#),
            "cookie is for AP \"02:00:00:00:00:01 x\", not 02:00:00:00:00:01",
        ),
        (
            "expiry and more",
            format!(r#"{{{mac},{ap},"expire":"1794503600x"}}"#),
            "cookie expiry \"1794503600x\"",
        ),
        (
            "expiry with a sign",
            format!(r#"{{{mac},{ap},"expire":"+1794503600"}}"#),
            "cookie expiry \"+1794503600\"",
        ),
        (
            "expiry with a fraction",
            format!(r#"{{{mac},{ap},"expire":1794503600.5}}"#),
            "cookie expiry 1.7945036005e+09",
        ),
        ("expiry beyond int64", format!(r#"{{{mac},{ap},"expire":1e300}}"#), "cookie expiry 1e+300"),
        (
            "expiry number too large",
            format!(r#"{{{mac},{ap},"expire":10000000000000000}}"#),
            "cookie expiry 1e+16",
        ),
        (
            "expiry text too large",
            format!(r#"{{{mac},{ap},"expire":"9223372036854775807"}}"#),
            "cookie expiry \"9223372036854775807\"",
        ),
        ("expiry as bool", format!(r#"{{{mac},{ap},"expire":true}}"#), "cookie without expiry"),
        ("no expiry", format!("{{{mac},{ap}}}"), "cookie without expiry"),
    ] {
        let got = open(text.as_bytes()).map_or_else(|e| e.to_string(), |_| String::new());
        assert_eq!(got, want, "{name}");
    }
    let bad = [format!("{{{all},\"url\":\"http://").as_bytes(), b"\xff\xfe/\"}\n"].concat();
    assert_eq!(open(&bad).unwrap_err().to_string(), "ec: not UTF-8");
}

/// A small generator of the same numbers every time.
struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() >> 33).unwrap().checked_rem(n).unwrap()
    }
    fn fill(&mut self, b: &mut [u8]) {
        for b in b {
            *b = self.next().to_be_bytes()[3];
        }
    }
}

// Whatever strict_object takes is valid UTF-8 and one JSON object, and a plain
// decoder reads the same from it. What parse_portal_guest then takes has the
// expected fields, each once.
#[test]
fn strict_object_random() {
    let valid = br#"{"mac":"02:00:00:00:00:a1","ap":"02:00:00:00:00:01","url":"http://example.com/a/long/path/for/a/few/blocks","ssid":"Guests","expire":1794503600,"kicks":0}
"#;
    let mut r = Random(0x9e37_79b9_7f4a_7c15);
    let check = |b: &[u8]| {
        let Ok(m) = strict_object(b) else { return false };
        let text = std::str::from_utf8(b).unwrap();
        let plain: Value = serde_json::from_str(&json::repair(b)).unwrap();
        assert_eq!(Value::Object(m.clone()), plain, "{text}");
        let Ok(g) = parse_portal_guest(&m, AP, NOW) else { return false };
        assert!(
            plain["mac"].as_str().unwrap().eq_ignore_ascii_case(&g.mac)
                && plain["ap"] == AP
                && g.expire > NOW
        );
        assert!(
            text.matches("\"mac\"").count() <= 1 && text.matches("\"expire\"").count() <= 1,
            "{g:?} from {text}"
        );
        true
    };
    assert!(check(valid), "the valid object is refused");
    for _ in 0..50_000 {
        let mut b = vec![0; r.below(64)];
        r.fill(&mut b);
        assert!(!check(&b), "random bytes are a guest: {b:?}");
        let mut b = valid.to_vec();
        let at = r.below(b.len() / BLOCK) * BLOCK;
        r.fill(&mut b[at..at + BLOCK]);
        check(&b);
    }
}

// What a guest may send in place of a cookie.
#[test]
fn damaged_cookies() {
    let token = "00112233445566778899AABBCCDDEEFF";
    let err = |token: &str, ec: &str| decrypt_ec(token, ec).unwrap_err().to_string();
    assert_eq!(err(token, ""), "invalid cookie length");
    assert_eq!(err(token, &"A".repeat(4097)), "invalid cookie length");
    assert_eq!(err("0011", "AAAA"), "bad guest token");
    assert_eq!(err("", "AAAA"), "bad guest token");
    assert_eq!(err(token, "===="), "ec: not whole AES blocks");
    assert_eq!(err(token, "AAAA"), "ec: not whole AES blocks");
    assert_eq!(err(token, "AA A"), "ec: illegal base64 data at input byte 2");
    assert_eq!(err(token, "AAé"), "ec: illegal base64 data at input byte 2");
    assert_eq!(err(token, "AAAAA"), "ec: illegal base64 data at input byte 4");
    assert_eq!(err(token, &"A".repeat(64)), "ec: bad padding (wrong token?)");
    // Line ends count for nothing, nor do the bits left over
    for (text, want) in
        [("_-8\r\n", &[0xff, 0xef][..]), ("_-9", &[0xff, 0xef]), ("AQ", &[1]), ("AR", &[1]), ("", &[])]
    {
        assert_eq!(base64url_decode(text).unwrap(), want, "{text:?}");
    }
}
