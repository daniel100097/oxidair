// SPDX-License-Identifier: GPL-2.0-or-later

//! Damaged packets: before the decryption, and under the right key behind it.

use super::*;
use base::ignore;
use base::robust::{each, golden, number, parts, text, unhex, Counting, Target};

#[global_allocator]
static COUNTING: Counting = Counting;

const KEY: [u8; 16] = *b"0123456789abcdef";

#[test]
fn robust_decode() {
    let seeds = unhex(golden("inform/decode.jsonl", &["key", "packet"]), 1);
    Target::new("inform::decode", seeds).run(|p| {
        let key = text(p, 0);
        ignore((parse_key(&key), decode(&p[1], &key), decode(&p[1], DEFAULT_KEY_HEX)));
    });
}

/// What somebody with the key can send: any flags and any content.
#[test]
fn robust_sealed() {
    let zlib = |text: &str| {
        let mut w = ZlibEncoder::new(Vec::new(), Compression::default());
        w.write_all(text.as_bytes()).unwrap();
        w.finish().unwrap()
    };
    let plain = r#"{"_type":"noop","interval":10}"#;
    let long = plain.repeat(3000);
    let seeds = [plain, &long, ""].into_iter().flat_map(|t| {
        ["3", "1", "2"]
            .map(|flags| vec![flags.as_bytes().to_vec(), if flags == "1" { t.into() } else { zlib(t) }])
    });
    // 40 MiB is the limit of a body
    Target::new("inform sealed", seeds).memory(50 << 20).run(|p| {
        let flags = u16::try_from(number(p, 0)).unwrap_or(3) & !FLAG_GCM;
        for cipher in [Cipher::Cbc, Cipher::Gcm] {
            let h = Header { flags: flags | FLAG_ENCRYPTED, data_version: DATA_VERSION, ..Header::default() };
            let body = [&[0; HEADER_LEN], p[1].as_slice()].concat();
            let packet = seal(h, &KEY, cipher, body).unwrap();
            if let Ok((_, got)) = decode(&packet, &base::text::hex(&KEY)) {
                assert!(h.flags & FLAG_ZLIB != 0 || got == p[1]);
            }
        }
    });
}

#[test]
fn robust_round_trip() {
    Target::new("inform::encode", golden("inform/encode.jsonl", &["plain"])).run(|p| {
        let key = base::text::hex(&KEY);
        for cipher in [Cipher::Cbc, Cipher::Gcm] {
            let packet = encode(&[2, 0, 0, 0, 0, 1], &key, cipher, &p[0], None).unwrap();
            assert_eq!(decode(&packet, &key).unwrap().1, p[0]);
        }
    });
}

#[test]
fn robust_inform_url() {
    let seeds = [
        "http://192.0.2.1:8080/inform",
        "http://[fe80::1%25br-lan]:8080/inform",
        "https://[::ffff:192.0.2.1]/",
    ];
    let mut seeds = each(seeds);
    seeds.push(parts(["http://192.0.2.1:8080/inform", "192.0.2.1"]));
    Target::new("inform::inform_ip", seeds).run(|p| {
        let url = text(p, 0);
        // A name would be looked up
        let host = base::Url::parse(&url).map_or_default(|u| u.hostname().to_string());
        if host.contains(':') || host.parse::<std::net::IpAddr>().is_ok() {
            ignore(crate::inform_ip(&url));
        }
    });
}
