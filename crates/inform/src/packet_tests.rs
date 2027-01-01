// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::{
    golden,
    text::{hex, unhex},
};
use serde_json::{json, Value};
use std::fs;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const ADOPTED: &str = "0123456789abcdef0123456789abcdef";
const INFO: &[u8] = br#"{"_type":"info","mac":"02:00:00:00:00:01","model":"U7PG2","state":1}"#;

#[test]
fn default_key_is_md5_ubnt() {
    use md5::{Digest, Md5};
    assert_eq!(hex(&Md5::digest(b"ubnt")), DEFAULT_KEY_HEX);
}

#[test]
fn round_trip() {
    for (mode, key, wrong, flags) in
        [(Cipher::Cbc, DEFAULT_KEY_HEX, ADOPTED, 3), (Cipher::Gcm, ADOPTED, DEFAULT_KEY_HEX, 11)]
    {
        let packet = encode(&MAC, key, mode, INFO, None).unwrap();
        let (h, data) = decode(&packet, key).unwrap();
        assert_eq!(data, INFO);
        assert_eq!(h.flags, flags);
        assert_eq!(h.mac, MAC);
        assert_eq!(h.payload_len as usize, packet.len() - HEADER_LEN);
        assert!(decode(&packet, wrong).is_err());
    }
}

#[test]
fn header_layout() {
    let iv = [0xab; 16];
    let packet = encode(&MAC, DEFAULT_KEY_HEX, Cipher::Cbc, b"{}", Some(&iv)).unwrap();
    assert_eq!(&packet[..4], b"TNBU");
    assert_eq!(&packet[4..8], &PACKET_VERSION.to_be_bytes());
    assert_eq!(&packet[8..14], &MAC);
    assert_eq!(&packet[14..16], &[0, 3]);
    assert_eq!(&packet[16..32], &iv);
    assert_eq!(&packet[32..36], &[0, 0, 0, 1]);
    let len = u32::from_be_bytes(packet[36..40].try_into().unwrap()) as usize;
    assert_eq!(len, packet.len() - 40);
    assert_eq!(len % 16, 0);
}

#[test]
fn gcm_header_is_authenticated() {
    let mut packet = encode(&MAC, DEFAULT_KEY_HEX, Cipher::Gcm, br#"{"a":1}"#, None).unwrap();
    for off in [4, 8, 13, 16, 31] {
        packet[off] ^= 1;
        assert!(decode(&packet, DEFAULT_KEY_HEX).is_err());
        packet[off] ^= 1;
    }
}

#[test]
fn deterministic_with_fixed_iv() {
    let build = |iv| encode(&MAC, DEFAULT_KEY_HEX, Cipher::Cbc, br#"{"x":1}"#, iv).unwrap();
    let a = build(Some(&[0; 16]));
    assert_eq!(a, build(Some(&[0; 16])));
    assert_ne!(a[16..32], build(None)[16..32]);
}

#[test]
fn parse_header_rejects() {
    let good = encode(&MAC, DEFAULT_KEY_HEX, Cipher::Cbc, b"{}", None).unwrap();
    assert!(parse_header(&good[..39]).is_err());
    for (offset, byte) in [(0, b'X'), (35, 2), (39, good[39] + 1)] {
        let mut bad = good.clone();
        bad[offset] = byte;
        assert!(parse_header(&bad).is_err());
    }
    assert_eq!(parse_header(&vec![0; MAX_BODY_SIZE + 1]).unwrap_err().to_string(), "inform: body too large");
}

#[test]
fn controller_reply() {
    let noop = br#"{"_type":"noop","interval":10,"server_time_in_utc":"1700000000000"}"#;
    for cipher in [Cipher::Cbc, Cipher::Gcm] {
        let h =
            Header { mac: MAC, data_version: 1, flags: FLAG_ENCRYPTED, iv: [7; 16], ..Default::default() };
        let reply =
            seal(h, &parse_key(DEFAULT_KEY_HEX).unwrap(), cipher, [&[0; HEADER_LEN][..], noop].concat())
                .unwrap();
        let (_, got) = decode(&reply, DEFAULT_KEY_HEX).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&got).unwrap()["_type"], "noop");
    }
}

#[test]
fn zlib_bound_and_damage() {
    let mut writer = ZlibEncoder::new(Vec::new(), Compression::default());
    let data = vec![7; 100_000];
    writer.write_all(&data).unwrap();
    let mut compressed = writer.finish().unwrap();
    assert_eq!(inflate(&compressed, 65537).unwrap(), &data[..65537]);
    assert_eq!(inflate(&compressed, 200000).unwrap(), data);
    for n in 0..compressed.len() {
        assert!(inflate(&compressed[..n], 200000).is_err(), "cut at {n}");
    }
    *compressed.last_mut().unwrap() ^= 1;
    assert_eq!(inflate(&compressed, 200000).unwrap_err().to_string(), "inform: zlib: zlib: invalid checksum");
}

#[test]
fn bad_key_iv_mac() {
    for key in ["", "a", "aa", "g0", "+0", "\n0", "ü"] {
        assert!(parse_key(key).is_err());
    }
    assert!(encode(&MAC, ADOPTED, Cipher::Cbc, b"", Some(&[1; 15])).is_err());
    assert!(encode(&MAC[..5], ADOPTED, Cipher::Gcm, b"", None).is_err());
}

#[test]
fn golden_decode() {
    for c in golden::cases("inform/decode.jsonl") {
        let packet = unhex(c.input["packet"].as_str().unwrap()).unwrap();
        let got = match decode(&packet, c.input["key"].as_str().unwrap()) {
            Ok((h, v)) => json!({"flags":h.flags,"plain":hex(&v),"error":""}),
            Err(e) => json!({"flags":0,"plain":"","error":e.to_string()}),
        };
        assert_eq!(got, c.output, "{}", c.name);
    }
}

#[test]
fn golden_encode() {
    for c in golden::cases("inform/encode.jsonl") {
        let bytes = |field: &str| unhex(c.input[field].as_str().unwrap()).unwrap();
        let mode = if c.input["cipher"] == "cbc" { Cipher::Cbc } else { Cipher::Gcm };
        let key = c.input["key"].as_str().unwrap();
        let plain = bytes("plain");
        let go = unhex(c.output["packet"].as_str().unwrap()).unwrap();
        let rust = encode(&bytes("mac"), key, mode, &plain, Some(&bytes("iv"))).unwrap();
        let (mut h, got) = decode(&rust, key).unwrap();
        assert_eq!(got, plain, "{}", c.name);
        // Zlib representations can differ. The exact same compressed
        // bytes must give the same header, padding, ciphertext and tag.
        let (expected, compressed) = open(&go, key).unwrap();
        assert_eq!(hex(&compressed), c.output["zlib"], "{}", c.name);
        assert_eq!(inflate(&compressed, MAX_BODY_SIZE).unwrap(), plain);
        h.payload_len = expected.payload_len;
        assert_eq!(h, expected, "{}", c.name);
        assert_eq!(
            seal(h, &parse_key(key).unwrap(), mode, [&[0; HEADER_LEN][..], &compressed].concat()).unwrap(),
            go,
            "{}",
            c.name
        );
    }
}

#[test]
fn interop_write() {
    let Some(dir) = std::env::var_os("INFORM_INTEROP_OUT").filter(|d| !d.is_empty()) else { return };
    for (name, mode, key) in
        [("pending-cbc", Cipher::Cbc, DEFAULT_KEY_HEX), ("adopted-gcm", Cipher::Gcm, ADOPTED)]
    {
        let packet = encode(&MAC, key, mode, INFO, None).unwrap();
        fs::write(std::path::Path::new(&dir).join(format!("{name}.bin")), packet).unwrap();
    }
}

#[test]
fn interop_read() {
    let Some(dir) = std::env::var_os("INFORM_INTEROP_IN").filter(|d| !d.is_empty()) else { return };
    let mut count = 0;
    for file in fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|f| f.file_name().to_string_lossy().ends_with(".reply.bin"))
    {
        let packet = fs::read(file.path()).unwrap();
        assert!([DEFAULT_KEY_HEX, ADOPTED].iter().any(|key| decode(&packet, key)
            .is_ok_and(|(_, data)| serde_json::from_slice::<Value>(&data).is_ok_and(|v| v.is_object()))));
        count += 1;
    }
    assert!(count > 0, "no *.reply.bin files");
}
