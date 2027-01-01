// SPDX-License-Identifier: GPL-2.0-or-later

//! Guest portal on an AP (UniFi Network 10.6, guest manager): after a portal
//! login the controller does not push authorize-guest; it sends the guest's
//! browser to http://<AP>:8882/redirect?ec=<cookie>. The cookie is the guest
//! context as JSON + "\n", AES-128-CBC/PKCS5 with key = IV = hex(guest_token),
//! base64url without padding. The AP reports guest_token in its inform; the
//! controller copies it to the device record. See docs/internals.md.

use crate::session::is_mac;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::Aes128;
use base::json;
use base::text::{hex, unhex};
use base::{bail, err, quote, rand, Result};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Where UniFi APs take the redirect ("portal.redirector.port.wired").
pub const PORTAL_PORT: u16 = 8882;

const BLOCK: usize = 16;

/// A random token in the controller's format (16 bytes, 32 upper-case hex).
/// Secret: it decrypts the portal cookies for this AP.
pub fn new_guest_token() -> Result<String> {
    Ok(hex(&rand::bytes::<BLOCK>()?).to_uppercase())
}

fn token_key(token: &str) -> Result<[u8; BLOCK]> {
    unhex(token).and_then(|k| k.try_into().ok()).ok_or_else(|| err!("bad guest token"))
}

/// Opens an encrypted portal cookie. AES-CBC does not show that a cookie was
/// altered, so its text is parsed strictly. The errors are for the log of the
/// AP only, never for the sender.
pub fn decrypt_ec(token: &str, ec: &str) -> Result<Map<String, Value>> {
    if ec.is_empty() || ec.len() > 4096 {
        bail!("invalid cookie length");
    }
    let key = token_key(token)?;
    let mut raw = base64url_decode(ec.trim_end_matches('=')).map_err(|e| e.context("ec"))?;
    if raw.is_empty() || raw.len() % BLOCK != 0 {
        bail!("ec: not whole AES blocks");
    }
    let text = cbc::Decryptor::<Aes128>::new(&key.into(), &key.into())
        .decrypt_padded::<Pkcs7>(&mut raw)
        .map_err(|_| err!("ec: bad padding (wrong token?)"))?;
    strict_object(text).map_err(|e| e.context("ec"))
}

/// Reads b as exactly one JSON object. Unlike a plain decoder it refuses bytes
/// that are not UTF-8 and a key that comes twice: An altered cookie is likely
/// to have them, the controller's never does.
fn strict_object(b: &[u8]) -> Result<Map<String, Value>> {
    /// The flag tells a key that comes twice from bad JSON.
    struct Once<'a>(&'a mut bool);
    impl<'de> Visitor<'de> for Once<'_> {
        type Value = Map<String, Value>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
            let mut m = Map::new();
            while let Some(k) = fields.next_key::<String>()? {
                if m.contains_key(&k) {
                    *self.0 = true;
                    return Err(serde::de::Error::custom("twice"));
                }
                m.insert(k, fields.next_value()?);
            }
            Ok(m)
        }
    }
    if std::str::from_utf8(b).is_err() {
        bail!("not UTF-8");
    }
    let text = json::repair(b); // half a surrogate pair in an escape
    if !text.trim_start_matches([' ', '\t', '\r', '\n']).starts_with('{') {
        bail!("not a JSON object");
    }
    let mut d = serde_json::Deserializer::from_str(&text);
    let mut twice = false;
    let m = match d.deserialize_map(Once(&mut twice)) {
        Ok(m) => m,
        Err(_) if twice => bail!("a JSON key comes twice"),
        Err(_) => bail!("bad JSON"),
    };
    d.end().map_err(|_| err!("text after the JSON object"))?;
    Ok(m)
}

/// The controller's side (for tests).
pub fn encrypt_ec(token: &str, m: &Map<String, Value>) -> Result<String> {
    let text = json::marshal(&Value::Object(m.clone())) + "\n";
    encrypt(token, text.as_bytes())
}

pub(crate) fn encrypt(token: &str, text: &[u8]) -> Result<String> {
    let key = token_key(token)?;
    let sealed = cbc::Encryptor::<Aes128>::new(&key.into(), &key.into()).encrypt_padded_vec::<Pkcs7>(text);
    let text = base::text::base64(&sealed);
    Ok(text.trim_end_matches('=').replace('+', "-").replace('/', "_"))
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The URL alphabet without padding. Line ends are skipped, bits left over at
/// the end are not looked at.
fn base64url_decode(s: &str) -> Result<Vec<u8>> {
    let corrupt = |at: usize| err!("illegal base64 data at input byte {at}");
    let mut sixes: Vec<u32> = Vec::with_capacity(s.len());
    for (at, b) in s.bytes().enumerate().filter(|(_, b)| !matches!(b, b'\r' | b'\n')) {
        let six = (0..).zip(B64URL).find(|(_, x)| **x == b).map(|(six, _)| six);
        sixes.push(six.ok_or_else(|| corrupt(at))?);
    }
    let mut out = Vec::with_capacity(s.len());
    for group in sixes.chunks(4) {
        if group.len() == 1 {
            return Err(corrupt(s.len().saturating_sub(1)));
        }
        let bits = (0..4).fold(0u32, |n, i| n << 6 | group.get(i).copied().unwrap_or(0));
        out.extend(bits.to_be_bytes().iter().skip(1).take(group.len().saturating_sub(1)));
    }
    Ok(out)
}

/// What the AP needs from a cookie.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortalGuest {
    pub mac: String,
    /// unix seconds
    pub expire: i64,
    /// where the guest wanted to go
    pub url: String,
}

/// Validates a decrypted cookie: it must name this AP and a client MAC, and
/// carry an expiry in the future.
pub fn parse_portal_guest(m: &Map<String, Value>, ap_mac: &str, now: i64) -> Result<PortalGuest> {
    let s = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or_default();
    let short = |v: &str| quote(v.chars().take(40).collect::<String>()); // %.40q
    if !is_mac(s("mac")) {
        bail!("cookie mac {}", short(s("mac")));
    }
    if !s("ap").eq_ignore_ascii_case(ap_mac) {
        bail!("cookie is for AP {}, not {ap_mac}", short(s("ap")));
    }
    let mut expire = match m.get("expire") {
        Some(Value::Number(n)) => {
            let v = n.as_f64().unwrap_or(f64::NAN);
            let whole = json::int(v).filter(|_| v.fract() == 0.0 && v.abs() <= 1e15);
            whole.ok_or_else(|| err!("cookie expiry {}", float(v)))?
        }
        Some(Value::String(v)) => {
            // parse takes a sign, which does not belong here
            let n = v
                .parse::<i64>()
                .ok()
                .filter(|n| v.bytes().all(|b| b.is_ascii_digit()) && *n <= 1_000_000_000_000_000);
            n.ok_or_else(|| err!("cookie expiry {}", short(v)))?
        }
        _ => bail!("cookie without expiry"),
    };
    if expire > 1_000_000_000_000 {
        expire /= 1000; // milliseconds
    }
    if expire <= now {
        bail!("cookie expired ({expire})");
    }
    Ok(PortalGuest { mac: s("mac").to_ascii_lowercase(), expire, url: s("url").into() })
}

/// The shortest digits, an exponent of two digits below 1e-4 and from 1e6.
fn float(f: f64) -> String {
    let s = format!("{f:e}");
    match s.split_once('e').and_then(|(m, e)| Some((m, e.parse::<i32>().ok()?))) {
        Some((m, e)) if f != 0.0 && !(-4..6).contains(&e) => {
            format!("{m}e{}{:02}", if e < 0 { '-' } else { '+' }, e.unsigned_abs())
        }
        _ => format!("{f}"),
    }
}

#[cfg(test)]
#[path = "portal_tests.rs"]
mod tests;
