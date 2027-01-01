// SPDX-License-Identifier: GPL-2.0-or-later

//! UniFi encrypted remote syslog (UniFi Network 10.6.109, RemoteLoggerServer
//! on UDP 5514; docs/internals.md). One datagram per message:
//!
//! ```text
//! 0  4  magic AB CD DC BA
//! 4  1  0x01
//! 5  4  00 00 00 01
//! 9  8  device hash_id (the 16 hex chars the AP reports in its inform)
//! 17 12 GCM nonce (random)
//! 29 n  AES-256-GCM(key = hex(syslog.remote.key), AAD = bytes 0..28) || tag
//! ```
//!
//! The plaintext is a syslog line; the controller writes it to
//! logs/remote/<ip>_<mac>.log.

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base::text::{hex, unhex};
use base::{err, rand, Result};

const MAGIC: [u8; 9] = [0xAB, 0xCD, 0xDC, 0xBA, 0x01, 0, 0, 0, 1];
const SYSLOG_HEADER: usize = 29;
const TAG: usize = 16;

/// The controller's receive buffer.
pub const MAX_SYSLOG_DATAGRAM: usize = 4096;

/// A random device hash_id in the controller's format (16 hex, not all zero).
pub fn new_hash_id() -> Result<String> {
    loop {
        let id = rand::bytes::<8>()?;
        if id != [0; 8] {
            return Ok(hex(&id));
        }
    }
}

/// Builds one encrypted syslog datagram.
pub fn seal_syslog(key_hex: &str, hash_id: &str, msg: &[u8]) -> Result<Vec<u8>> {
    seal(key_hex, hash_id, msg, rand::bytes()?)
}

pub(crate) fn seal(key_hex: &str, hash_id: &str, msg: &[u8], nonce: [u8; 12]) -> Result<Vec<u8>> {
    let gcm = cipher(key_hex).ok_or_else(|| err!("syslog key: want 64 hex characters"))?;
    let id =
        unhex(hash_id).filter(|id| id.len() == 8).ok_or_else(|| err!("hash_id: want 16 hex characters"))?;
    let msg = msg.get(..MAX_SYSLOG_DATAGRAM - SYSLOG_HEADER - TAG).unwrap_or(msg);
    let header = [&MAGIC[..], &id, &nonce].concat();
    let mut body = msg.to_vec();
    gcm.encrypt_in_place(&Nonce::from(nonce), &header, &mut body)
        .map_err(|_| err!("syslog: message too long"))?;
    Ok([header, body].concat())
}

/// The controller's side (for tests): the hash_id and the message.
pub fn open_syslog(key_hex: &str, d: &[u8]) -> Result<(String, Vec<u8>)> {
    let bad = || err!("bad key or datagram");
    let gcm = cipher(key_hex).ok_or_else(bad)?;
    let (header, sealed) = d.split_at_checked(SYSLOG_HEADER).ok_or_else(bad)?;
    let (id, nonce) = header
        .strip_prefix(&MAGIC)
        .and_then(|h| h.split_at_checked(8))
        .ok_or_else(|| err!("not an encrypted syslog datagram"))?;
    let mut msg = sealed.to_vec();
    let nonce = Nonce::try_from(nonce).map_err(|_| bad())?;
    gcm.decrypt_in_place(&nonce, header, &mut msg)
        .map_err(|_| err!("cipher: message authentication failed"))?;
    Ok((hex(id), msg))
}

fn cipher(key_hex: &str) -> Option<Aes256Gcm> {
    Aes256Gcm::new_from_slice(&unhex(key_hex)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_syslog() {
        let key = "0123456789abcdef".repeat(4);
        let id = new_hash_id().unwrap();
        assert_eq!(id.len(), 16);
        let msg =
            b"<30>Nov 13 00:40:00 OnHub U7PG2,085566770001,6.8.2.15592: hostapd: phy1-ap0: AP-STA-CONNECTED";
        let mut d = seal_syslog(&key, &id, msg).unwrap();
        assert_eq!(d[..9], [0xAB, 0xCD, 0xDC, 0xBA, 1, 0, 0, 0, 1]);
        assert_eq!(open_syslog(&key, &d).unwrap(), (id.clone(), msg.to_vec()));
        d[20] ^= 1; // the nonce is in the AAD: any header change must fail
        assert!(open_syslog(&key, &d).is_err(), "tampered header accepted");
        let big = seal_syslog(&key, &id, &[b'x'; 9000]).unwrap();
        assert_eq!(big.len(), MAX_SYSLOG_DATAGRAM);
        for short in 0..d.len() {
            assert!(open_syslog(&key, &d[..short]).is_err());
        }
        for (key, id) in [("", id.as_str()), (key.split_at(1).1, &id), (&key, ""), (&key, "0123456789abcdeg")]
        {
            assert!(seal_syslog(key, id, msg).is_err());
        }
    }
}
