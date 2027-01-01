// SPDX-License-Identifier: GPL-2.0-or-later

use crate::MAC;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use base::{bail, err, Dur, Result, Time};
use subtle::ConstantTimeEq;

pub const ROAM_GROUP: MAC = MAC([1, 0x80, 0xc2, 0, 0, 0x1c]);
pub const ROAM_MAX_AGE: Dur = Dur::secs(60);
// The daemon tolerates this much difference from the controller's clock.
pub const ROAM_MAX_AHEAD: Dur = Dur::secs(30);
const MAGIC: [u8; 4] = [0x01, 0xf0, 0x1a, 0x00];

#[derive(Clone, Copy, Debug)]
pub struct Roam {
    pub bssid: MAC,
    pub wlan: [u8; 2],
    pub client: MAC,
    pub time: Time,
}

pub fn roam_header(p: &[u8]) -> Option<(MAC, [u8; 2])> {
    if p.len() < 64 {
        return None;
    }
    let (bssid, rest) = p.strip_prefix(&MAGIC)?.split_first_chunk()?;
    Some((MAC(*bssid), *rest.first_chunk()?))
}

pub fn parse_roam(p: &[u8], key: &[u8]) -> Result<Roam> {
    let bad = || err!("not a roam announcement");
    let (bssid, wlan) = roam_header(p).ok_or_else(bad)?;
    let plain = key_unwrap(key, p.get(12..44).ok_or_else(bad)?)?;
    let (stamp, rest) = plain.split_first_chunk().ok_or_else(bad)?;
    let time = Time::unix(u32::from_le_bytes(*stamp).into());
    Ok(Roam { bssid, wlan, client: MAC(*rest.first_chunk().ok_or_else(bad)?), time })
}

impl Roam {
    /// Only the timestamp and client address are wrapped. Both reserved
    /// regions are zero, as on a UniFi AP.
    pub fn bytes(&self, key: &[u8]) -> Result<Vec<u8>> {
        // The wire counter wraps at 32 bits.
        let [a, b, c, d, ..] = self.time.as_unix().to_le_bytes();
        let stamp = [a, b, c, d];
        let plain = [stamp.as_slice(), &self.client.0, &[0; 14]].concat();
        let wrapped = key_wrap(key, &plain)?;
        Ok([MAGIC.as_slice(), &self.bssid.0, &self.wlan, &wrapped, &[0; 20]].concat())
    }
}

// RFC 3394 operates on big-endian 64-bit words, independent of both the
// host and the little-endian timestamp in the announcement.
const IV: u64 = 0xa6a6_a6a6_a6a6_a6a6;
enum Cipher {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}
impl Cipher {
    fn new(key: &[u8]) -> Result<Self> {
        let bad = || err!("crypto/aes: invalid key size {}", key.len());
        match key.len() {
            16 => aes::Aes128::new_from_slice(key).map(Self::A128).map_err(|_| bad()),
            24 => aes::Aes192::new_from_slice(key).map(Self::A192).map_err(|_| bad()),
            32 => aes::Aes256::new_from_slice(key).map(Self::A256).map_err(|_| bad()),
            _ => Err(bad()),
        }
    }
    fn block(&self, a: u64, r: &mut [u8; 8], decrypt: bool) -> u64 {
        let mut b = aes::Block::default();
        let (left, right) = b.as_mut_slice().split_at_mut(8);
        left.copy_from_slice(&a.to_be_bytes());
        right.copy_from_slice(r);
        match self {
            Self::A128(c) => {
                if decrypt {
                    c.decrypt_block(&mut b);
                } else {
                    c.encrypt_block(&mut b);
                }
            }
            Self::A192(c) => {
                if decrypt {
                    c.decrypt_block(&mut b);
                } else {
                    c.encrypt_block(&mut b);
                }
            }
            Self::A256(c) => {
                if decrypt {
                    c.decrypt_block(&mut b);
                } else {
                    c.encrypt_block(&mut b);
                }
            }
        }
        let (left, right) = b.as_slice().split_at(8);
        r.copy_from_slice(right);
        u64::from_be_bytes(left.try_into().unwrap_or_default())
    }
}

fn key_wrap(key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let c = Cipher::new(key)?;
    if plain.len() < 16 || !plain.len().is_multiple_of(8) {
        bail!("key wrap: the data must be a multiple of 8 bytes, 16 or more")
    }
    let mut out = [IV.to_be_bytes().as_slice(), plain].concat();
    let (head, rest) = out.split_first_chunk_mut::<8>().ok_or_else(|| err!("key wrap: bad length"))?;
    let (words, _) = rest.as_chunks_mut::<8>();
    let mut a = IV;
    let mut t = 0u64;
    for _ in 0..6 {
        for word in &mut *words {
            t = t.wrapping_add(1);
            a = c.block(a, word, false) ^ t;
        }
    }
    *head = a.to_be_bytes();
    Ok(out)
}

fn key_unwrap(key: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
    let c = Cipher::new(key)?;
    let Some((head, rest)) = wrapped.split_first_chunk() else { bail!("key unwrap: bad length") };
    if rest.len() < 16 || !rest.len().is_multiple_of(8) {
        bail!("key unwrap: bad length")
    }
    let mut out = rest.to_vec();
    let (words, _) = out.as_chunks_mut::<8>();
    let mut a = u64::from_be_bytes(*head);
    let mut t = 6u64.saturating_mul(words.len() as u64);
    for _ in 0..6 {
        for word in words.iter_mut().rev() {
            a = c.block(a ^ t, word, true);
            t = t.wrapping_sub(1);
        }
    }
    if !bool::from(a.ct_eq(&IV)) {
        bail!("key unwrap: wrong key")
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::text::unhex;
    #[test]
    fn rfc3394() {
        let key = unhex("000102030405060708090A0B0C0D0E0F").unwrap();
        let plain = unhex("00112233445566778899AABBCCDDEEFF").unwrap();
        let want = unhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5").unwrap();
        let mut got = key_wrap(&key, &plain).unwrap();
        assert_eq!(got, want);
        assert_eq!(key_unwrap(&key, &got).unwrap(), plain);
        got[3] ^= 1;
        assert!(key_unwrap(&key, &got).is_err());
    }
    #[test]
    fn roam() {
        let key = unhex("00112233445566778899aabbccddeeff").unwrap();
        let r = Roam {
            bssid: MAC([2, 0, 0, 0, 0, 5]),
            wlan: [0xa1, 0xb2],
            client: MAC([2, 0, 0, 0, 0, 1]),
            time: Time::unix(1700000000),
        };
        let p = r.bytes(&key).unwrap();
        assert_eq!(p.len(), 64);
        assert_eq!(p[..12], unhex("01f01a00020000000005a1b2").unwrap());
        assert_eq!(p[44..], [0; 20]);
        let got = parse_roam(&p, &key).unwrap();
        assert_eq!((got.bssid, got.wlan, got.client), (r.bssid, r.wlan, r.client));
        assert!(got.time.same(r.time));
        assert!(parse_roam(&p, &[0xff; 16]).is_err());
        for n in 0..64 {
            assert!(parse_roam(&p[..n], &key).is_err());
        }
        for len in 0..36 {
            let key = vec![0; len];
            assert_eq!(r.bytes(&key).is_ok(), matches!(len, 16 | 24 | 32));
        }
    }
}
