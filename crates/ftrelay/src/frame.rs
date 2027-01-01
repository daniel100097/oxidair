// SPDX-License-Identifier: GPL-2.0-or-later

//! Upstream hostapd uses BSSIDs as Ethernet addresses. UniFi puts them after
//! the packet type instead. The encrypted part stays untouched (rrb-unifi,
//! https://github.com/d-malinowski/unifi-openwrt-roaming).
use base::{err, quote, Result};
use std::fmt;

pub const ETHER_RRB: u16 = 0x88b7;
pub const ETHER_ROAM: u16 = 0x890d;
pub const TYPE_PULL: u8 = 1;
pub const TYPE_RESP: u8 = 2;
pub const TYPE_PUSH: u8 = 3;
pub const TYPE_SEQ_REQ: u8 = 4;
pub const TYPE_SEQ_RESP: u8 = 5;
pub const BROADCAST: MAC = MAC([0xff; 6]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)]
pub struct MAC(pub [u8; 6]);

impl fmt::Display for MAC {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}
impl MAC {
    pub fn unicast(self) -> bool {
        let [first, ..] = self.0;
        first & 1 == 0 && self != MAC::default()
    }
}

pub fn parse_mac(s: &str) -> Result<MAC> {
    base::net::parse_mac(s).map(MAC).ok_or_else(|| err!("not a MAC address: {}", quote(s)))
}
// auth_len counts only the TLVs (type, length and data). A SIV tag must
// still fit after them, even if the rest of the encrypted part is empty.
fn valid_body(b: &[u8]) -> bool {
    let Some((len, b)) = b.split_first_chunk::<2>() else { return false };
    let n = u16::from_le_bytes(*len) as usize;
    let Some((mut tlvs, encrypted)) = b.split_at_checked(n) else { return false };
    if n < 4 || encrypted.len() < 16 {
        return false;
    }
    while !tlvs.is_empty() {
        let Some(([_, _, lo, hi], rest)) = tlvs.split_first_chunk() else { return false };
        let Some(next) = rest.get(u16::from_le_bytes([*lo, *hi]) as usize..) else { return false };
        tlvs = next;
    }
    true
}

fn rrb(p: &[u8]) -> Option<(&[u8; 6], &[u8])> {
    // No jumbo input can make a translation allocate beyond an Ethernet packet.
    if p.len() > u16::MAX as usize {
        return None;
    }
    let (head, rest) = p.split_first_chunk()?;
    matches!(head, [0, 0x13, 0x74, 0, 1, TYPE_PULL..=TYPE_SEQ_RESP]).then_some((head, rest))
}

pub fn is_upstream(p: &[u8]) -> bool {
    rrb(p).is_some_and(|(_, body)| valid_body(body))
}

pub fn to_unifi(p: &[u8], src: MAC, dst: MAC) -> Option<Vec<u8>> {
    let (head, body) = rrb(p)?;
    valid_body(body).then(|| [head.as_slice(), &src.0, &dst.0, body].concat())
}

pub fn from_unifi(p: &[u8]) -> Option<(Vec<u8>, MAC, MAC)> {
    let (head, rest) = rrb(p)?;
    let (src, rest) = rest.split_first_chunk::<6>()?;
    let (dst, body) = rest.split_first_chunk::<6>()?;
    let [first, ..] = src;
    if first & 1 != 0 || !valid_body(body) {
        return None;
    }
    Some(([head.as_slice(), body].concat(), MAC(*src), MAC(*dst)))
}

pub fn frame(dst: MAC, src: MAC, ether_type: u16, payload: &[u8]) -> Vec<u8> {
    [dst.0.as_slice(), &src.0, &ether_type.to_be_bytes(), payload].concat()
}

#[cfg(test)]
pub(crate) fn seq_req() -> Vec<u8> {
    // Three TLVs of lengths 16, 12 and 6, then the 16 byte SIV tag.
    base::text::unhex(concat!(
        "001374000104020000000005ffffffffffff2e00",
        "02001000000102030405060708090a0b0c0d0e0f",
        "04000c00303230303030303030303035",
        "05000600020000000005",
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
    ))
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn translate() {
        let u = seq_req();
        let (up, src, dst) = from_unifi(&u).unwrap();
        assert_eq!(src.to_string(), "02:00:00:00:00:05");
        assert_eq!(dst, BROADCAST);
        assert_eq!(up.len(), u.len() - 12);
        assert_eq!(up[5], TYPE_SEQ_REQ);
        assert!(is_upstream(&up));
        assert!(!is_upstream(&u));
        assert!(from_unifi(&up).is_none());
        assert_eq!(to_unifi(&up, src, dst).unwrap(), u);
    }
    #[test]
    fn translate_rejects() {
        let u = seq_req();
        for n in 0..u.len() {
            assert!(from_unifi(&u[..n]).is_none());
        }
        for (i, v) in [(2, 0x75), (5, 0), (5, 6), (6, 3), (23, 255)] {
            let mut bad = u.clone();
            bad[i] = v;
            assert!(from_unifi(&bad).is_none());
        }
        assert!(to_unifi(&u, MAC::default(), MAC::default()).is_none());
    }
    #[test]
    fn mac_formats() {
        for s in ["02:00:00:00:00:0f", "02-00-00-00-00-0F", "0200.0000.000f", "02000000000f"] {
            assert_eq!(parse_mac(s).unwrap(), MAC([2, 0, 0, 0, 0, 15]));
        }
        for s in ["02:00:00:00-00:0f", "02:00:00:00:00:+f", "0200000000ä", ""] {
            assert!(parse_mac(s).is_err());
        }
    }
}
