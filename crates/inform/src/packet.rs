// SPDX-License-Identifier: GPL-2.0-or-later

use aes::{
    cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit},
    Aes128,
};
use aes_gcm::{
    aead::{consts::U16, AeadInOut},
    AesGcm, KeyInit,
};
use base::{bail, err, rand, Result};
use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};
use std::io::Write;

type Gcm = AesGcm<Aes128, U16>;

pub const MAGIC: u32 = u32::from_be_bytes(*b"TNBU");
pub const HEADER_LEN: usize = 40;
pub const DATA_VERSION: u32 = 1;
// The controller does not dispatch on this. Devices send 0.
pub const PACKET_VERSION: u32 = 0;
pub const MAX_BODY_SIZE: usize = 10 << 20;
pub const FLAG_ENCRYPTED: u16 = 1;
pub const FLAG_ZLIB: u16 = 2;
pub const FLAG_SNAPPY: u16 = 4;
pub const FLAG_GCM: u16 = 8;
/// MD5("ubnt"), the public factory key.
pub const DEFAULT_KEY_HEX: &str = "ba86f2bbe107c7c57eb5f2690775c712";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Cipher {
    #[default]
    Cbc,
    Gcm,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub mac: [u8; 6],
    pub flags: u16,
    pub iv: [u8; 16],
    pub data_version: u32,
    pub payload_len: u32,
}

impl Header {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(MAGIC.to_be_bytes());
        out.extend(self.version.to_be_bytes());
        out.extend(self.mac);
        out.extend(self.flags.to_be_bytes());
        out.extend(self.iv);
        out.extend(self.data_version.to_be_bytes());
        out.extend(self.payload_len.to_be_bytes());
    }
}

pub fn parse_header(body: &[u8]) -> Result<(Header, &[u8])> {
    if body.len() > MAX_BODY_SIZE {
        bail!("inform: body too large")
    }
    let short = || err!("inform: body too short ({} bytes)", body.len());
    let (mut bytes, rest) = body.split_at_checked(HEADER_LEN).ok_or_else(short)?;
    fn field<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
        let (value, rest) = bytes.split_first_chunk().ok_or_else(|| err!("inform: incomplete header"))?;
        *bytes = rest;
        Ok(*value)
    }
    let magic = u32::from_be_bytes(field(&mut bytes)?);
    if magic != MAGIC {
        bail!("inform: bad magic 0x{magic:08x}")
    }
    let h = Header {
        version: u32::from_be_bytes(field(&mut bytes)?),
        mac: field(&mut bytes)?,
        flags: u16::from_be_bytes(field(&mut bytes)?),
        iv: field(&mut bytes)?,
        data_version: u32::from_be_bytes(field(&mut bytes)?),
        payload_len: u32::from_be_bytes(field(&mut bytes)?),
    };
    if h.data_version != DATA_VERSION {
        bail!("inform: data version {} not supported", h.data_version)
    }
    let payload = rest
        .get(..h.payload_len as usize)
        .ok_or_else(|| err!("inform: payload length {} exceeds body ({})", h.payload_len, rest.len()))?;
    Ok((h, payload))
}

/// A 32-digit hex authkey is the AES key itself.
pub fn parse_key(hex_key: &str) -> Result<[u8; 16]> {
    if let Some(b) = hex_key.bytes().find(|b| !b.is_ascii_hexdigit()) {
        let ch = char::from(b);
        let suffix =
            if ch.is_control() || matches!(b, 160 | 173) { String::new() } else { format!(" '{ch}'") };
        bail!("inform: key is not hex: encoding/hex: invalid byte: U+{b:04X}{suffix}")
    }
    if !hex_key.len().is_multiple_of(2) {
        bail!("inform: key is not hex: encoding/hex: odd length hex string")
    }
    if hex_key.len() != 32 {
        bail!("inform: key must be 16 bytes, got {}", hex_key.len() / 2)
    }
    let mut key = [0; 16];
    for (out, &[a, b]) in key.iter_mut().zip(hex_key.as_bytes().as_chunks::<2>().0) {
        let digit = |b: u8| char::from(b).to_digit(16).and_then(|n| u8::try_from(n).ok()).unwrap_or_default();
        *out = digit(a) << 4 | digit(b);
    }
    Ok(key)
}

pub fn encode(mac: &[u8], key_hex: &str, cipher: Cipher, plain: &[u8], iv: Option<&[u8]>) -> Result<Vec<u8>> {
    let key = parse_key(key_hex)?;
    let iv = match iv {
        None => rand::bytes()?,
        Some(v) => v.try_into().map_err(|_| err!("inform: IV must be 16 bytes, got {}", v.len()))?,
    };
    let mac = mac.try_into().map_err(|_| err!("inform: MAC must be 6 bytes, got {}", mac.len()))?;
    let mut writer = ZlibEncoder::new(vec![0; HEADER_LEN], Compression::default());
    writer.write_all(plain)?;
    let compressed = writer.finish()?;
    seal(
        Header {
            version: PACKET_VERSION,
            mac,
            flags: FLAG_ENCRYPTED | FLAG_ZLIB,
            iv,
            data_version: DATA_VERSION,
            payload_len: 0,
        },
        &key,
        cipher,
        compressed,
    )
}

fn seal(mut h: Header, key: &[u8; 16], cipher: Cipher, mut out: Vec<u8>) -> Result<Vec<u8>> {
    // The encoder reserved the first 40 bytes. Encrypt its output in place.
    let data_len = out.len().checked_sub(HEADER_LEN).ok_or_else(|| err!("inform: incomplete header"))?;
    let extra = match cipher {
        Cipher::Cbc => 16usize.saturating_sub(data_len % 16),
        Cipher::Gcm => {
            h.flags |= FLAG_GCM;
            16
        }
    };
    let len = data_len.checked_add(extra).ok_or_else(|| err!("inform: body too large"))?;
    h.payload_len = u32::try_from(len).map_err(|_| err!("inform: body too large"))?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    h.write(&mut header);
    out.get_mut(..HEADER_LEN).ok_or_else(|| err!("inform: incomplete header"))?.copy_from_slice(&header);
    match cipher {
        Cipher::Cbc => {
            out.resize(out.len().saturating_add(extra), 0);
            let block = out.get_mut(HEADER_LEN..).ok_or_else(|| err!("inform: incomplete header"))?;
            cbc::Encryptor::<Aes128>::new(key.into(), (&h.iv).into())
                .encrypt_padded::<Pkcs7>(block, data_len)
                .map_err(|_| err!("inform: CBC padding"))?;
        }
        Cipher::Gcm => {
            // The whole header, including the length with tag, is authenticated.
            let (aad, payload) =
                out.split_at_mut_checked(HEADER_LEN).ok_or_else(|| err!("inform: incomplete header"))?;
            let tag = Gcm::new(key.into())
                .encrypt_inout_detached((&h.iv).into(), aad, payload.into())
                .map_err(|_| err!("inform: GCM seal"))?;
            out.extend(tag);
        }
    }
    Ok(out)
}

pub fn decode(body: &[u8], key_hex: &str) -> Result<(Header, Vec<u8>)> {
    let (h, mut data) = open(body, key_hex)?;
    if h.flags & FLAG_SNAPPY != 0 {
        bail!("inform: snappy payloads not supported (U7PG2 6.8.2 never sends them)")
    }
    if h.flags & FLAG_ZLIB != 0 {
        data = inflate(&data, MAX_BODY_SIZE * 4)?;
    }
    Ok((h, data))
}

fn open(body: &[u8], key_hex: &str) -> Result<(Header, Vec<u8>)> {
    let (h, payload) = parse_header(body)?;
    // An unencrypted packet proves nothing about its sender.
    if h.flags & (FLAG_GCM | FLAG_ENCRYPTED) == 0 {
        bail!("inform: packet is not encrypted")
    }
    let key = parse_key(key_hex)?;
    let mut data = payload.to_vec();
    if h.flags & FLAG_GCM != 0 {
        let aad = body.get(..HEADER_LEN).ok_or_else(|| err!("inform: incomplete header"))?;
        Gcm::new((&key).into()).decrypt_in_place((&h.iv).into(), aad, &mut data).map_err(|_| {
            err!("inform: GCM open (wrong key or tampered): cipher: message authentication failed")
        })?;
    } else {
        if data.is_empty() || !data.len().is_multiple_of(16) {
            bail!("inform: CBC payload length {} not a block multiple", data.len())
        }
        let n = cbc::Decryptor::<Aes128>::new((&key).into(), (&h.iv).into())
            .decrypt_padded::<Pkcs7>(&mut data)
            .map_err(|_| err!("inform: bad PKCS#7 padding (wrong key?)"))?
            .len();
        data.truncate(n);
    }
    Ok((h, data))
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    // Even with all bytes 255 and both sums at 65520 these fit in u32.
    for block in data.chunks(5552) {
        for &byte in block {
            a = a.wrapping_add(u32::from(byte));
            b = b.wrapping_add(a);
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

// Check the wrapper ourselves. A truncated zlib stream must fail even if
// the inflater already returned all the plaintext.
fn inflate(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    let short = || err!("inform: zlib (wrong key?): unexpected EOF");
    let (header, mut stream) = data.split_first_chunk::<2>().ok_or_else(short)?;
    let [cm, flags] = *header;
    if cm & 15 != 8 || cm >> 4 > 7 || u16::from_be_bytes(*header) % 31 != 0 {
        bail!("inform: zlib (wrong key?): zlib: invalid header")
    }
    if flags & 32 != 0 {
        let (id, rest) = stream.split_first_chunk::<4>().ok_or_else(short)?;
        if u32::from_be_bytes(*id) != 1 {
            bail!("inform: zlib (wrong key?): zlib: invalid dictionary")
        }
        stream = rest;
    }
    let mut inflater = Decompress::new(false);
    let mut plain = Vec::new();
    let eof = || err!("inform: zlib: unexpected EOF");
    while plain.len() < limit {
        let consumed = inflater.total_in();
        let start = plain.len();
        // Grow from a small reply up to the exact limit. Letting Vec double
        // from 32 to 64 MiB would waste 24 MiB on a small router.
        if start == plain.capacity() {
            let next = start.saturating_mul(2).max(4096).min(limit);
            plain
                .try_reserve_exact(next.saturating_sub(start))
                .map_err(|_| err!("inform: zlib: out of memory"))?;
        }
        plain.resize(plain.capacity().min(limit).min(start.saturating_add(32 << 10)), 0);
        let status = inflater
            .decompress(
                stream.get(usize::try_from(consumed).map_err(|_| eof())?..).ok_or_else(eof)?,
                plain.get_mut(start..).ok_or_else(eof)?,
                FlushDecompress::None,
            )
            .map_err(|_| err!("inform: zlib: flate: corrupt input before offset {}", inflater.total_in()))?;
        plain.truncate(usize::try_from(inflater.total_out()).map_err(|_| eof())?);
        if status == Status::StreamEnd {
            let sum = stream
                .get(usize::try_from(inflater.total_in()).map_err(|_| eof())?..)
                .and_then(|b| b.first_chunk())
                .ok_or_else(eof)?;
            if u32::from_be_bytes(*sum) != adler32(&plain) {
                bail!("inform: zlib: zlib: invalid checksum")
            }
            break;
        }
        if consumed == inflater.total_in() && start == plain.len() {
            return Err(eof());
        }
    }
    Ok(plain)
}

#[cfg(test)]
#[path = "packet_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "robust_tests.rs"]
mod robust_tests;
