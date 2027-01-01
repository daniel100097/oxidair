// SPDX-License-Identifier: GPL-2.0-or-later

use base::{bail, err, ignore, quote, Result};
use std::net::UdpSocket;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;

pub const PORT: u16 = 10001;
pub const MULTICAST: Ipv4Addr = Ipv4Addr::new(233, 89, 188, 1);

#[derive(Clone, Debug, Default)]
pub struct Announcement {
    pub mac: Vec<u8>,
    pub ip: Option<IpAddr>,
    pub hostname: String,
    pub model: String,
    pub version: String,
    pub uptime: u32,
    pub seq: u32,
    pub ssh_port: i64,
}

impl Announcement {
    /// UniFi Network lists version 2 packets only with a source MAC and
    /// rising sequence. It adopts on the port in TLV 0x1C.
    pub fn packet(&self) -> Result<Vec<u8>> {
        let (6, Some(IpAddr::V4(ip))) = (self.mac.len(), self.ip.map(|ip| ip.to_canonical())) else {
            bail!("discovery: needs a 6 byte MAC and an IPv4 address")
        };
        let port = u16::try_from(self.ssh_port).unwrap_or_default();
        if self.seq == 0 || port == 0 || self.model.is_empty() {
            bail!("discovery: needs a sequence number, a model and the adoption port")
        }
        let too_long = || err!("discovery: packet too long");
        let mut out = vec![2, 6, 0, 0];
        let mut tlv = |kind: u8, data: &[u8]| -> Result<()> {
            if out.len().saturating_add(3).saturating_add(data.len()) > 65535 + 4 {
                return Err(too_long());
            }
            out.push(kind);
            out.extend(u16::try_from(data.len()).map_err(|_| too_long())?.to_be_bytes());
            out.extend(data);
            Ok(())
        };
        tlv(0x01, &self.mac)?;
        tlv(0x02, &[self.mac.as_slice(), &ip.octets()].concat())?;
        tlv(0x0a, &self.uptime.to_be_bytes())?;
        if !self.hostname.is_empty() {
            tlv(0x0b, self.hostname.as_bytes())?;
        }
        tlv(0x0c, self.model.as_bytes())?;
        tlv(0x12, &self.seq.to_be_bytes())?;
        tlv(0x13, &self.mac)?;
        tlv(0x15, self.model.as_bytes())?;
        if !self.version.is_empty() {
            tlv(0x16, self.version.as_bytes())?;
        }
        tlv(0x17, &1u32.to_be_bytes())?; // factory state
        tlv(0x1c, &port.to_be_bytes())?;
        let size = u16::try_from(out.len().saturating_sub(4)).map_err(|_| too_long())?;
        out.get_mut(2..4)
            .ok_or_else(|| err!("discovery: missing header"))?
            .copy_from_slice(&size.to_be_bytes());
        Ok(out)
    }
}

pub struct Sender(UdpSocket);
impl Sender {
    /// Use the AP's own address for both destinations and port 10001 if
    /// available. Drop closes the socket.
    #[expect(unsafe_code, reason = "std has no IP_MULTICAST_IF setter")]
    pub fn new(ip: IpAddr) -> Result<Self> {
        let IpAddr::V4(ip) = ip.to_canonical() else { bail!("discovery: needs the AP's IPv4 address") };
        let sock = UdpSocket::bind((ip, PORT)).or_else(|_| UdpSocket::bind((ip, 0)))?;
        ignore(sock.set_broadcast(true));
        ignore(sock.set_multicast_ttl_v4(1));
        let addr = libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) };
        // SAFETY: sock stays open and addr is an in_addr in network byte
        // order, readable for exactly the size passed to setsockopt.
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MULTICAST_IF,
                std::ptr::from_ref(&addr).cast(),
                libc::socklen_t::try_from(size_of_val(&addr))
                    .map_err(|_| err!("discovery: invalid address size"))?,
            );
        }
        Ok(Self(sock))
    }

    /// Always try both. Either destination suffices.
    pub fn send(&self, a: &Announcement) -> Result<()> {
        let packet = a.packet()?;
        let broadcast = self.0.send_to(&packet, (Ipv4Addr::BROADCAST, PORT));
        let multicast = self.0.send_to(&packet, (MULTICAST, PORT));
        broadcast.or(multicast)?;
        Ok(())
    }
}

fn split_list(from: &str) -> impl Iterator<Item = &str> {
    from.split([',', ' ', '\t']).filter(|s| !s.is_empty())
}

fn network(entry: &str) -> Option<(IpAddr, u8)> {
    let (host, prefix) = entry.split_once('/').map_or((entry, None), |(a, b)| (a, Some(b)));
    let ip = host.parse::<IpAddr>().ok()?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match prefix {
        None => width,
        Some(p) if p.bytes().all(|c| c.is_ascii_digit()) => p.parse::<u8>().ok()?,
        _ => return None,
    };
    (bits <= width).then_some((ip, bits))
}

fn contains((addr, bits): (IpAddr, u8), ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    match (addr, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(bits),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(bits),
        (IpAddr::V6(a), IpAddr::V4(b)) if bits >= 96 => {
            a.to_ipv4_mapped().is_some_and(|v4| contains((v4.into(), bits.saturating_sub(96)), b.into()))
        }
        _ => false,
    }
}

/// Any explicit list replaces the LAN rule, even a list with no valid entries.
pub fn allowed(host: &str, from: &str, own: Option<(IpAddr, u8)>) -> bool {
    let Ok(ip) = host.parse::<IpAddr>() else { return false };
    let mut list = split_list(from).peekable();
    if list.peek().is_none() {
        return own.is_some_and(|net| contains(net, ip));
    }
    list.filter_map(network).any(|net| contains(net, ip))
}

pub fn check_from(from: &str) -> Result<()> {
    for entry in split_list(from) {
        if network(entry).is_none() {
            bail!("discovery: {} is not an address or a network (192.0.2.10 or 192.0.2.0/24)", quote(entry))
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "discovery_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "robust_tests.rs"]
mod robust_tests;
