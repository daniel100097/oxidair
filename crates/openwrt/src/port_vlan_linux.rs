// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{Port, Snapshot};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(crate) type Ports<'a> = BTreeMap<i64, &'a mut Port>;
const HEADER: usize = 16;
const NDMSG: usize = 12;

impl Snapshot {
    /// Supplement brforward on a filtering bridge, for display only.
    /// Uplink detection continues to use the original FDB.
    pub fn read_port_vlans(&mut self) {
        if !std::fs::read("/sys/class/net/br-lan/bridge/vlan_filtering")
            .is_ok_and(|b| b.first() == Some(&b'1'))
        {
            return;
        }
        let mut ports: Ports<'_> = self
            .ports
            .iter_mut()
            .filter(|p| p.bridge_port > 0 && p.ifindex > 0 && p.switch.is_empty())
            .map(|p| (p.ifindex, p))
            .collect();
        if ports.is_empty() {
            return;
        }
        let Some(fd) = request_fdb() else { return };
        let mut buf = vec![0; 16384];
        for _ in 0..64 {
            let Some(b) = receive(&fd, &mut buf) else { return };
            if datagram(&mut ports, b).is_none() {
                return;
            }
        }
    }
}

#[expect(unsafe_code, reason = "std has no routing netlink socket API")]
fn request_fdb() -> Option<OwnedFd> {
    // SAFETY: socket takes integer arguments only.
    let fd =
        unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return None;
    }
    // SAFETY: socket returned a new descriptor, owned here alone.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let timeout = libc::timeval { tv_sec: 0, tv_usec: 200000 };
    // SAFETY: timeout is a live timeval of the supplied length.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::from_ref(&timeout).cast(),
            libc::socklen_t::try_from(size_of::<libc::timeval>()).ok()?,
        )
    } != 0
    {
        return None;
    }
    // A one-byte rtgenmsg does not work with the bridge dump handler.
    // Send a full ndmsg with the family set to AF_BRIDGE.
    let mut req = Vec::with_capacity(HEADER + NDMSG);
    req.extend_from_slice(&u32::try_from(HEADER + NDMSG).ok()?.to_ne_bytes());
    req.extend_from_slice(&libc::RTM_GETNEIGH.to_ne_bytes());
    req.extend_from_slice(&u16::try_from(libc::NLM_F_REQUEST | libc::NLM_F_DUMP).ok()?.to_ne_bytes());
    req.extend_from_slice(&1u32.to_ne_bytes());
    req.extend_from_slice(&0u32.to_ne_bytes());
    req.push(u8::try_from(libc::AF_BRIDGE).ok()?);
    req.resize(HEADER + NDMSG, 0);
    // SAFETY: all-zero is a valid sockaddr_nl, PID zero selects the kernel.
    let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    to.nl_family = libc::sa_family_t::try_from(libc::AF_NETLINK).ok()?;
    // SAFETY: req and to live through the call and both lengths match.
    let n = unsafe {
        libc::sendto(
            fd,
            req.as_ptr().cast(),
            req.len(),
            0,
            std::ptr::from_ref(&to).cast(),
            libc::socklen_t::try_from(size_of::<libc::sockaddr_nl>()).ok()?,
        )
    };
    (usize::try_from(n).ok()? == req.len()).then_some(socket)
}

#[expect(unsafe_code, reason = "recvfrom supplies the kernel sender PID for netlink")]
fn receive<'a>(fd: &OwnedFd, buf: &'a mut [u8]) -> Option<&'a [u8]> {
    // SAFETY: sockaddr_nl contains only integers and padding.
    let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(size_of::<libc::sockaddr_nl>()).ok()?;
    // SAFETY: both output buffers are writable for their supplied lengths.
    let n = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            std::ptr::from_mut(&mut from).cast(),
            &raw mut len,
        )
    };
    if n <= 0 || len as usize != size_of::<libc::sockaddr_nl>() || from.nl_pid != 0 {
        return None;
    }
    buf.get(..usize::try_from(n).ok()?)
}

fn word(b: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(*b.get(offset..)?.first_chunk()?))
}
fn dword(b: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*b.get(offset..)?.first_chunk()?))
}

pub(crate) fn datagram(ports: &mut Ports<'_>, mut b: &[u8]) -> Option<()> {
    let mut messages = Vec::new();
    while b.len() >= HEADER {
        let n = dword(b, 0)? as usize;
        messages.push((word(b, 4)?, b.get(HEADER..n)?));
        b = b.get((n.checked_add(3)?) & !3..)?;
    }
    for (kind, body) in messages {
        if i32::from(kind) == libc::NLMSG_DONE || i32::from(kind) == libc::NLMSG_ERROR {
            return None;
        }
        if kind == libc::RTM_NEWNEIGH {
            read_fdb_vlan(ports, body);
        }
    }
    Some(())
}

// A MAC can have an entry per VLAN. Prefer the youngest and ignore the
// switch driver's own addresses. Parse everything before updating a port.
fn read_fdb_vlan(ports: &mut Ports<'_>, b: &[u8]) -> Option<()> {
    let (msg, mut attrs) = b.split_at_checked(NDMSG)?;
    if i32::from(*msg.first()?) != libc::AF_BRIDGE
        || *msg.get(10)? & libc::NTF_SELF != 0
        || word(msg, 8)? & libc::NUD_PERMANENT != 0
    {
        return None;
    }
    let port = ports.get_mut(&i64::from(dword(msg, 4)?))?;
    let (mut mac, mut vid, mut age) = (None, 0, 0);
    while attrs.len() >= 4 {
        let n = usize::from(word(attrs, 0)?);
        let value = attrs.get(4..n)?;
        match word(attrs, 2)? {
            libc::NDA_LLADDR if n == 10 => mac = Some(base::net::mac_string(value)),
            libc::NDA_VLAN if n == 6 => vid = i64::from(word(value, 0)?),
            libc::NDA_CACHEINFO if n >= 16 => age = dword(value, 8)?,
            _ => {}
        }
        attrs = attrs.get(((n + 3) & !3)..)?;
    }
    let mac = mac?;
    if (1..=4094).contains(&vid) && port.vlan_age.get(&mac).is_none_or(|&old| age < old) {
        port.vlan_age.insert(mac.clone(), age);
        port.switch_mac_vlan.insert(mac, vid);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FDBEntry;

    fn entry(index: u32, vid: u16, age: u32) -> Vec<u8> {
        let mut b = vec![0; NDMSG];
        b[0] = u8::try_from(libc::AF_BRIDGE).unwrap();
        b[4..8].copy_from_slice(&index.to_ne_bytes());
        let mut attr = |kind: u16, v: &[u8]| {
            b.extend_from_slice(&u16::try_from(v.len().saturating_add(4)).unwrap().to_ne_bytes());
            b.extend_from_slice(&kind.to_ne_bytes());
            b.extend_from_slice(v);
            b.resize(b.len().saturating_add(3) & !3, 0);
        };
        attr(libc::NDA_LLADDR, &[2, 0, 0, 0, 0, 1]);
        let mut cache = [0; 16];
        cache[8..12].copy_from_slice(&age.to_ne_bytes());
        attr(libc::NDA_CACHEINFO, &cache);
        attr(libc::NDA_VLAN, &vid.to_ne_bytes());
        b
    }

    #[test]
    fn wired_fdb_vlan() {
        let mut p = Port { bridge_port: 2, ..Default::default() };
        let mut ports = Ports::from([(4, &mut p)]);
        let b = entry(4, 1, 100);
        for i in 0..b.len() {
            read_fdb_vlan(&mut ports, &b[..i]);
        }
        read_fdb_vlan(&mut ports, &entry(4, 4095, 0));
        read_fdb_vlan(&mut ports, &entry(2, 20, 0));
        let mut bad = entry(4, 30, 0);
        bad[10] = libc::NTF_SELF;
        read_fdb_vlan(&mut ports, &bad);
        bad[10] = 0;
        bad[NDMSG..NDMSG + 2].fill(0);
        read_fdb_vlan(&mut ports, &bad);
        assert!(ports[&4].switch_mac_vlan.is_empty());
        read_fdb_vlan(&mut ports, &entry(4, 20, 200));
        read_fdb_vlan(&mut ports, &b);
        read_fdb_vlan(&mut ports, &entry(4, 30, 150));
        let s = Snapshot {
            fdb: ["02:00:00:00:00:01", "02:00:00:00:00:02"]
                .map(|m| FDBEntry { port: 2, mac: m.into(), ..Default::default() })
                .to_vec(),
            ..Default::default()
        };
        let rows = s.port_macs(&p, 20);
        assert_eq!(rows[0]["vlan"], 1);
        assert_eq!(rows[1]["vlan"], 20);
    }
}
