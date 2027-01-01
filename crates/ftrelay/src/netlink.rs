// SPDX-License-Identifier: GPL-2.0-or-later

//! BusyBox ip cannot create a veth on every release of OpenWrt. Use the
//! few rtnetlink requests we need directly. Headers and attributes are in
//! native byte order, unlike the Ethernet protocols.

use base::net::if_index;
use std::{
    io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

pub(crate) const NESTED: u16 = 0x8000;
pub(crate) const IFNAME: u16 = 3;
pub(crate) const MASTER: u16 = 10;
pub(crate) const LINKINFO: u16 = 18;
pub(crate) const AF_SPEC: u16 = 26;
pub(crate) const CREATE: u16 = 0x600; // NLM_F_CREATE | NLM_F_EXCL

pub(crate) fn nl_attr(kind: u16, data: &[u8]) -> Vec<u8> {
    let n = data.len().saturating_add(4);
    let mut attr =
        [u16::try_from(n).unwrap_or_default().to_ne_bytes().as_slice(), &kind.to_ne_bytes(), data].concat();
    attr.resize(n.saturating_add(3) & !3, 0);
    attr
}

// struct ifinfomsg. ifi_type and the padding byte are zero.
pub(crate) fn ifinfo(family: u8, index: u32, flags: u32, change: u32) -> Vec<u8> {
    [[family, 0, 0, 0], index.to_ne_bytes(), flags.to_ne_bytes(), change.to_ne_bytes()].concat()
}

fn request(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let flags = flags | 0x05; // NLM_F_REQUEST | NLM_F_ACK
    [
        u32::try_from(body.len().saturating_add(16)).unwrap_or_default().to_ne_bytes().as_slice(),
        &kind.to_ne_bytes(),
        &flags.to_ne_bytes(),
        &1u32.to_ne_bytes(),
        &[0; 4],
        body,
    ]
    .concat()
}

fn ack(reply: &[u8]) -> io::Result<()> {
    let bad = || io::Error::other("netlink: unexpected answer");
    let kind = reply.get(4..).and_then(|b| b.first_chunk()).ok_or_else(bad)?;
    if u16::from_ne_bytes(*kind) != u16::try_from(libc::NLMSG_ERROR).unwrap_or_default() {
        return Err(bad());
    }
    let code = i32::from_ne_bytes(*reply.get(16..).and_then(|b| b.first_chunk()).ok_or_else(bad)?);
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code.checked_neg().ok_or_else(bad)?));
    }
    Ok(())
}

#[expect(unsafe_code, reason = "rtnetlink requires a NETLINK_ROUTE socket")]
pub(crate) fn nl_request(kind: u16, flags: u16, body: &[u8]) -> io::Result<()> {
    // SAFETY: socket takes only integer arguments and returns a fresh descriptor.
    let raw =
        unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: This socket has no other owner.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    exchange(&fd, &request(kind, flags, body))
}

#[expect(unsafe_code, reason = "address and poll the kernel rtnetlink socket with libc")]
fn exchange(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    // SAFETY: sockaddr_nl contains only integers. The all-zero destination
    // pid and groups address the kernel.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or_default();
    let mut len = libc::socklen_t::try_from(size_of::<libc::sockaddr_nl>()).unwrap_or_default();
    // SAFETY: msg and the destination address are readable for the supplied lengths.
    if unsafe { libc::sendto(fd, msg.as_ptr().cast(), msg.len(), 0, std::ptr::from_ref(&addr).cast(), len) }
        < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: p describes exactly one socket. Bound the wait on shutdown too.
    match unsafe { libc::poll(&raw mut p, 1, 2000) } {
        -1 => return Err(io::Error::last_os_error()),
        0 => return Err(io::ErrorKind::TimedOut.into()),
        _ => {}
    }
    let mut buf = [0; 4096];
    // SAFETY: buf, addr and len are writable. No MSG_TRUNC, so n is the
    // copied length and the caller only reads the returned prefix.
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
            std::ptr::from_mut(&mut addr).cast(),
            &raw mut len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::sockaddr_nl>() || addr.nl_pid != 0 {
        return Err(io::Error::other("netlink: unexpected answer"));
    }
    ack(buf.get(..n.unsigned_abs()).unwrap_or_default())
}

fn veth_body(a: &str, b: &str) -> Vec<u8> {
    let mut peer = ifinfo(0, 0, 0, 0);
    peer.extend(nl_attr(IFNAME, format!("{b}\0").as_bytes()));
    let mut info = nl_attr(1, b"veth"); // IFLA_INFO_KIND
    info.extend(nl_attr(2 | NESTED, &nl_attr(1 | NESTED, &peer))); // INFO_DATA / VETH_INFO_PEER
    let mut body = ifinfo(0, 0, 0, 0);
    body.extend(nl_attr(IFNAME, format!("{a}\0").as_bytes()));
    body.extend(nl_attr(LINKINFO | NESTED, &info));
    body
}
pub(crate) fn add_veth(a: &str, b: &str) -> io::Result<()> {
    nl_request(libc::RTM_NEWLINK, CREATE, &veth_body(a, b))
}
pub(crate) fn del_link(name: &str) -> io::Result<()> {
    let Some(index) = if_index(name) else { return Ok(()) };
    nl_request(libc::RTM_DELLINK, 0, &ifinfo(0, index, 0, 0))
}
pub(crate) fn set_link(index: u32, master: u32) -> io::Result<()> {
    let mut body = ifinfo(0, index, libc::IFF_UP as u32, libc::IFF_UP as u32);
    if master != 0 {
        body.extend(nl_attr(MASTER, &master.to_ne_bytes()));
    }
    nl_request(libc::RTM_NEWLINK, 0, &body)
}

// Mark this port PVID + untagged so the bridge delivers our injected
// frames on the same VLAN subinterface hostapd is listening to.
fn bridge_vlan_body(index: u32, vid: u16) -> Vec<u8> {
    let mut body = ifinfo(u8::try_from(libc::AF_BRIDGE).unwrap_or_default(), index, 0, 0);
    let mut spec = nl_attr(0, &1u16.to_ne_bytes()); // BRIDGE_FLAGS_MASTER
    let flags: u16 = (1 << 1) | (1 << 2);
    spec.extend(nl_attr(2, &[flags.to_ne_bytes(), vid.to_ne_bytes()].concat()));
    body.extend(nl_attr(AF_SPEC | NESTED, &spec));
    body
}
pub(crate) fn set_bridge_vlan(index: u32, vid: u16) -> io::Result<()> {
    nl_request(libc::RTM_SETLINK, 0, &bridge_vlan_body(index, vid))
}

pub(crate) fn master_of(name: &str) -> Option<String> {
    let path = std::fs::read_link(format!("/sys/class/net/{name}/master")).ok()?;
    Some(path.file_name()?.to_str()?.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vlan_body() {
        let b = bridge_vlan_body(7, 1);
        assert_eq!(b.len(), 36);
        assert_eq!(b[0], u8::try_from(libc::AF_BRIDGE).unwrap_or_default());
        assert_eq!(u32::from_ne_bytes(b[4..8].try_into().unwrap()), 7);
        for (i, want) in
            [(16, 20), (18, 0x801a), (20, 6), (22, 0), (24, 1), (28, 8), (30, 2), (32, 6), (34, 1)]
        {
            assert_eq!(u16::from_ne_bytes(b[i..i + 2].try_into().unwrap()), want, "offset {i}");
        }
    }
    #[test]
    fn nested_veth_and_ack() {
        let body = veth_body("uowft0", "uowfp0");
        assert_eq!(&body[20..27], b"uowft0\0");
        assert_eq!(&body[body.len() - 8..], b"uowfp0\0\0");
        let req = request(libc::RTM_NEWLINK, CREATE, &body);
        assert_eq!(u32::from_ne_bytes(req[..4].try_into().unwrap()) as usize, req.len());
        assert_eq!(u16::from_ne_bytes(req[6..8].try_into().unwrap()), 0x605);
        assert_eq!(&req[8..12], &1u32.to_ne_bytes());
        let mut reply = request(u16::try_from(libc::NLMSG_ERROR).unwrap_or_default(), 0, &[0; 4]);
        for n in 0..20 {
            assert!(ack(&reply[..n]).is_err());
        }
        ack(&reply).unwrap();
        reply[16..].copy_from_slice(&(-libc::EOPNOTSUPP).to_ne_bytes());
        assert_eq!(ack(&reply).unwrap_err().raw_os_error(), Some(libc::EOPNOTSUPP));
        reply[16..].copy_from_slice(&i32::MIN.to_ne_bytes());
        assert!(ack(&reply).is_err());
        assert!(ack(&req).is_err());
    }
}
