// SPDX-License-Identifier: GPL-2.0-or-later

//! What the guest modules need of the system beyond the standard library: a few
//! calls into libc, each behind a safe function. No other guest file has unsafe
//! code.

use std::ffi::{c_int, CStr};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;

/// The length of a buffer for the kernel.
fn len_of<T>(b: &[T]) -> libc::socklen_t {
    libc::socklen_t::try_from(size_of_val(b)).unwrap_or(libc::socklen_t::MAX)
}

#[expect(unsafe_code, reason = "socket options of Linux alone")]
pub(crate) fn set_tcp_option(socket: BorrowedFd<'_>, option: c_int, value: c_int) -> io::Result<()> {
    let value = [value];
    // SAFETY: value is valid for reads of the length given.
    let r = unsafe {
        libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, option, value.as_ptr().cast(), len_of(&value))
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The length of what the kernel wrote to `b`.
#[expect(unsafe_code, reason = "socket options of Linux alone")]
pub(crate) fn tcp_option(socket: BorrowedFd<'_>, option: c_int, b: &mut [u8]) -> io::Result<usize> {
    let mut len = len_of(b);
    // SAFETY: b is valid for writes of len bytes, and the kernel sets len.
    let r = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, option, b.as_mut_ptr().cast(), &raw mut len)
    };
    if r == 0 {
        Ok(usize::try_from(len).unwrap_or(usize::MAX))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The IPv4 or IPv6 address in a socket address, None for null and others.
///
/// # Safety
/// `sa` is null or points to a socket address of the type that its family says.
#[expect(unsafe_code, reason = "lists of the C library point to these")]
unsafe fn address(sa: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: null, or a socket address, which starts with its family.
    let family = unsafe { sa.as_ref() }?.sa_family;
    match c_int::from(family) {
        libc::AF_INET => {
            // SAFETY: The family says that this type is there. It is plain data.
            let a = unsafe { sa.cast::<libc::sockaddr_in>().read_unaligned() };
            Some(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: As above.
            let a = unsafe { sa.cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(Ipv6Addr::from(a.sin6_addr.s6_addr).into())
        }
        _ => None,
    }
}

/// The interface that has an address of this host.
#[expect(unsafe_code, reason = "the standard library does not list the interfaces")]
pub(crate) fn interface_of(local: IpAddr) -> Option<String> {
    let local = local.to_canonical();
    let mut list: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs stores a list that stays valid until freeifaddrs.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut next = list;
    // SAFETY: next is null or an entry of the list, which is not freed yet.
    while let Some(i) = unsafe { next.as_ref() } {
        // SAFETY: ifa_addr is null or an address of the family that it names.
        let here = unsafe { address(i.ifa_addr) } == Some(local);
        if here && !i.ifa_name.is_null() {
            // SAFETY: ifa_name is a string that ends in NUL, as long as the list.
            let name = unsafe { CStr::from_ptr(i.ifa_name) };
            found = Some(name.to_string_lossy().into_owned());
            break;
        }
        next = i.ifa_next;
    }
    // SAFETY: list comes from getifaddrs, and nothing points into it any more.
    unsafe { libc::freeifaddrs(list) };
    found
}

/// The system's resolver, for IPv4 alone: A server that does not answer
/// questions for IPv6 must not keep a login page away.
#[expect(unsafe_code, reason = "the standard library always asks for IPv6 too")]
pub(crate) fn resolve_ipv4(name: &CStr) -> Vec<IpAddr> {
    // SAFETY: addrinfo is plain data, for which zero means "any".
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_INET;
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut list: *mut libc::addrinfo = ptr::null_mut();
    // SAFETY: name ends in NUL, and list is set when the result is 0.
    let r = unsafe { libc::getaddrinfo(name.as_ptr(), ptr::null(), &raw const hints, &raw mut list) };
    if r != 0 {
        return Vec::new();
    }
    let mut ips = Vec::new();
    let mut next = list;
    // SAFETY: next is null or an entry of the list, which is not freed yet.
    while let Some(i) = unsafe { next.as_ref() } {
        // SAFETY: ai_addr is null or an address of the family that it names.
        ips.extend(unsafe { address(i.ai_addr) });
        next = i.ai_next;
    }
    // SAFETY: list comes from getaddrinfo, and nothing points into it any more.
    unsafe { libc::freeaddrinfo(list) };
    ips
}

/// The kernel's `struct sockaddr_nl`: family and padding, port, groups.
type NetlinkAddress = [u32; 3];

/// A netlink socket of the netfilter subsystem that hears one multicast group.
#[expect(unsafe_code, reason = "the standard library has no netlink sockets")]
pub(crate) fn netfilter_socket(group: u32) -> io::Result<OwnedFd> {
    let flags = libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: No pointers.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, flags, libc::NETLINK_NETFILTER) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is new and belongs to nobody else.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let [f0, f1] = u16::try_from(libc::AF_NETLINK).unwrap_or_default().to_ne_bytes();
    let bit = group.checked_sub(1).and_then(|n| 1u32.checked_shl(n)).unwrap_or(0);
    let addr: NetlinkAddress = [u32::from_ne_bytes([f0, f1, 0, 0]), 0, bit];
    // SAFETY: addr is valid for reads of the length given.
    if unsafe { libc::bind(fd, addr.as_ptr().cast(), len_of(&addr)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// One netlink message as it came.
pub(crate) struct Datagram {
    /// its whole length, which can be more than the buffer holds
    pub len: usize,
    /// the kernel sent it, not another program
    pub from_kernel: bool,
}

#[expect(unsafe_code, reason = "the standard library has no netlink sockets")]
pub(crate) fn receive_netlink(socket: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Datagram> {
    let mut from: NetlinkAddress = [0; 3];
    let mut from_len = len_of(&from);
    // SAFETY: buf and from are valid for writes of the lengths given.
    let n = unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_TRUNC,
            from.as_mut_ptr().cast(),
            &raw mut from_len,
        )
    };
    let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    let [family, port, _] = from;
    let [f0, f1, ..] = family.to_ne_bytes();
    let netlink = c_int::from(u16::from_ne_bytes([f0, f1])) == libc::AF_NETLINK;
    Ok(Datagram { len, from_kernel: netlink && port == 0 })
}

/// Waits until one of the two has something, or is closed at the other end.
/// True for the ones that do.
#[expect(unsafe_code, reason = "the standard library cannot wait for two sockets")]
pub(crate) fn wait_for_two(a: BorrowedFd<'_>, b: BorrowedFd<'_>) -> io::Result<(bool, bool)> {
    let of = |s: BorrowedFd<'_>| libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    let mut fds = [of(a), of(b)];
    loop {
        // SAFETY: fds holds two entries, valid for reads and writes.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } >= 0 {
            let [a, b] = fds;
            return Ok((a.revents != 0, b.revents != 0));
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}
