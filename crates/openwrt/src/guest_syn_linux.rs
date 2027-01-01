// SPDX-License-Identifier: GPL-2.0-or-later

use crate::guest_sys::{interface_of, set_tcp_option, tcp_option};
use crate::guest_vlan::vlan_bridge_ok;
use std::ffi::c_int;
use std::io;
use std::net::IpAddr;
use std::os::fd::BorrowedFd;

// The same on all architectures (include/uapi/linux/tcp.h)
const TCP_SAVE_SYN: c_int = 27;
const TCP_SAVED_SYN: c_int = 28;

/// Makes a listening socket keep the first packet of each connection with its
/// Ethernet header (kernel 5.10 or later), for sender_mac.
pub fn save_syn(socket: BorrowedFd<'_>) -> io::Result<()> {
    const WITH_ETHERNET: c_int = 2;
    set_tcp_option(socket, TCP_SAVE_SYN, WITH_ETHERNET)
}

/// Returns the MAC address that the first packet of a connection came from, None
/// when it is not known. It can be asked once. On a guest VLAN any host can
/// write what it likes into the AP's neighbour table with an ARP packet. The
/// sender of a frame is the station itself: The Wi-Fi takes no other address
/// from it.
pub fn sender_mac(socket: BorrowedFd<'_>) -> Option<String> {
    let mut b = [0u8; 256]; // Ethernet, IPv4 and TCP headers have up to 134
    let n = tcp_option(socket, TCP_SAVED_SYN, &mut b).ok()?;
    syn_mac(b.get(..n).unwrap_or(&b))
}

fn syn_mac(syn: &[u8]) -> Option<String> {
    let (ethernet, rest) = syn.split_first_chunk::<14>()?;
    let [_, _, _, _, _, _, mac @ .., 8, 0] = ethernet else { return None };
    let [first, ..] = mac;
    if rest.len() < 20 || first & 1 != 0 || mac.iter().all(|b| *b == 0) {
        return None;
    }
    let mac: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    Some(mac.join(":"))
}

/// Whether an address of this host is the one on a guest VLAN (guest_vlans).
pub fn on_guest_vlan(local: IpAddr) -> bool {
    interface_of(local).is_some_and(|i| vlan_bridge_ok(&i))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    // The MAC address comes from the frame, and only from one that has one.
    #[test]
    fn mac_of_a_syn() {
        let frame = |from: [u8; 6], kind: [u8; 2]| [&[2, 0, 0, 0, 0, 1][..], &from, &kind, &[0; 40]].concat();
        let guest = frame([2, 0, 0, 0, 0, 3], [8, 0]);
        assert_eq!(syn_mac(&guest).as_deref(), Some("02:00:00:00:00:03"));
        assert_eq!(syn_mac(&guest[..34]).as_deref(), Some("02:00:00:00:00:03"));
        for (name, syn) in [
            ("group", &frame([3, 0, 0, 0, 0, 3], [8, 0])[..]),
            ("loopback", &frame([0; 6], [8, 0])),
            ("IPv6", &frame([2, 0, 0, 0, 0, 3], [0x86, 0xdd])),
            ("empty", &[]),
            ("short", &guest[..33]),
        ] {
            assert_eq!(syn_mac(syn), None, "{name}");
        }
    }

    // The options reach the kernel. Over the loopback interface a frame has no
    // sender.
    #[test]
    fn saved_by_the_kernel() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        if let Err(e) = save_syn(l.as_fd()) {
            eprintln!("skipped: {e}"); // an old kernel, or an emulator without it
            return;
        }
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let mut b = [0u8; 256];
        let n = tcp_option(s.as_fd(), TCP_SAVED_SYN, &mut b);
        if std::env::var_os("OXIDAIR_NO_SKIP").is_none()
            && n.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::EINVAL))
        {
            eprintln!("skipped: qemu-user does not pass this option on"); // the kernel does
            return;
        }
        assert!(n.as_ref().is_ok_and(|n| *n >= 34) && b[12..14] == [8, 0], "{n:?}");
        assert_eq!(sender_mac(s.as_fd()), None);
        assert!(!on_guest_vlan("127.0.0.1".parse().unwrap()));
    }
}
