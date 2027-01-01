// SPDX-License-Identifier: GPL-2.0-or-later

use crate::guest_sys::{netfilter_socket, receive_netlink, wait_for_two, Datagram};
use crate::nftwatch::Shared;
use std::collections::BTreeSet;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

/// Tables that were deleted, or ANY when messages were lost.
pub(crate) type Gone = BTreeSet<&'static str>;
pub(crate) const ANY: &str = "*";

const TABLES: [&str; 8] = [
    "bridge unifi_guest",
    "ip unifi_guest_nat",
    "inet unifi_guest_port",
    "bridge unifi_guest_vlan",
    "inet unifi_guest_vlan",
    "bridge unifi_vlan",
    "bridge unifi_mesh",
    "bridge unifi_mesh_down",
];

// include/uapi/linux/netfilter/nfnetlink.h and nf_tables.h
const NFNLGRP_NFTABLES: u32 = 7;
const NFT_DELTABLE: u16 = 10 << 8 | 2; // NFNL_SUBSYS_NFTABLES, NFT_MSG_DELTABLE
const NFTA_TABLE_NAME: u16 = 1;
const NETLINK_HEADER: usize = 16;

fn aligned(n: usize) -> usize {
    n.saturating_add(3) & !3
}

/// The type and the body of the first message of `b`, and what follows it.
fn next_message(b: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let ([l0, l1, l2, l3, t0, t1, ..], _) = b.split_first_chunk::<NETLINK_HEADER>()?;
    let len = u32::from_ne_bytes([*l0, *l1, *l2, *l3]) as usize;
    let body = b.get(NETLINK_HEADER..len)?;
    Some((u16::from_ne_bytes([*t0, *t1]), body, b.get(aligned(len)..)?))
}

/// The attributes of a message, up to one that is damaged.
fn attributes(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let [n0, n1, k0, k1, ..] = b else { return None };
        let n = usize::from(u16::from_ne_bytes([*n0, *n1]));
        let kind = u16::from_ne_bytes([*k0, *k1]);
        let value = b.get(4..n)?;
        b = b.get(aligned(n)..).unwrap_or_default();
        Some((kind, value))
    })
}

/// Adds the tables removed in this datagram. The nfgenmsg (four bytes) is
/// followed by aligned netlink attributes. A damaged datagram counts for
/// nothing.
pub(crate) fn nft_deletes(mut b: &[u8], gone: &mut Gone) {
    let mut found = Gone::new();
    while b.len() >= NETLINK_HEADER {
        let Some((kind, body, rest)) = next_message(b) else { return };
        b = rest;
        let Some(([family, ..], attrs)) = body.split_first_chunk::<4>().filter(|_| kind == NFT_DELTABLE)
        else {
            continue;
        };
        let family = match i32::from(*family) {
            libc::NFPROTO_INET => "inet",
            libc::NFPROTO_BRIDGE => "bridge",
            libc::NFPROTO_IPV4 => "ip",
            _ => continue,
        };
        let name = attributes(attrs).find_map(|(kind, value)| match value {
            [name @ .., 0] if kind == NFTA_TABLE_NAME => Some(name),
            _ => None,
        });
        found.extend(
            TABLES.iter().filter(|t| {
                t.split_once(' ').is_some_and(|(f, n)| f == family && Some(n.as_bytes()) == name)
            }),
        );
    }
    gone.extend(found);
}

/// Keeps the thread that reads the notifications. Dropping it ends the thread.
pub(crate) struct Reader {
    _stop: UnixStream,
}

pub(crate) fn listen(shared: &Arc<Shared>, id: u64) -> io::Result<Reader> {
    let socket = netfilter_socket(NFNLGRP_NFTABLES)?;
    let (stop, stopped) = UnixStream::pair()?;
    let shared = shared.clone();
    std::thread::Builder::new()
        .name("nftables".into())
        .spawn(move || read(&shared, id, &socket, &stopped))?;
    Ok(Reader { _stop: stop })
}

/// Reads what is there, a burst in one pass.
fn drain(socket: BorrowedFd<'_>, buf: &mut [u8], gone: &mut Gone) -> io::Result<()> {
    for _ in 0..256 {
        match receive_netlink(socket, buf) {
            Ok(Datagram { from_kernel: false, .. }) => {}
            Ok(Datagram { len, .. }) => match buf.get(..len) {
                Some(b) => nft_deletes(b, gone),
                None => gone.extend([ANY]),
            },
            Err(e) => match e.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::EAGAIN) => break,
                Some(libc::ENOBUFS) => gone.extend([ANY]),
                _ => return Err(e),
            },
        }
    }
    Ok(())
}

/// Blocks until a kernel message arrives or the Reader is dropped. Checks at
/// most four times a second.
fn read(shared: &Shared, id: u64, socket: &OwnedFd, stopped: &UnixStream) {
    let mut buf = vec![0; 32768];
    let mut gone = Gone::new();
    let (socket, stopped) = (socket.as_fd(), stopped.as_fd());
    loop {
        match wait_for_two(socket, stopped) {
            Ok((_, true)) => return,
            Ok((_, false)) => {}
            Err(e) => return shared.stopped(id, &e),
        }
        if let Err(e) = drain(socket, &mut buf, &mut gone) {
            return shared.stopped(id, &e);
        }
        if !gone.is_empty() {
            shared.check(id, &gone);
            gone.clear();
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

#[cfg(test)]
pub(crate) fn idle_reader() -> Reader {
    Reader { _stop: UnixStream::pair().unwrap().0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deleted(family: u8, name: &str) -> Vec<u8> {
        let name = [name.as_bytes(), &[0]].concat();
        let attr = u16::try_from(name.len()).unwrap().checked_add(4).unwrap();
        let mut body = vec![family, 0, 0, 0];
        body.extend([4u16.to_ne_bytes(), [0, 0]].concat()); // unknown attribute
        body.extend([attr.to_ne_bytes(), NFTA_TABLE_NAME.to_ne_bytes()].concat());
        body.extend(name);
        body.resize(aligned(body.len()), 0);
        let len = u32::try_from(body.len()).unwrap().checked_add(16).unwrap();
        [&len.to_ne_bytes()[..], &NFT_DELTABLE.to_ne_bytes(), &[0; 10], &body].concat()
    }
    const BRIDGE: u8 = 7;
    const INET: u8 = 1;

    #[test]
    fn deleted_tables() {
        let mut gone = Gone::new();
        let mut msg = deleted(BRIDGE, "unifi_guest");
        for n in 0..msg.len() {
            nft_deletes(&msg[..n], &mut gone);
        }
        for bad in ["fw4", "unifi_guest_extra", "unifi_guest\0bad", "unifi_guest;true", ""] {
            nft_deletes(&deleted(BRIDGE, bad), &mut gone);
        }
        nft_deletes(&deleted(INET, "unifi_guest"), &mut gone);
        // An attribute that says it is longer than the message, or shorter than itself
        for n in [0u16, 3, 200, u16::MAX] {
            let mut bad = msg.clone();
            bad[20..22].copy_from_slice(&n.to_ne_bytes());
            nft_deletes(&bad, &mut gone);
        }
        // A damaged message spoils the ones ahead of it, as the kernel sent none of them
        let mut bad = [msg.clone(), msg.clone()].concat();
        let second = msg.len();
        for len in [0u32, 15, 1000, u32::MAX] {
            bad[second..][..4].copy_from_slice(&len.to_ne_bytes());
            nft_deletes(&bad, &mut gone);
        }
        msg[4..6].copy_from_slice(&(10u16 << 8).to_ne_bytes()); // NFT_MSG_NEWTABLE
        nft_deletes(&msg, &mut gone);
        assert!(gone.is_empty(), "{gone:?}");
        let mut batch = Vec::new();
        for table in TABLES {
            let (family, name) = table.split_once(' ').unwrap();
            let family = match family {
                "bridge" => BRIDGE,
                "ip" => 2,
                _ => INET,
            };
            batch.extend(deleted(family, name));
        }
        nft_deletes(&batch, &mut gone);
        assert_eq!(gone, Gone::from(TABLES));
    }

    // The thread ends with its Reader, and hears the kernel until then.
    #[test]
    fn a_reader_ends() {
        let Ok(socket) = netfilter_socket(NFNLGRP_NFTABLES) else {
            eprintln!("skipped: no netlink socket for nftables here");
            return;
        };
        let (stop, stopped) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            let mut gone = Gone::new();
            drain(socket.as_fd(), &mut [0; 1000], &mut gone).unwrap();
            assert!(wait_for_two(socket.as_fd(), stopped.as_fd()).unwrap().1);
        });
        drop(stop);
        t.join().unwrap();
    }
}
