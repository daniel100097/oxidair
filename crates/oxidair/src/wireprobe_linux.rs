// SPDX-License-Identifier: GPL-2.0-or-later

//! `oxidair wire-probe GATEWAY TRIES IFACE...`: does the gateway answer an ARP
//! request sent out of one of these interfaces? Exit 0 = yes. Exit 3 = no,
//! but the request itself came back in: The cable and another bridge port
//! (the wireless uplink) lead to the same network. Exit 1 = neither.
//! Exit 2 = could not ask: Bad arguments, no packet socket, or an interface
//! that is missing or took none of the requests, or no end in time: The watcher
//! waits for this process, so it ends 1 s after its tries at the latest.
//!
//! For the mesh-uplink watcher (crates/openwrt/src/mesh.rs), which must know
//! whether a cable with link leads to the gateway while the wireless uplink is
//! in the bridge and the cable is held out of it. A ping cannot tell: It leaves
//! by the bridge. This request leaves by the cable only (a packet socket on the
//! port). The answer may come back through either, so it is listened for on
//! every interface.
//!
//! The request is an ARP probe (sender address 0.0.0.0, RFC 5227). The owner
//! of an address answers it like any request, the answer names 0.0.0.0 as its
//! target, which no answer to the kernel's own requests does, and no ARP
//! table takes anything in from it.
//!
//! The request coming back: It left by the cable past the bridge, so the only
//! way it can arrive is through another interface, forwarded by the network
//! on the other side. With the gateway down that is the one sign that a
//! cable and the wireless uplink are both uplinks to one network (a loop).

use crate::bssevents::net_dev;
use base::clock::SECOND;
use base::{ignore, Dur};
use netcheck::packet::{OpenError, Packet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

type Mac = [u8; 6];

const ARP: u16 = 0x0806;

/// Between two looks at the socket.
const PAUSE: Duration = Duration::from_millis(10);

#[expect(clippy::exit, reason = "a process of its own, and the watcher waits for its end")]
pub(crate) fn wire_probe(args: &[String]) -> i32 {
    let [gw, tries, ifaces @ ..] = args else {
        say(format_args!("usage: oxidair wire-probe GATEWAY TRIES IFACE..."));
        return 2;
    };
    if ifaces.is_empty() {
        say(format_args!("usage: oxidair wire-probe GATEWAY TRIES IFACE..."));
        return 2;
    }
    let (Ok(IpAddr::V4(gw)), Ok(tries @ 1..=10)) =
        (gw.parse::<IpAddr>().map(|ip| ip.to_canonical()), tries.parse::<i64>())
    else {
        say(format_args!("wire-probe: bad gateway or tries"));
        return 2;
    };
    let ifaces = ifaces.to_vec();
    probe_within(SECOND * tries + SECOND, |code| std::process::exit(code), || ask_ports(gw, tries, &ifaces))
}

/// A line on stderr. Nobody has to read it.
fn say(line: std::fmt::Arguments<'_>) {
    ignore(writeln!(std::io::stderr(), "{line}"));
}

/// Runs `probe`, and exits with 2 when it takes longer than `d`.
fn probe_within(d: Dur, exit: impl FnOnce(i32) + Send + 'static, probe: impl FnOnce() -> i32) -> i32 {
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let timer = std::thread::Builder::new().spawn(move || {
        if wait.recv_timeout(d.std()) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            exit(2);
        }
    });
    if timer.is_err() {
        return 2; // without an end in sight it does not begin
    }
    let code = probe();
    drop(done);
    code
}

fn ask_ports(gw: Ipv4Addr, tries: i64, names: &[String]) -> i32 {
    let mut ports = Vec::new();
    for name in names {
        let Some(port) = net_dev(name) else {
            say(format_args!("wire-probe: cannot ask through {name}"));
            return 2;
        };
        ports.push(port);
    }
    let macs: Vec<Mac> = ports.iter().map(|p| p.1).collect();
    // Interface 0 stands for all of them
    let socket = match Packet::open(0, ARP, &[]) {
        Ok(s) => s,
        Err(OpenError(what, e)) => {
            say(format_args!("wire-probe: {what}: {}", base::Error::from(e)));
            return 2;
        }
    };
    let send = |i: usize| match ports.get(i) {
        Some((index, mac)) => socket.send(*index, &arp_probe(*mac, gw)).is_ok(),
        None => false,
    };
    let mut buf = [0; 1500];
    let listen = || {
        let (start, mut back) = (Instant::now(), false);
        while start.elapsed() < SECOND.std() {
            let Ok((n, outgoing)) = socket.recv(&mut buf) else {
                std::thread::sleep(PAUSE); // nothing there
                continue;
            };
            let frame = buf.get(..n).unwrap_or_default();
            if arp_probe_answer(frame, gw, &macs) {
                return (true, back);
            }
            // our own request, and not the copy of what we just sent
            back |= !outgoing && arp_probe_own(frame, gw, &macs);
        }
        (false, back)
    };
    probe_tries(tries, ports.len(), send, listen)
}

/// Asks through each of the ports, listens, and gives the exit code (see
/// `wire_probe`). A port that took none of the requests was not asked, and
/// then silence says nothing: 2, not 1.
fn probe_tries(
    tries: i64,
    ports: usize,
    mut send: impl FnMut(usize) -> bool,
    mut listen: impl FnMut() -> (bool, bool),
) -> i32 {
    let mut sent = vec![false; ports];
    for _ in 0..tries {
        for (i, sent) in sent.iter_mut().enumerate() {
            *sent |= send(i);
        }
        let (answered, back) = listen();
        if answered {
            return 0;
        }
        if back {
            return 3;
        }
    }
    if sent.contains(&false) {
        2
    } else {
        1
    }
}

/// An Ethernet frame with an ARP request for `ip` from `mac`, sender address 0.0.0.0.
fn arp_probe(mac: Mac, ip: Ipv4Addr) -> Vec<u8> {
    // Ethernet (1), IPv4 (0x0800), address lengths 6 and 4, request (1)
    const HEAD: [u8; 10] = [0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1];
    [&[0xff; 6][..], &mac, &HEAD, &mac, &[0; 4], &[0; 6], &ip.octets()].concat()
}

struct Arp<'a> {
    from: &'a [u8],
    op: &'a [u8],
    sender: (&'a [u8], &'a [u8]),
    target: (&'a [u8], &'a [u8]),
}

fn parse_arp(f: &[u8]) -> Option<Arp<'_>> {
    let arp = Arp {
        from: f.get(6..12)?,
        op: f.get(20..22)?,
        sender: (f.get(22..28)?, f.get(28..32)?),
        target: (f.get(32..38)?, f.get(38..42)?),
    };
    (f.get(12..14)? == ARP.to_be_bytes()).then_some(arp)
}

/// Whether `f` is `ip`'s answer to an `arp_probe` from one of `macs`.
pub(crate) fn arp_probe_answer(f: &[u8], ip: Ipv4Addr, macs: &[Mac]) -> bool {
    parse_arp(f).is_some_and(|a| {
        a.op == [0, 2]
            && a.sender.1 == ip.octets()
            && a.target.1 == [0; 4]
            && macs.iter().any(|m| a.target.0 == m)
    })
}

/// Whether `f` is an `arp_probe` for `ip` from one of `macs`.
pub(crate) fn arp_probe_own(f: &[u8], ip: Ipv4Addr, macs: &[Mac]) -> bool {
    parse_arp(f).is_some_and(|a| {
        a.op == [0, 1]
            && a.target.1 == ip.octets()
            && a.sender.1 == [0; 4]
            && macs.iter().any(|m| a.sender.0 == m && a.from == m)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_frames() {
        let (mac, gmac): (Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 9]);
        let gw = Ipv4Addr::new(192, 0, 2, 1);
        let macs = [mac];
        let req = arp_probe(mac, gw);
        assert!(
            req.len() == 42 && req[21] == 1 && req[28..32] == [0; 4] && req[38..42] == gw.octets(),
            "{req:x?}"
        );
        let change = |f: &[u8], parts: &[(usize, &[u8])]| {
            let mut f = f.to_vec();
            for (at, b) in parts {
                f[*at..at + b.len()].copy_from_slice(b);
            }
            f
        };
        // the gateway's answer: its MAC and address as sender, ours and 0.0.0.0 as target
        let mut ans = change(
            &req,
            &[(0, &mac), (6, &gmac), (21, &[2]), (22, &gmac), (28, &gw.octets()), (32, &mac), (38, &[0; 4])],
        );
        ans.resize(60, 0);
        assert!(arp_probe_answer(&ans, gw, &macs), "the answer was not recognised");
        // an answer to the kernel's own request names our address as target
        let own = change(&ans, &[(38, &[192, 0, 2, 7])]);
        assert!(!arp_probe_answer(&own, gw, &macs), "an answer to another request was taken");
        let other = change(&ans, &[(28, &[192, 0, 2, 2])]);
        for f in [&other[..], &req, &ans[..30], &[]] {
            assert!(
                !arp_probe_answer(f, gw, &macs),
                "another host's answer, a request or a short frame was taken"
            );
        }
        // our own request, as it comes back through another interface
        assert!(arp_probe_own(&req, gw, &macs), "our own request was not recognised");
        let foreign = change(&req, &[(6, &gmac), (22, &gmac)]);
        let asked = change(&req, &[(38, &[192, 0, 2, 2])]);
        for f in [&foreign[..], &asked, &ans, &req[..30], &[]] {
            assert!(
                !arp_probe_own(f, gw, &macs),
                "another host's request, one for another address, an answer or a short frame was taken"
            );
        }
    }

    /// An interface that cannot be asked is an error, not "no answer": On "no
    /// answer" the watcher keeps the wireless uplink and the cable stays out.
    #[test]
    fn missing_interface() {
        let ask = |args: &[&str]| wire_probe(&args.iter().map(ToString::to_string).collect::<Vec<_>>());
        assert_eq!(ask(&["192.0.2.1", "1", "nosuchport0"]), 2);
        for bad in [
            &["192.0.2.1", "1"][..],
            &["2001:db8::1", "1", "lo"],
            &["192.0.2.1", "11", "lo"],
            &["192.0.2.1", "0", "lo"],
            &[],
        ] {
            assert_eq!(ask(bad), 2, "{bad:?}");
        }
    }

    /// A probe that hangs ends with 2, and one that ends in time keeps its result.
    #[test]
    fn a_probe_that_hangs() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut code = None;
        probe_within(
            Dur::millis(20),
            move |c| _ = tx.send(c),
            || {
                code = rx.recv_timeout(Duration::from_secs(10)).ok();
                1
            },
        );
        assert_eq!(code, Some(2));
        assert_eq!(probe_within(base::clock::HOUR, |_| panic!("ended early"), || 3), 3);
    }

    #[test]
    fn exit_codes() {
        type Case<'a> = (&'a str, &'a [&'a [bool]], bool, bool, i32);
        let cases: &[Case<'_>] = &[
            // which sends work per try and port, answered, back
            ("silence", &[&[true]], false, false, 1),
            ("answer", &[&[true]], true, false, 0),
            ("answer and own", &[&[true]], true, true, 0),
            ("own request", &[&[true]], false, true, 3),
            ("never sent", &[&[false], &[false]], false, false, 2),
            ("one port never sent", &[&[true, false], &[true, false]], false, false, 2),
            ("sent on second try", &[&[false], &[true]], false, false, 1),
            ("one not sent, answer", &[&[true, false]], true, false, 0),
        ];
        for (name, sends, answered, back, want) in cases {
            let mut asked = 0;
            let ports = sends[0].len();
            let got = probe_tries(
                i64::try_from(sends.len()).unwrap(),
                ports,
                |port| {
                    let ok = sends[asked / ports][port];
                    asked += 1;
                    ok
                },
                || (*answered, *back),
            );
            assert_eq!(got, *want, "{name}");
        }
    }
}
