// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::netcheck::tests::{arp_ask, arp_reply, dhcp, dns_ask, dns_reply, CLIENT, GW, T};

const S: i64 = 1000;

fn ms(t: i64) -> Time {
    T + Dur::millis(t)
}

/// A client that joined at T, and the frames after it.
fn joined(steps: &[(i64, Vec<u8>)]) -> Watch {
    let w = Watch::default();
    w.joined("ap0", CLIENT, T);
    feed(&w, steps);
    w
}

fn feed(w: &Watch, steps: &[(i64, Vec<u8>)]) {
    for (t, f) in steps {
        let out = f.get(6..12) != Some(&[2, 0, 0, 0, 0, 1]);
        w.frame("ap0", f, out, ms(*t));
    }
}

fn lease() -> Vec<(i64, Vec<u8>)> {
    vec![(20, dhcp(1)), (40, dhcp(2)), (50, dhcp(3)), (80, dhcp(5))]
}

fn one(w: &Watch, t: i64) -> Option<Connection> {
    let mut got = w.connections(ms(t), 8, |_, _| false);
    assert!(got.len() < 2);
    got.pop()
}

#[test]
fn a_client_that_got_through() {
    let w = joined(&lease());
    assert_eq!(one(&w, 90), None);
    feed(&w, &[(90, arp_ask(GW)), (95, arp_reply(GW)), (100, dns_ask(1)), (130, dns_reply(1, 0))]);
    let want = Connection {
        number: 1,
        iface: "ap0".into(),
        mac: CLIENT.into(),
        outcome: Outcome::Success,
        dhcp: Some(Dur::millis(80)),
        dns: Some(Dur::millis(130)),
        dns_responses: 1,
        gateway: Some(true),
    };
    assert_eq!(one(&w, 200), Some(want));
    feed(&w, &[(300, dns_ask(2)), (320, dns_reply(2, 0))]);
    assert_eq!(one(&w, 60 * S), None, "reported twice");
}

#[test]
fn failures() {
    let no_address = |silent| Outcome::NoAddress { silent };
    let with = |more: &[(i64, Vec<u8>)]| [lease(), more.to_vec()].concat();
    for (name, steps, early, at, want) in [
        ("no DHCP answer", vec![(20, dhcp(1)), (5 * S, dhcp(1))], 15 * S, 15_020, no_address(true)),
        (
            "an offer, and no ACK",
            vec![(20, dhcp(1)), (40, dhcp(2)), (50, dhcp(3))],
            15 * S,
            15_020,
            no_address(false),
        ),
        ("no DNS answer", with(&[(S, dns_ask(1)), (3 * S, dns_ask(2))]), 15_999, 16 * S, {
            Outcome::NoDns { timeouts: 2 }
        }),
    ] {
        let w = joined(&steps);
        assert_eq!(one(&w, early), None, "{name}: too early");
        let got = one(&w, at).unwrap_or_else(|| panic!("{name}: nothing"));
        assert_eq!((got.outcome, got.dns, got.dns_responses), (want, None, 0), "{name}");
        assert_eq!(one(&w, 60 * S), None, "{name}: reported twice");
        // The answer comes after all.
        feed(&w, &[(61 * S, dns_ask(9)), (61_010, dns_reply(9, 0))]);
        let fixup = one(&w, 62 * S).unwrap();
        assert_eq!((fixup.outcome, fixup.number), (Outcome::Fixup, got.number), "{name}");
        assert_eq!(one(&w, 63 * S), None, "{name}");
    }
}

#[test]
fn nothing_is_said_about_what_was_not_seen() {
    let hour = 3600 * S;
    assert_eq!(one(&joined(&[]), 60 * S), None, "a client that asks for nothing");
    assert_eq!(one(&joined(&lease()), 60 * S), None, "an address and no DNS");
    // For example a client that wants IPv6 only where the server allows it.
    assert_eq!(one(&joined(&[(20, dhcp(1)), (40, dhcp(2))]), 60 * S), None, "an offer not taken up");
    assert_eq!(one(&joined(&[(20, dhcp(3)), (40, dhcp(6))]), 60 * S), None, "a refused address");
    let w = joined(&lease());
    feed(&w, &[(hour, dns_ask(1)), (hour + 10, dns_reply(1, 0))]);
    assert_eq!(one(&w, hour + 20), None, "the first query an hour later");
    let w = Watch::default();
    feed(&w, &[(0, dns_ask(1)), (10, dns_reply(1, 0))]);
    assert_eq!(one(&w, 60 * S), None, "a client whose join was not seen");
    let w = joined(&[(20, dhcp(1))]);
    w.lost("ap0");
    assert_eq!(one(&w, 60 * S), None, "the kernel dropped frames");
    let w = joined(&[(20, dhcp(1))]);
    w.left("ap0", CLIENT);
    assert_eq!(one(&w, 60 * S), None, "it left");
}

#[test]
fn a_guest_before_the_login() {
    let w = joined(&lease());
    feed(&w, &[(S, dns_ask(1))]);
    assert_eq!(w.connections(ms(20 * S), 8, |iface, mac| (iface, mac) == ("ap0", CLIENT)), []);
    assert_eq!(one(&w, 25 * S), None, "blamed just after the login");
    feed(&w, &[(30 * S, dns_ask(2)), (30_010, dns_reply(2, 0))]);
    assert_eq!(one(&w, 31 * S).map(|c| c.outcome), Some(Outcome::Success), "not a fixup");
}

#[test]
fn joins_and_leaves_in_any_order() {
    // Roamed from ap0 to ap1, and the leave comes last.
    let w = joined(&lease());
    w.joined("ap1", CLIENT, ms(5 * S));
    w.left("ap0", CLIENT);
    feed(&w, &[(5_100, dns_ask(1)), (5_120, dns_reply(1, 0))]);
    let got = one(&w, 6 * S).unwrap();
    assert_eq!((got.iface.as_str(), got.dhcp, got.dns, got.number), ("ap1", None, Some(Dur::millis(120)), 2));
    // The first request overtakes the event of hostapd.
    let w = Watch::default();
    feed(&w, &[(0, dhcp(1))]);
    w.joined("ap0", CLIENT, ms(5));
    assert_eq!(one(&w, 20 * S).map(|c| c.outcome), Some(Outcome::NoAddress { silent: true }));
}

#[test]
fn no_more_than_asked_for() {
    let w = Watch::default();
    for i in 1..=3u8 {
        w.joined("ap0", &format!("02:00:00:00:00:{i:02x}"), T);
        let mac = [2, 0, 0, 0, 0, i];
        for mut f in [dns_ask(1), dns_reply(1, 0)] {
            let out = f[6..12] != [2, 0, 0, 0, 0, 1];
            f[if out { 0..6 } else { 6..12 }].copy_from_slice(&mac);
            w.frame("ap0", &f, out, ms(10));
        }
    }
    assert_eq!(w.connections(ms(S), 0, |_, _| false).len(), 0);
    assert_eq!(w.connections(ms(S), 2, |_, _| false).len(), 2);
    assert_eq!(w.connections(ms(S), 2, |_, _| false).len(), 1);
}
