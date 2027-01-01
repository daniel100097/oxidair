// SPDX-License-Identifier: GPL-2.0-or-later

//! Opt-in only. Run each test as root with CAP_NET_ADMIN in its own
//! throwaway network namespace and sysfs mount, OXIDAIR_FT_NETTEST=1.
use super::*;
use crate::{
    frame::seq_req,
    netlink::{ifinfo, nl_attr, nl_request, AF_SPEC, CREATE, IFNAME, LINKINFO, MASTER, NESTED},
    relay::tests::{bss, mac},
};
use std::time::{Duration, Instant};

fn idx(iface: &str) -> u32 {
    index(iface).unwrap()
}

fn create(name: &str, kind: &str, parent: Option<u32>, attrs: &[u8]) {
    let mut info = nl_attr(1, kind.as_bytes());
    if !attrs.is_empty() {
        info.extend(nl_attr(2 | NESTED, attrs));
    }
    let mut body = ifinfo(0, 0, 0, 0);
    if let Some(i) = parent {
        body.extend(nl_attr(5, &i.to_ne_bytes()));
    }
    body.extend(nl_attr(IFNAME, format!("{name}\0").as_bytes()));
    body.extend(nl_attr(LINKINFO | NESTED, &info));
    nl_request(libc::RTM_NEWLINK, CREATE, &body).unwrap();
}
fn set_attr(name: &str, kind: u16, attr: &[u8]) {
    let mut body = ifinfo(0, idx(name), 0, 0);
    body.extend(nl_attr(kind, attr));
    nl_request(libc::RTM_NEWLINK, 0, &body).unwrap();
}
fn create_vlan() {
    create("brv0.1", "vlan", Some(idx("brv0")), &nl_attr(1, &1u16.to_ne_bytes()));
    set_link(idx("brv0.1"), 0).unwrap();
}
fn vlan_bridge() {
    // Default PVID 0: only set_bridge_vlan can put our veth port on VLAN 1.
    let mut attrs = nl_attr(7, &[1]);
    attrs.extend(nl_attr(39, &0u16.to_ne_bytes()));
    create("brv0", "bridge", None, &attrs);
    set_link(idx("brv0"), 0).unwrap();
    let mut body = ifinfo(u8::try_from(libc::AF_BRIDGE).unwrap(), idx("brv0"), 0, 0);
    let mut spec = nl_attr(0, &2u16.to_ne_bytes()); // BRIDGE_FLAGS_SELF
    spec.extend(nl_attr(2, &[0u16.to_ne_bytes(), 1u16.to_ne_bytes()].concat()));
    body.extend(nl_attr(AF_SPEC | NESTED, &spec));
    nl_request(libc::RTM_SETLINK, 0, &body).unwrap();
    create_vlan();
}
fn recv(s: &Packet, want: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut buf = [0; 2048];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        match s.recv(&mut buf) {
            Ok((n, _)) if n >= 14 && want(&buf[..n]) => return buf[..n].to_vec(),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
            Err(e) => panic!("packet receive: {e}"),
        }
    }
    panic!("no matching packet")
}

fn exercise(vlan: bool) {
    assert_eq!(std::env::var("OXIDAIR_FT_NETTEST").as_deref(), Ok("1"));
    assert!(
        fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .all(|line| line.trim_start().starts_with("lo:")),
        "needs a fresh isolated network namespace"
    );
    probe().unwrap();
    let (master, bridge) = if vlan {
        vlan_bridge();
        ("brv0", "brv0.1")
    } else {
        create("br0", "bridge", None, &[]);
        set_link(idx("br0"), 0).unwrap();
        ("br0", "br0")
    };
    let _bridge = Port(master.into());
    add_veth("lan0", "lan1").unwrap();
    let _lan = Port("lan0".into());
    add_veth("ap0", "ap1").unwrap();
    let _ap = Port("ap0".into());
    let b = BSS { bridge: bridge.into(), iface: "ap0".into(), ..bss() };
    set_attr("ap0", 1, &b.bssid.0);
    for port in ["lan0", "ap0"] {
        set_link(idx(port), idx(master)).unwrap();
        if vlan {
            set_bridge_vlan(idx(port), 1).unwrap();
        }
    }
    for port in ["lan1", "ap1"] {
        set_link(idx(port), 0).unwrap();
    }
    let hostapd = packet_socket(idx(bridge), ETHER_RRB, false).unwrap();
    let lan = packet_socket(idx("lan1"), ETHER_RRB, false).unwrap();
    let roam = packet_socket(idx("lan1"), ETHER_ROAM, false).unwrap();
    let (tx, rx) = bounded(1);
    let mut relay = Relay::new(true, "", move |iface, m| tx.send((iface.to_owned(), m)).unwrap());
    relay.sync(vec![b.clone()]).unwrap();
    assert_eq!(master_of("uowft0").as_deref(), Some(master));
    thread::sleep(Duration::from_millis(300));

    // UniFi AP on lan1 broadcasts a request. Only the translated copy
    // from its BSSID to our AP's BSSID should reach hostapd as upstream.
    let (eth, peer, client) = (mac(30), mac(5), mac(1));
    lan.send(idx("lan1"), &frame(BROADCAST, eth, ETHER_RRB, &seq_req())).unwrap();
    let got = recv(&hostapd, |f| f[6..12] == peer.0);
    assert_eq!(got[..6], b.bssid.0);
    assert!(is_upstream(&got[14..]));
    hostapd.send(idx(bridge), &frame(peer, b.bssid, ETHER_RRB, &got[14..])).unwrap();
    let got = recv(&lan, |f| from_unifi(&f[14..]).is_some());
    assert_eq!(got[..6], BROADCAST.0);
    assert_eq!(got[6..12], relay.links[bridge].mac.0);
    let (_, src, dst) = from_unifi(&got[14..]).unwrap();
    assert_eq!((src, dst), (b.bssid, peer));

    // An authorization is announced. A newer move heard on the same
    // bridge drops that client on the right BSS.
    let now = clock::now() - clock::SECOND;
    lock(&relay.shared).joined("ap0", client, now);
    let got = recv(&roam, |f| f[..6] == ROAM_GROUP.0);
    let ro = parse_roam(&got[14..], &b.key).unwrap();
    assert_eq!((ro.bssid, ro.client, ro.time.as_unix()), (b.bssid, client, now.as_unix()));
    let p = Roam { bssid: peer, wlan: b.wlan, client, time: now + clock::SECOND }.bytes(&b.key).unwrap();
    roam.send(idx("lan1"), &frame(ROAM_GROUP, eth, ETHER_ROAM, &p)).unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), ("ap0".into(), client));

    set_attr("uowft0", MASTER, &0u32.to_ne_bytes());
    relay.sync(relay.serving()).unwrap();
    assert_eq!(master_of("uowft0").as_deref(), Some(master));
    if vlan {
        let old = idx(bridge);
        del_link(bridge).unwrap();
        create_vlan();
        assert_ne!(idx(bridge), old);
        relay.sync(relay.serving()).unwrap();
        assert_eq!(relay.links[bridge].index, idx(bridge));
    }
    relay.close();
    assert!(if_index("uowft0").is_none());
}

#[test]
#[ignore = "root in a throwaway network namespace"]
fn plumbing() {
    exercise(false);
}

#[test]
#[ignore = "root in a throwaway network namespace"]
fn plumbing_bridge_vlan() {
    exercise(true);
}
