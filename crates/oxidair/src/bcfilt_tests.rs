// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::err;
use base::exec::Failed;
use base::log::capture;
use openwrt::Radio;
use std::sync::{Arc, Mutex};

fn policy() -> BTreeMap<WLANKey, BroadcastFilter> {
    let key = WLANKey { ssid: "test".into(), radio: "wifi0".into() };
    let filter = BroadcastFilter { sources: vec!["02:00:00:00:00:02".into()], ..Default::default() };
    [(key, filter)].into()
}

fn reading(iface: &str, if_index: i64) -> Snapshot {
    let vap = Radio {
        mode: "Master".into(),
        ssid: "test".into(),
        iface: iface.into(),
        if_index,
        ..Radio::default()
    };
    let radio = Radio { vaps: vec![vap], ..Radio::default() };
    Snapshot { mac: "02:00:00:00:00:01".into(), radios: vec![radio], ..Snapshot::default() }
}

#[test]
fn broadcast_wlan_changes() {
    #[derive(Default)]
    struct Nft {
        writes: u32,
        rules: String,
        fail: bool,
    }
    // A daemon before this one can have left its table. It is looked for once
    let nft = Arc::new(Mutex::new(Nft { rules: "of an earlier daemon".into(), fail: true, writes: 0 }));
    let n = nft.clone();
    let ap = Client::func(move |cmd, stdin| {
        let mut n = n.lock().unwrap();
        n.writes += 1;
        if n.fail {
            return Err(Failed::new(err!("nft unavailable")));
        }
        if cmd == "nft -f -" {
            n.rules = String::from_utf8(stdin.unwrap().to_vec()).unwrap();
        } else {
            assert!(cmd.contains("delete table bridge unifi_bcfilt"), "{cmd}");
            n.rules.clear();
        }
        Ok(Vec::new())
    });
    let clock = clock::freeze(Time::unix(1_000_000));
    let mut b = BroadcastState::default();
    b.reconcile(&ap, None);
    nft.lock().unwrap().fail = false;
    clock.advance(Dur::secs(30));
    for _ in 0..3 {
        b.reconcile(&ap, None);
    }
    let state = || {
        let n = nft.lock().unwrap();
        (n.writes, n.rules.clone())
    };
    assert_eq!(state(), (2, String::new()), "inactive filter");
    nft.lock().unwrap().writes = 0;
    b.policy = policy();
    b.reconcile(&ap, Some(&reading("phy0-ap0", 10)));
    b.reconcile(&ap, Some(&reading("phy0-ap2", 10)));
    let (writes, rules) = state();
    assert!(writes == 1 && rules.contains("oif 10 "), "rename: {writes} {rules}");
    nft.lock().unwrap().fail = true;
    b.reconcile(&ap, Some(&reading("phy0-ap2", 20)));
    nft.lock().unwrap().fail = false;
    clock.advance(Dur::secs(30));
    b.reconcile(&ap, Some(&reading("phy0-ap2", 20)));
    let (writes, rules) = state();
    assert!(writes == 3 && rules.contains("oif 20 ") && !rules.contains("oif 10 "), "replacement: {rules}");
    b.reconcile(&ap, Some(&reading("bad;reboot", 20)));
    assert_eq!(state().1, "", "stale policy");
}

#[test]
fn broadcast_retry() {
    let clock = clock::freeze(Time::unix(1_000_000));
    let tries = Arc::new(Mutex::new(0));
    let t = tries.clone();
    let ap = Client::func(move |_, _| {
        let mut t = t.lock().unwrap();
        *t += 1;
        if *t <= 3 {
            return Err(Failed::new(err!("bridge unavailable")));
        }
        Ok(Vec::new())
    });
    let mut b = BroadcastState { policy: policy(), ..BroadcastState::default() };
    let ((), logged) = capture(|| {
        for second in 0..=90 {
            b.reconcile(&ap, Some(&reading("phy0-ap0", 10)));
            let want = 1 + i32::from(second >= 30) + i32::from(second >= 90);
            assert_eq!(*tries.lock().unwrap(), want, "at {second}s");
            clock.advance(Dur::secs(1));
        }
    });
    assert_eq!(logged.matches("kmod-nft-bridge").count(), 1, "{logged}");
    b.reconcile(&ap, Some(&reading("phy0-ap0", 11)));
    assert!(*tries.lock().unwrap() == 4 && b.last.unwrap().contains("oif 11 "), "missed replacement");
}
