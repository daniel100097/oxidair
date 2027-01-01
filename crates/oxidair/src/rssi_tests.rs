// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use openwrt::{Radio, Station};
use std::sync::{Arc, Mutex};

const WEAK: &str = "02:00:00:00:00:03";

fn ap() -> (Client, Arc<Mutex<Vec<String>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    let ap = Client::func(move |cmd, _| {
        seen.lock().unwrap().push(cmd.to_string());
        Ok(Vec::new())
    });
    (ap, calls)
}

fn reading(band: &str, iface: &str, bssid: &str, signal: i64) -> Snapshot {
    let sta = Station { mac: WEAK.into(), signal, ..Station::default() };
    let vap = Radio {
        iface: iface.into(),
        bssid: bssid.into(),
        mode: "Master".into(),
        stations: vec![sta],
        ..Radio::default()
    };
    let radio = Radio { band: band.into(), vaps: vec![vap], ..Radio::default() };
    Snapshot { radios: vec![radio], ..Snapshot::default() }
}

// A client that stays below the minimum is disconnected from the BSS where it
// was read, and the 30 s begin again when it changes the BSS.
#[test]
fn min_rssi_kick() {
    const CFG: &str = "stamgr.1.radio=ng\nstamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=20\n\
        stamgr.2.radio=na\nstamgr.2.minrssi.status=true\nstamgr.2.minrssi.rssi=20\n";
    let clock = clock::freeze(Time::unix(1000));
    let (ap, calls) = ap();
    let mut rules = SignalRules::default();
    let mut read = |radio: i64, signal| {
        let (band, iface, bssid) = match radio {
            0 => ("ng", "phy0-ap0", "02:00:00:00:00:10"),
            _ => ("na", "phy1-ap0", "02:00:00:00:00:11"),
        };
        rules.signal_rules(&ap, Some(&reading(band, iface, bssid, signal)), CFG, true);
        let calls = calls.lock().unwrap();
        calls.iter().filter(|c| c.contains("del_client")).cloned().collect::<Vec<_>>()
    };
    read(0, -80);
    clock.advance(Dur::secs(29));
    read(1, -80); // moved to the other band
    clock.advance(Dur::secs(5));
    assert_eq!(read(1, -80), [""; 0], "disconnected 5 s after it moved");
    clock.advance(Dur::secs(25));
    let kicks = read(1, -80);
    let own = kicks.len() == 1 && kicks[0].contains("hostapd.phy1-ap0 del_client") && kicks[0].contains(WEAK);
    assert!(own && !kicks[0].contains("ubus list"), "not disconnected from its own BSS alone: {kicks:?}");
    // one good reading ends the row
    read(1, -80);
    clock.advance(Dur::secs(20));
    read(1, -60);
    clock.advance(Dur::secs(20));
    assert_eq!(read(1, -80).len(), 1, "disconnected after a good reading");
    assert!(ap.kick_from("phy0-ap0;reboot", WEAK).is_err(), "took a bad interface name");
}

// A reading that failed is the one before it again. It says nothing about now.
#[test]
fn min_rssi_stale() {
    const CFG: &str = "stamgr.1.radio=ng\nstamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=20\n";
    let clock = clock::freeze(Time::unix(1000));
    let (ap, calls) = ap();
    let s = reading("ng", "phy0-ap0", "02:00:00:00:00:10", -80);
    let mut rules = SignalRules::default();
    rules.signal_rules(&ap, Some(&s), CFG, true);
    for _ in 0..6 {
        clock.advance(Dur::secs(10));
        rules.signal_rules(&ap, Some(&s), CFG, false);
    }
    rules.signal_rules(&ap, Some(&s), CFG, true);
    assert_eq!(calls.lock().unwrap().len(), 0, "disconnected on an old reading");
    clock.advance(Dur::secs(31));
    rules.signal_rules(&ap, Some(&s), CFG, true);
    assert_eq!(calls.lock().unwrap().len(), 1, "after two readings that hold");
}
