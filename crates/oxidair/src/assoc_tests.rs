// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::daemon::Daemon;
use crate::tool_tests::TempDir;
use base::clock;
use netcheck::Taps;
use openwrt::{Client, Radio, Station};
use std::sync::Arc;

const CLIENT: &str = "02:00:00:00:00:01";

fn snapshot(signal: i64) -> Snapshot {
    let station = Station { mac: CLIENT.to_uppercase(), signal, ..Station::default() };
    let vap = Radio { iface: "phy0-ap0".into(), stations: vec![station], ..Radio::default() };
    Snapshot {
        radios: vec![Radio { vaps: vec![vap], ..Radio::default() }],
        vap_names: [("phy0-ap0".to_string(), "ath0".to_string())].into(),
        ..Snapshot::default()
    }
}

fn seen(outcome: Outcome) -> Connection {
    Connection {
        number: 7,
        iface: "phy0-ap0".into(),
        mac: CLIENT.into(),
        outcome,
        dhcp: None,
        dns: None,
        dns_responses: 0,
        gateway: None,
    }
}

fn event(c: &Connection) -> String {
    let m = payload(c, &snapshot(-61)).unwrap();
    m.iter()
        .filter(|(k, _)| !["mac", "message_type", "vap"].contains(&k.as_str()))
        .fold(String::new(), |s, (k, v)| s + k + "=" + v + " ")
}

#[test]
fn events_as_the_firmware_writes_them() {
    let good = Connection {
        dhcp: Some(Dur::millis(80)),
        dns: Some(Dur::millis(130)),
        dns_responses: 2,
        gateway: Some(true),
        ..seen(Outcome::Success)
    };
    assert_eq!(
        event(&good),
        "arp_reply_gw_seen=yes avg_rssi=-61 dns_resp_seen=yes dns_responses=2 event_id=7 event_type=success ip_assign_type=dhcp ip_delta=80000 traffic_delta=130000 "
    );
    assert_eq!(
        event(&Connection { dns: Some(Dur(0)), dns_responses: 1, ..seen(Outcome::Fixup) }),
        "avg_rssi=-61 dns_resp_seen=yes dns_responses=1 event_id=7 event_type=fixup traffic_delta=1 "
    );
    assert_eq!(
        event(&seen(Outcome::NoAddress { silent: true })),
        "avg_rssi=-61 dhcp_noresp=1 event_id=7 event_type=failure ip_failures=1 "
    );
    assert_eq!(
        event(&seen(Outcome::NoDns { timeouts: 3 })),
        "avg_rssi=-61 dns_resp_seen=no dns_timeouts=3 event_id=7 event_type=failure "
    );
    let m = payload(&good, &snapshot(0)).unwrap();
    assert_eq!((m["message_type"].as_str(), m["vap"].as_str()), ("STA_ASSOC_TRACKER", "ath0"));
    assert!(!m.contains_key("avg_rssi"), "no reading of the signal is not 0 dBm");
}

#[test]
fn a_client_that_is_gone_has_no_event() {
    let c = seen(Outcome::NoAddress { silent: true });
    assert_eq!(payload(&c, &Snapshot::default()), None);
    let other = Connection { mac: "02:00:00:00:00:02".into(), ..c };
    assert_eq!(payload(&other, &snapshot(-61)), None);
}

/// A client's DHCP DISCOVER.
fn discover() -> Vec<u8> {
    let mac = [2, 0, 0, 0, 0, 1];
    let mut f = [[255; 6].as_slice(), &mac, &[8, 0, 0x45]].concat();
    f.resize(14 + 20 + 8 + 240, 0);
    f[23] = 17; // UDP, 68 to 67
    f[34..38].copy_from_slice(&[0, 68, 0, 67]);
    f[42..45].copy_from_slice(&[1, 1, 6]);
    f[70..76].copy_from_slice(&mac);
    f[278..282].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    f.extend([53, 1, 1, 255]);
    f
}

/// The names of the VAPs are only there once the fields of the reading are.
#[test]
fn a_reading_queues_the_events() {
    for (adopted, capability, want) in
        [(true, "notif,notif-assoc-stat", 1), (true, "notif", 0), (false, "notif,notif-assoc-stat", 0)]
    {
        let clock = clock::freeze(Time::unix(1_000_000));
        let dir = TempDir::new();
        let ap = Arc::new(Client::func(|_, _| panic!("unexpected command")));
        let mut d = Daemon::test(&ap, &dir);
        d.core.x.s.adopted = adopted;
        d.core.x.s.mgmt_cfg = format!("capability={capability}\n");
        let taps = Taps::new();
        taps.watch.joined("phy0-ap0", CLIENT, clock::now());
        taps.watch.frame("phy0-ap0", &discover(), false, clock::now());
        let mut w = ClientWatch::new("", ap.stations.clone(), Some(taps.watch.clone()));
        w.taps = Some(taps);
        d.clients = Some(w);
        clock.advance(Dur::secs(16));
        let mut s = snapshot(-61);
        s.vap_names.clear();
        let radio = &mut s.radios[0];
        (radio.section, radio.band, radio.channel) = ("radio0".into(), "ng".into(), 6);
        radio.vaps[0].ssid = "x".into();
        let room = d.core.x.event_room();
        d.ap_fields(&ap, s, CfgInfo::default());
        assert_eq!(room - d.core.x.event_room(), want, "{adopted} {capability}");
    }
}
