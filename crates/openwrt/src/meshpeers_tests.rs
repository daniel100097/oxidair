// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
use crate::{
    mesh::run::TestDir,
    meshdown::tests::{downlink, MESH_CHILDREN},
};
use base::text::base64;
use std::{os::unix::net::UnixDatagram, thread, time::Duration};
use translate::mesh_element;

const DEVICE: &str = "02:00:00:00:00:21";
const STA: &str = "02:00:00:00:00:04";
const FALLBACK: &str = "02:00:00:00:00:03";
const DUMP: &str = r###"=== board
{"model":"x"}
=== wstatus
{"radio1":{"config":{"band":"5g"},"interfaces":[{"section":"unifi_mesh","ifname":"sta0"}]}}
=== iface sta0 phy1
{"ssid":"vwire-1","mode":"Client","channel":36,"frequency":5180}
=== assoc sta0
{"results":[{"mac":"02:00:00:00:00:04","rx":{"packets":1}}]}
=== fdb
020000000003 2 0 100 0
"###;

#[test]
fn parent() {
    let elem = mesh_element(DEVICE, 0);
    let probe = format!("ie={elem}");
    for (bss, ssid, data, want) in [
        (STA, "vwire-1", probe.clone(), DEVICE),
        (STA, "vwire-1", format!("beacon_ie={elem}"), DEVICE),
        ("02:00:00:00:00:05", "vwire-1", probe.clone(), FALLBACK),
        (STA, "other", probe.clone(), FALLBACK),
        (STA, "vwire-1", format!("{probe}!"), FALLBACK),
        (STA, "vwire-1", format!("{probe}\nbeacon_ie={}", mesh_element(STA, 0)), FALLBACK),
        (STA, "vwire-1", String::new(), FALLBACK),
    ] {
        let mut s = crate::parse(DUMP.as_bytes(), now()).unwrap();
        let dir = TestDir::new();
        let sock = UnixDatagram::bind(format!("{}/sta0", dir.0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let responder = thread::spawn(move || {
            let mut cmd = [0; 100];
            let (n, peer) = sock.recv_from(&mut cmd).unwrap();
            assert_eq!(&cmd[..n], format!("BSS {STA} MASK=0x801403").as_bytes());
            sock.send_to_addr(format!("bssid={bss}\nssid={ssid}\n{data}\n").as_bytes(), &peer).unwrap();
        });
        s.mesh_peers(&Client::func(|_, _| panic!("no child")), &dir.0);
        responder.join().unwrap();
        let m = s.fields(
            None,
            &crate::CfgInfo::default(),
            &std::collections::BTreeMap::new(),
            &crate::StationSink::default(),
        );
        assert_eq!(m["uplink_bssid"], STA);
        assert_eq!(m["vap_table"][0]["sta_table"][0]["serialno"], want);
    }
    let mut s = crate::parse(DUMP.replace("unifi_mesh", "other").as_bytes(), now()).unwrap();
    assert!(!s
        .fields(
            None,
            &crate::CfgInfo::default(),
            &std::collections::BTreeMap::new(),
            &crate::StationSink::default()
        )
        .contains_key("uplink_bssid"));
}

fn child_element() -> String {
    mesh_element(DEVICE, 0).replacen("00010128", "00010124", 1)
}

#[test]
fn child() {
    let elem = child_element();
    for (ie, want) in [
        (elem.clone(), DEVICE),
        (mesh_element(DEVICE, 0), ""),
        (format!("{elem}{elem}"), ""),
        (format!("{elem}dd"), ""),
        (format!("{}0300", elem.get(..elem.len() - 4).unwrap()), ""),
        (elem.replacen("8106020000000021", "8106000000000000", 1), ""),
        (elem.replacen("810602", "810603", 1), ""),
        (String::new(), ""),
    ] {
        let data = serde_json::json!({"probe_ie":base64(&unhex(&elem).unwrap()),"assoc_ie":base64(&unhex(&ie).unwrap())});
        let cl = Client::func(move |cmd, _| {
            assert_eq!(
                cmd,
                format!(r#"ubus -t 1 call hostapd.uowmesh0 get_sta_ies '{{"address":"{STA}"}}'"#)
            );
            Ok(data.to_string().into_bytes())
        });
        assert_eq!(cl.child_serial(STA).unwrap_or_default(), want);
        assert!(cl.child_serial(&format!("{STA}'")).is_none());
    }
}

#[test]
fn child_inform() {
    let assoc = serde_json::json!({"assoc_ie":base64(&unhex(&child_element()).unwrap())}).to_string();
    for (data, want) in [
        (assoc, DEVICE),
        (r#"{"assoc_ie":"!"}"#.into(), "02:10:00:00:00:11"),
        (r#"{"assoc_ie":"#.into(), "02:10:00:00:00:11"),
    ] {
        let mut s = crate::parse(MESH_CHILDREN.as_bytes(), now()).unwrap();
        let cl = Client::func(move |cmd, _| {
            Ok(if cmd.contains("02:10:00:00:00:12") { data.as_bytes().to_vec() } else { vec![] })
        });
        s.mesh_peers(&cl, "");
        let m = s.fields(
            None,
            &crate::CfgInfo::default(),
            &std::collections::BTreeMap::new(),
            &crate::StationSink::default(),
        );
        let stas = &downlink(&m)["sta_table"];
        assert_eq!(stas[0]["serialno"], want);
        assert!(stas[1].get("serialno").is_none());
    }
}

#[test]
fn valid() {
    assert!(valid_mac("02:00:00:00:00:ab"));
    for bad in [
        "00:00:00:00:00:00",
        "03:00:00:00:00:01",
        "02:00:00:00:00:AB",
        "02-00-00-00-00-01",
        "02:00:00:00:00:01:02:03",
        "02:00:00:00:00:01\n",
    ] {
        assert!(!valid_mac(bad));
    }
}
