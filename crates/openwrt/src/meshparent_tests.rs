// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::{golden::cases, text::hex};
use serde_json::json;
use translate::mesh_element;

const PRO: &str = "02:00:00:00:00:10";
const LITE: &str = "02:00:00:00:00:40";
const OPEN: &str = "02:00:00:00:00:80";
const AP: &str = "02:00:00:01:00:10";
const SECOND: &str = "02:00:00:00:00:41";
const OTHER: &str = "02:00:00:00:00:66";

#[test]
fn serials() {
    assert_eq!(
        mesh_serials(&[PRO, "", "02-00-00-00-00-40", "junk", "020000000010", "02:00:00:00:00:10' x"]),
        [PRO, LITE]
    );
    assert_eq!(mesh_serials(&["", ""]), Vec::<String>::new());
}

#[test]
fn element_serial() {
    let full = mesh_element(PRO, 0xe537);
    let ssid = "0003616263";
    for (data, want) in [
        (&*format!("{ssid}dd0400500000{full}"), PRO),
        (ssid, ""),
        ("", ""),
        ("dd0d00156d00010120010237e58100", ""),
        ("dd0d00156d00010008010237e58100", ""),
        (full.get(..40).unwrap(), ""),
        (&format!("ddff{}", full.get(4..).unwrap()), ""),
        ("dd0f00156d00010128010237e581ff0102", ""),
        ("dd1200156d00010128010237e581050200000000", ""),
        ("dd1b00156d00010128010237e581060200000000018106020000000002", "02:00:00:00:00:02"),
        ("dd0600156d000101", ""),
    ] {
        assert_eq!(mesh_element_serial(&unhex(data).unwrap(), SerialUse::Preference), want, "{data}");
    }
    let mut seed = 1u32;
    let mut rand = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (seed >> 8) as usize
    };
    let data = unhex(&format!("{ssid}{full}{ssid}")).unwrap();
    for i in 0..20000 {
        let mut b = data.clone();
        for _ in 0..=i % 4 {
            b[rand() % data.len()] = rand().to_le_bytes()[0];
        }
        mesh_element_serial(&b[..rand() % (data.len() + 1)], SerialUse::Preference);
    }
}

#[test]
fn parse() {
    let b = parse_mesh_bss("id=7\nbssid=02:00:00:01:00:10\nlevel=-61\nage=3\nie=0003616263\nssid=vwire-1\n")
        .unwrap();
    assert_eq!(
        (b.id, b.bssid.as_str(), b.level, b.age, b.ies.len(), b.ssid.as_str()),
        (7, AP, -61, 3, 5, "vwire-1")
    );
    for bad in
        ["", "FAIL\n", "id=x\nbssid=02:00:00:00:00:10\n", "id=1\nbssid=02:00:00:00:00:10 x\n", "id=1\n"]
    {
        assert!(parse_mesh_bss(bad).is_none());
    }
}

fn bss(bssid: &str, level: i64, device: &str) -> MeshBSS {
    MeshBSS {
        bssid: bssid.into(),
        level,
        age: 2,
        ssid: "vwire-1".into(),
        ies: if device.is_empty() { vec![] } else { unhex(&mesh_element(device, 0)).unwrap() },
        ..Default::default()
    }
}

#[test]
fn pick() {
    let other = || bss(OTHER, -50, "");
    let ap = || bss(AP, -70, "");
    let lite = || bss(SECOND, -40, "");
    let also = "06:00:00:01:00:10";
    let both = || vec![PRO, LITE];
    for (seen, present, wanted, to, first) in [
        // The AC Pro raises the fourth byte, the Lite and OpenWrt the sixth.
        (vec![other(), ap()], OTHER, vec![PRO], AP, false),
        (vec![other(), lite()], OTHER, vec![LITE], SECOND, false),
        (vec![other(), bss("02:00:00:00:00:82", -60, "")], OTHER, vec![OPEN], "02:00:00:00:00:82", false),
        (vec![other(), bss("02:00:00:00:00:77", -60, PRO)], OTHER, vec![PRO], "02:00:00:00:00:77", false),
        (vec![other(), bss(AP, -60, LITE)], OTHER, vec![PRO], "", false),
        (vec![other()], OTHER, both(), "", false),
        (vec![other(), lite()], OTHER, both(), SECOND, false),
        (vec![lite(), ap()], OTHER, both(), AP, false),
        (vec![lite(), ap()], SECOND, both(), AP, false),
        (vec![lite()], SECOND, both(), "", false),
        (vec![ap(), bss(also, -40, "")], AP, both(), "", true),
        (vec![], AP, vec![PRO], "", true),
        (vec![ap(), bss(also, -60, "")], OTHER, vec![PRO], also, false),
        (vec![bss(AP, -83, "")], OTHER, vec![PRO], "", false),
        (vec![MeshBSS { age: 500, ..ap() }], OTHER, vec![PRO], "", false),
        (vec![MeshBSS { age: 9, ..ap() }, other()], OTHER, vec![PRO], "", false),
        (vec![MeshBSS { age: 5, ..ap() }, other()], OTHER, vec![PRO], AP, false),
        (vec![MeshBSS { ssid: "vwire-2".into(), ..ap() }], OTHER, vec![PRO], "", false),
    ] {
        assert_eq!(
            pick_parent(&seen, present, "vwire-1", &mesh_serials(&wanted)),
            (to.into(), first),
            "{seen:?}"
        );
    }
}

#[test]
fn other() {
    for (fields, want) in [
        ("level=-62\nage=3", OTHER),
        ("level=-83\nage=3", ""),
        ("level=-60\nage=15", ""),
        ("level=-60\nage=-1", ""),
        ("level=-60\nage=x", ""),
        ("level=bad\nage=3", ""),
        ("level=-65", ""),
        ("level=-65\nage=3\nssid=wrong", ""),
        ("level=-65\nage=3\nflags=[ESS]", ""),
    ] {
        let b =
            parse_mesh_bss(&format!("id=2\nbssid={OTHER}\nssid=x\nflags=[WPA2-PSK-CCMP][ESS]\n{fields}\n"))
                .unwrap();
        let now = MeshBSS { bssid: PRO.into(), ssid: "x".into(), level: -50, ..Default::default() };
        assert_eq!(other_parent(&[now, b], PRO, "x", &[]), want, "{fields}");
    }
}

#[test]
fn golden_parse_mesh_bss() {
    for c in cases("openwrt/parse_mesh_bss.jsonl") {
        let out=parse_mesh_bss(c.input.as_str().unwrap()).map(|b|json!({"ID":b.id,"BSSID":b.bssid,"SSID":b.ssid,"Level":b.level,"Age":b.age,"Flags":b.flags,"IEs":hex(&b.ies)}));
        assert_eq!(json!(out), c.output, "{}", c.name);
    }
}

#[test]
fn golden_pick_parent() {
    for c in cases("openwrt/pick_parent.jsonl") {
        let q = c.input;
        let seen: Vec<_> = q["seen"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|b| MeshBSS {
                id: b["ID"].as_i64().unwrap(),
                bssid: b["BSSID"].as_str().unwrap().into(),
                ssid: b["SSID"].as_str().unwrap().into(),
                age: b["Age"].as_i64().unwrap(),
                level: b["Level"].as_i64().unwrap(),
                flags: b["Flags"].as_str().unwrap().into(),
                ies: unhex(b["IEs"].as_str().unwrap()).unwrap(),
            })
            .collect();
        let present = q["present"].as_str().unwrap();
        let ssid = q["ssid"].as_str().unwrap();
        let serials: Vec<_> =
            q["serials"].as_array().into_iter().flatten().map(|s| s.as_str().unwrap().to_string()).collect();
        let (to, first) = pick_parent(&seen, present, ssid, &serials);
        let other = other_parent(&seen, present, ssid, &serials);
        assert_eq!(json!({"to":to,"first":first,"other":other}), c.output, "{}", c.name);
    }
}
