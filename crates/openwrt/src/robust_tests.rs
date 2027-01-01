// SPDX-License-Identifier: GPL-2.0-or-later

//! Damaged output of every command that the daemon runs on the AP. SSIDs,
//! names and addresses in it come from the air and from clients.

use crate::collect::tests::{HT160, MULTI};
use crate::nftwatch_linux::{nft_deletes, Gone};
use crate::swconfig::tests::{BRIDGES, LEGACY};
use crate::*;
use base::robust::{each, golden, number, parts, text, Counting, Parts, Target};
use base::text::unhex;
use base::{ignore, Dur, Time};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use translate::{Guest, VAP};

#[global_allocator]
static COUNTING: Counting = Counting;

const NOW: Time = Time::unix(1_794_500_000);

/// The dump writes the last text of a name for each section of that name. The
/// names are those of our script, so they do not come by the thousand.
fn dump(out: &[u8]) {
    if String::from_utf8_lossy(out).matches("=== ").count() < 200 {
        ignore(scrub(out));
    }
}

fn readings() -> Vec<Parts> {
    let mut seeds = golden("openwrt/parse.jsonl", &["text"]);
    seeds.extend(golden("openwrt/fields.jsonl", &["text", "cfg", "prev"]));
    seeds.extend(each(
        [MULTI, HT160, LEGACY].map(String::from).into_iter().chain([
            LEGACY.to_string() + BRIDGES,
            r#"=== lldp
{"lldp":[{"interface":[{"name":"wan","chassis":[{"id":[{"type":"mac","value":"02:00:00:00:00:09"}],"descr":[{"value":"x"}]}],"port":[{"id":[{"value":"1"}],"descr":[{"value":"p1"}]}]}]}]}"#
                .into(),
        ]),
    ));
    seeds
}

/// A whole reading with everything that an inform makes of it.
#[test]
fn robust_reading() {
    Target::new("openwrt reading", readings()).every(2).run(|p| {
        let info = info_from_cfg(&text(p, 1));
        let prev =
            [p.get(2), p.first()].into_iter().flatten().find_map(|t| parse(t, NOW - Dur::secs(10)).ok());
        for report in [false, true] {
            let Ok(mut s) = parse_snapshot(&p[0], NOW, report) else { continue };
            ignore((s.partial_report(prev.as_ref()), s.neighbours(), s.describe(), s.downlink_ports()));
            s.keep_missing(prev.as_ref());
            let stations = StationSink::default();
            let caps = BTreeMap::from([("na".to_string(), RadioCaps::default())]);
            let first = s.fields(prev.as_ref(), &info, &caps, &stations);
            ignore(base::json::marshal(&Value::Object(first)));
            let before = s.clone();
            ignore(s.fields(Some(&before), &info, &caps, &stations));
            for v in s.radios.iter().flat_map(|r| &r.vaps) {
                ignore((
                    own_other_bands(&s, &v.ssid, &v.iface),
                    RoamingPeers::default().neighbors(&s, &v.ssid, &v.iface),
                ));
                for st in &v.stations {
                    stations.station_joined(&v.iface, &st.mac, NOW);
                    stations.station_left(&v.iface, &st.mac, NOW + Dur::secs(1));
                }
            }
            let thr = BTreeMap::from([("ath0".to_string(), -60), ("wifi0".to_string(), -60)]);
            let mut assist = RoamAssist::default();
            for t in 0..4 {
                let wnm = s
                    .radios
                    .iter()
                    .flat_map(|r| &r.vaps)
                    .flat_map(|v| &v.stations)
                    .map(|s| (s.mac.clone(), true));
                ignore(assist.step(&thr, &s, NOW + Dur::secs(t * 5), |_| {
                    Ok(BSSInfo { wnm: wnm.clone().collect(), neighbors: Vec::new() })
                }));
            }
        }
        dump(&p[0]);
        let mut hide = text_scrubber();
        ignore(hide(&text(p, 0)));
    });
}

#[test]
fn robust_scan() {
    let file = base::golden::root().join("crates/openwrt/testdata/iw-scan.txt");
    let survey = "Survey data from wlan0\n\tfrequency:\t5180 MHz [in use]\n\tnoise:\t\t-95 dBm\n\tchannel active time:\t1000 ms\n\tchannel busy time:\t100 ms\nSurvey data from wlan0\n\tfrequency:\t5200 MHz\n\tchannel active time:\t50 ms\n";
    let whole = std::fs::read_to_string(file).unwrap();
    let security = "BSS 02:00:00:00:00:09(on ap0)\n\tfreq: 5180\n\tcapability: ESS Privacy\n\tsignal: -47.00 dBm\n\tlast seen: 40 ms ago\n\tSSID: a\\x20b\\\\\\xff\n\tRSN:\n\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: PSK SAE FT/SAE\n\tVHT operation:\n\t\t * channel width: 1 (80 MHz)\n\t\t * center freq segment 1: 42\n";
    let seeds = [whole.as_str(), security].map(|s| parts([survey, s, &survey.replace("1000", "2000")]));
    Target::new("openwrt scan", seeds).every(2).run(|p| {
        let out = [&p[0], &b"@@SCAN@@\n"[..], &p[1], b"\n@@STEPS 1 9@@\n@@SURVEY@@\n", &p[2]].concat();
        let cl = Client::func(move |_, _| Ok(out.clone()));
        let mut old = ScanResult::default();
        for r in [cl.scan("ap0", 4), cl.scan_spare()] {
            let Ok((bss, sv)) = r else { continue };
            for (_, r) in split_bands(&bss, &sv, NOW) {
                let set = BTreeSet::from(["a b".to_string()]);
                ignore((scan_table(&r, NOW, &set, &set, &BTreeMap::new()), spectrum_rows(&r.spectrum)));
                old = keep_seen(&old, r.clone(), Dur::secs(3600));
                let ap = Radio {
                    ssid: "a b".into(),
                    iface: "ap0".into(),
                    encryption: "sae-mixed".into(),
                    ..Radio::default()
                };
                let results = BTreeMap::from([("na".to_string(), r)]);
                let found = RoamingPeers::default().report(&Snapshot::default(), &ap, "na", &results, NOW);
                ignore(found.iter().map(neighbor_element).collect::<Vec<_>>());
            }
        }
    });
}

/// Every command of the client with a damaged answer, and with no answer.
#[test]
fn robust_commands() {
    let mut cases = base::golden::cases("openwrt/client_commands.jsonl");
    cases.retain(|c| c.name.split(' ').next() != Some("bans")); // its bytes are passed on as they are
    let answer = |i: usize| cases[i].input["answer"].as_str().unwrap_or_default();
    let seeds = (0..cases.len()).map(|i| parts([i.to_string(), answer(i).to_string()]));
    Target::new("openwrt commands", seeds.collect::<Vec<_>>()).run(|p| {
        let i = usize::try_from(number(p, 0)).unwrap_or(0) % cases.len();
        let out = p[1].clone();
        let cl = Client::func(move |_, _| Ok(out.clone()));
        ignore(apply_golden_tests::call(&cl, &cases[i].name, &cases[i].input["args"]));
    });
}

fn guest() -> Guest {
    Guest {
        portal: true,
        portal_url: "http://192.0.2.7:8880/guest/s/default/".into(),
        portal_host: "192.0.2.7".into(),
        hosts: vec!["192.0.2.1".into()],
        vlans: vec!["77".into()],
        devnames: vec!["ath1".into()],
        ..Guest::default()
    }
}

/// The answers of ubus, uci, nft, ip and hostapd, one for each command in turn.
#[test]
fn robust_answers() {
    let mut seeds = Vec::new();
    for (file, field) in [
        ("parse_guest_stations", None),
        ("wifi_state", Some("text")),
        ("guest_ruleset", Some("out")),
        ("plan_guest_vlans", Some("out")),
        ("parse_mesh_bss", None),
    ] {
        seeds.extend(golden(&format!("openwrt/{file}.jsonl"), field.as_slice()));
    }
    seeds.extend(
        base::golden::cases("openwrt/apply_random.jsonl")
            .iter()
            .filter(|c| c.name.starts_with("setup") || c.name.starts_with("health"))
            .take(40)
            .map(|c| parts([c.input.as_str().or(c.input["out"].as_str()).unwrap_or_default()])),
    );
    seeds.extend(each([
        "UOW-ACS radio0 5g HE80 | 36 40\n\t* 5180 MHz [36]\n\t* 5260 MHz [52]\n\t  Radar detection\nUOW-ACS radio1 2g HT20 | \n\t* 2412.0 MHz [1]\n",
        "green:status green status 255\nblue:status blue status 255\nrgb:status rgb status 255\n",
        r#"{"value":["02:00:00:00:00:01","a","020000000001af180000802409"]}@@{"list":[["02:00:00:00:00:02","a","0200"]]}"#,
        "{\"ssid\":\"a\"}\n=== clients\n{\"clients\":{\"02:00:00:00:00:03\":{\"extended_capabilities\":[0,0,8]}}}@@{\"list\":[]}",
        "BSS phy0-ap1 br-lan\nradius\n11r\nciphers:phy0\nccmp:phy0\nwpad-mbedtls\n",
        "3\n",
        "yes",
        "ok\n",
    ]));
    Target::new("openwrt answers", seeds).sequence().run(|p| {
        p.iter().take(3).for_each(|out| dump(out));
        let (all, next) = (p.to_vec(), AtomicUsize::new(0));
        let cl = Client::func(move |_, _| {
            let out =
                all.get(next.fetch_add(1, Ordering::Relaxed) % all.len().max(1)).cloned().unwrap_or_default();
            if out.starts_with(b"fail") {
                return Err(base::exec::Failed { out, err: base::err!("exit status 1") });
            }
            Ok(out)
        });
        let ifs = ["phy0-ap1".to_string()];
        let g = guest();
        let now = NOW;
        ignore((
            cl.setup(),
            cl.collect(),
            cl.features(),
            cl.acs_failures().map(|f| {
                f.iter().map(|f| pick_channel(f, &BTreeMap::from([(36, i64::MAX)]))).collect::<Vec<_>>()
            }),
        ));
        ignore((cl.leds(), cl.show_led(LedState::default()), cl.guest_bridge(), cl.guest_table()));
        ignore((
            cl.guest_gateway(&ifs),
            cl.set_guest(&ifs, &g),
            cl.close_guest(&ifs),
            cl.save_guest_boot(&ifs, &g),
        ));
        ignore((cl.guest_vlans(&g, "192.0.2.7"), cl.check_vlans(true), cl.check_vlans(false)));
        ignore((
            cl.station_ssid("02:00:00:00:00:03"),
            cl.kick_guests("phy0-ap1", "a", ""),
            cl.bss_info("phy0-ap1"),
        ));
        let n = Neighbor {
            bssid: "02:00:00:00:00:02".into(),
            ssid: "a".into(),
            freq: 5180,
            channel: 36,
            ..Neighbor::default()
        };
        ignore((cl.sync_neighbors("phy0-ap1", &[n]), cl.ensure_scan_iface(), cl.guard_mesh_down()));
        ignore((cl.wifi_healthy(), cl.check_rollback(now), cl.clock(), cl.beep(), cl.has_tc()));
        ignore((
            cl.same_ap_links(&BTreeMap::from([("phy0-ap1".to_string(), 7)])),
            cl.remove_mesh(),
            cl.sync_mesh_down(true),
        ));
        if let Ok((stations, _)) = cl.guest_stations() {
            let grants = stations.into_iter().filter_map(|(mac, s)| {
                s.keeps(&s.id()).map(|station| (mac, GuestGrant { station, end: now + Dur::secs(60) }))
            });
            ignore(cl.set_guest_grants(&grants.collect()));
        }
        if let Ok(w) = cl.wifi_state() {
            let vaps = [VAP { ssid: "Guest".into(), device: "radio0".into(), guest: true, scheduled: false }];
            let phys = BTreeMap::from([("radio0".to_string(), "phy0".to_string())]);
            ignore((
                w.guest_ifnames(&vaps, &phys),
                w.guest_bss(&vaps),
                w.wlans(&ifs),
                w.retained_guest_ifnames(&ifs),
            ));
            ignore((
                w.guest_ifnames_after(&[], &vaps, &phys),
                w.uncovered(&[], &vaps, &phys, &ifs),
                w.station(),
                w.off("x"),
            ));
        }
    });
}

/// The parsers that no command above reaches, or only behind a check.
#[test]
fn robust_parsers() {
    let arp =
        "IP address HW type Flags HW address Mask Device\n192.0.2.3 0x1 0x2 02:00:00:00:00:03 * br-lan\n";
    let mut seeds = golden("openwrt/parse_mesh_bss.jsonl", &[]);
    seeds.extend(golden("openwrt/parse_roaming_peers.jsonl", &[]));
    seeds.extend(golden("openwrt/lease_problem.jsonl", &["lease"]));
    seeds.extend(each([arp, "NIC statistics:\n     RxGoodByte: 5\n     TxByte: 6\n     RXUnicast: 7\n"]));
    Target::new("openwrt parsers", seeds).run(|p| {
        let s = text(p, 0);
        if let Some(b) = parse_mesh_bss(&s) {
            ignore((
                pick_parent(std::slice::from_ref(&b), "", "a", &[]),
                other_parent(&[b], "", "a", &["02:00:00:00:00:10".into()]),
            ));
        }
        if let Ok((peers, _)) = parse_roaming_peers(&p[0]) {
            ignore((peers.ft_limits(), peers.neighbors(&Snapshot::default(), "x", "ap0")));
        }
        ignore((
            guest_vlan::parse_lease(&s),
            guest_arp::parse_number(&s),
            Prefix::parse(&s),
            portal_query(&s),
        ));
        ignore((
            guest_arp::parse_guest_lan(&s, &[]),
            guest::nft_elements(&s),
            current_survey(&s, number(p, 0)),
        ));
        ignore((
            guest_binding::macs_on(&s, Ipv4Addr::new(192, 0, 2, 3).into(), "br-lan"),
            port_mib::parse_port_mib(&s),
        ));
        ignore((guest::portal_start(&s), mesh_serials(&[&s]), parse_fdb(&p[0])));
    });
}

/// Bytes of the kernel and of beacons.
#[test]
fn robust_binary() {
    let message = |kind: u16, body: &[u8]| {
        let mut b = u32::try_from(body.len() + 16).unwrap().to_ne_bytes().to_vec();
        b.extend(kind.to_ne_bytes());
        b.extend([0; 10]);
        b.extend(body);
        b.resize(b.len().next_multiple_of(4), 0);
        b
    };
    let deleted = message(10 << 8 | 2, b"\x07\0\0\0\x11\0\x01\0unifi_guest\0\0\0\0");
    let learned = message(
        libc::RTM_NEWNEIGH,
        &[
            &[7, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0][..],
            b"\x0a\0\x02\0\x02\0\0\0\0\x01\0\0",
            b"\x06\0\x05\0\x14\0\0\0",
        ]
        .concat(),
    );
    let element = unhex("dd1900156d00010108010200008106020000000010").unwrap();
    Target::new("openwrt binary", each([deleted.repeat(3), learned.repeat(2), element])).run(|p| {
        nft_deletes(&p[0], &mut Gone::new());
        let mut port = Port::default();
        ignore(port_vlan_linux::datagram(&mut BTreeMap::from([(4, &mut port)]), &p[0]));
        for usage in
            [meshparent::SerialUse::Preference, meshparent::SerialUse::Parent, meshparent::SerialUse::Child]
        {
            ignore(meshparent::mesh_element_serial(&p[0], usage));
        }
    });
}

/// The JSON of an answer with each field of each object twice, as some of
/// OpenWrt's programs send it: first without what is in it, then whole.
fn doubled(v: &Value, out: &mut String) {
    let list = |out: &mut String, ends: [char; 2], items: &[String]| {
        out.push(ends[0]);
        out.push_str(&items.join(","));
        out.push(ends[1]);
    };
    match v {
        Value::Object(m) => {
            let items = m.iter().map(|(k, v)| {
                let (key, mut whole) = (Value::from(k.as_str()), String::new());
                doubled(v, &mut whole);
                let first = match v {
                    Value::Object(_) => "{}".to_string(),
                    Value::Array(_) => "[]".into(),
                    v => v.to_string(),
                };
                format!("{key}:{first},{key}:{whole}")
            });
            list(out, ['{', '}'], &items.collect::<Vec<_>>());
        }
        Value::Array(a) => {
            let items = a.iter().map(|v| {
                let mut item = String::new();
                doubled(v, &mut item);
                item
            });
            list(out, ['[', ']'], &items.collect::<Vec<_>>());
        }
        v => out.push_str(&v.to_string()),
    }
}

/// Does that with each JSON document in the output of a script.
fn repeat_fields(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, doc)) = rest.find('{').and_then(|i| rest.split_at_checked(i)) {
        out.push_str(before);
        let mut all = serde_json::Deserializer::from_str(doc).into_iter::<Value>();
        let end = if let Some(Ok(v)) = all.next() {
            doubled(&v, &mut out);
            all.byte_offset()
        } else {
            out.push('{');
            1
        };
        rest = doc.get(end..).unwrap_or_default();
    }
    out + rest
}

/// A repeated field is no error, and the last one counts: "mode" comes twice in
/// the wireless status of OpenWrt 24.10.
#[test]
fn repeated_fields() {
    assert_eq!(repeat_fields("a\n{\"b\":[1]} {x"), "a\n{\"b\":[],\"b\":[1]} {x");
    for p in readings().iter().flatten() {
        let text = String::from_utf8_lossy(p);
        let read = |t: &str| parse(t.as_bytes(), NOW).map_err(|e| e.to_string());
        if let Ok(s) = read(&text) {
            assert_eq!(read(&repeat_fields(&text)).as_ref(), Ok(&s), "{text}");
        }
    }
    let answer = |text: String| Client::func(move |_, _| Ok(text.clone().into_bytes()));
    for c in base::golden::cases("openwrt/apply_random.jsonl") {
        let health = c.input["out"].as_str();
        let Some(text) = health.or(c.input.as_str()) else { continue };
        let of = |text: &str| {
            let cl = answer(text.into());
            let why = cl.wifi_healthy().why;
            // An error names the place, which is another one
            (why.split(" at line").next().map(String::from), cl.setup().ok())
        };
        assert_eq!(of(&repeat_fields(text)), of(text), "{}", c.name);
    }
    for c in base::golden::cases("openwrt/wifi_state.jsonl") {
        let of = |text: &str| answer(text.into()).wifi_state().ok().map(|w| format!("{w:?}"));
        let text = c.input["text"].as_str().unwrap();
        assert_eq!(of(&repeat_fields(text)), of(text), "{}", c.name);
    }
    for p in golden("openwrt/parse_guest_stations.jsonl", &[]) {
        let of = |text: &str| answer(text.into()).guest_stations().ok().map(|s| format!("{s:?}"));
        let text = text(&p, 0);
        assert_eq!(of(&repeat_fields(&text)), of(&text), "{text}");
    }
}
