// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::{golden, json};

#[test]
fn golden_fields() {
    for case in golden::cases("openwrt/fields.jsonl") {
        let input = &case.input;
        let parse = |text: &str, at: &str| {
            crate::parse(text.as_bytes(), Time::unix(input[at].as_i64().unwrap())).unwrap()
        };
        let mut s = parse(input["text"].as_str().unwrap(), "now");
        let prev = input["prev"].as_str().map(|t| parse(t, "prev_now"));
        let info = info_from_cfg(input["cfg"].as_str().unwrap());
        let mut caps = BTreeMap::new();
        if let Some(radios) = input["caps"].as_object() {
            for (band, c) in radios {
                caps.insert(
                    band.clone(),
                    RadioCaps {
                        ieee_modes: c["IEEEModes"].as_i64().unwrap(),
                        radio_caps: c["RadioCaps"].as_i64().unwrap(),
                        radio_caps2: c["RadioCaps2"].as_i64().unwrap(),
                        has_dfs: c["HasDFS"].as_bool().unwrap(),
                        has_fcc_dfs: c["HasFCCDFS"].as_bool().unwrap(),
                    },
                );
            }
        }
        let got = Value::Object(s.fields(prev.as_ref(), &info, &caps, &StationSink::default()));
        golden::same(&case.name, &json::marshal_indent(&got, " "), &json::marshal_indent(&case.output, " "));
        assert_eq!(got, case.output, "{}", case.name);
    }
}

use crate::{FDBEntry, LLDPNeighbor};

fn fields(s: &mut Snapshot, prev: Option<&Snapshot>, info: &CfgInfo) -> Value {
    Value::Object(s.fields(prev, info, &BTreeMap::new(), &StationSink::default()))
}
fn report(s: &mut Snapshot) -> Value {
    fields(s, None, &CfgInfo::default())
}
fn test_radio(band: &str) -> Radio {
    Radio {
        band: band.into(),
        vaps: vec![Radio {
            ssid: "a".into(),
            iface: "phy0-ap0".into(),
            mode: "Master".into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn dev_name_same_ssid() {
    let two = "wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.1.devname=wifi0ap0\naaa.1.devname=wifi0ap0\nwireless.2.ssid=a\nwireless.2.parent=wifi0\nwireless.2.devname=wifi0ap1\naaa.2.devname=wifi0ap1\n";
    let s = Snapshot { radios: vec![test_radio("ng")], ..Default::default() };
    for (extra, want) in [
        ("aaa.1.is_guest=true\n", "wifi0ap0"),
        ("aaa.2.is_guest=true\naaa.2.wpa=2\naaa.2.wpa.psk=password-one\n", "wifi0ap1"),
    ] {
        let text = format!("{two}{extra}");
        for _ in 0..1000 {
            let info = info_from_cfg(&text);
            assert_eq!(info.dev_name["a|wifi0"], want);
            let guests = translate::guest_policy(&translate::parse_cfg(&text)).devnames;
            assert_eq!(guests.len(), 1);
            assert_eq!(s.ifnames_by_devname(&info)[&guests[0]], "phy0-ap0");
        }
    }
}

#[test]
fn wlan_id_same_ssid() {
    let text = "wireless.1.ssid=a
wireless.1.parent=wifi0
wireless.1.devname=wifi0ap0
wireless.1.id=id-open
aaa.2.ssid=a
wireless.2.parent=wifi0
wireless.2.devname=wifi0ap1
wireless.2.id=id-password
aaa.2.wpa.psk=password-one
wireless.3.ssid=a
wireless.3.parent=wifi1
wireless.3.devname=wifi1ap0
wireless.3.id=id-open
";
    let mut s =
        Snapshot { radios: vec![test_radio("ng"), test_radio("na"), test_radio("na")], ..Default::default() };
    for _ in 0..1000 {
        let info = info_from_cfg(text);
        assert_eq!(info.dev_name["a|wifi0"], "wifi0ap1");
        let f = fields(&mut s, None, &info);
        let ids: Vec<_> =
            f["vap_table"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["id-password", "id-open", "id-password"]);
    }
}

#[test]
fn wlan_id_missing() {
    let mut s = Snapshot { radios: vec![test_radio("ng")], ..Default::default() };
    let info=info_from_cfg("wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.2.ssid=a\nwireless.2.parent=wifi1\nwireless.2.id=id-2\n");
    assert!(fields(&mut s, None, &info)["vap_table"][0].get("id").is_none());
}

#[test]
fn system_stats() {
    let read = |cpu: &str, available: &str| {
        let text = format!(
            r#"=== board
{{}}
=== cpu
cpu {cpu}
=== info
{{"memory":{{"total":4096,"free":1024,"buffered":512,"cached":256{available}}}}}"#
        );
        crate::parse(text.as_bytes(), Time::unix(500)).unwrap()
    };
    let prev = read("10 10 10 50 10 5 5 0 0 0", "");
    let cpu = "20 15 13 100 30 12 10 100 99 88";
    for (available, used, mem) in [
        (r#","available":2560"#, 1536, "37.5"),
        (r#","available":0"#, 4096, "100.0"),
        ("", 3072, "75.0"),
        (r#","available":8192"#, 3072, "75.0"),
    ] {
        let f = fields(&mut read(cpu, available), Some(&prev), &CfgInfo::default());
        assert_eq!(f["system-stats"]["cpu"], "30.0");
        assert_eq!(f["system-stats"]["mem"], mem);
        assert_eq!(f["sys_stats"]["mem_used"], used);
        assert_eq!(f["sys_stats"]["mem_buffer"], 512);
    }
    let sample =
        |cpu_total, cpu_idle, uptime| Some(Snapshot { uptime, cpu_total, cpu_idle, ..Default::default() });
    for p in [
        None,
        Some(read("10 20 30", "")),
        Some(read("10 10 bad 10 10 10 10", "")),
        sample(199, 129, 0),
        sample(190, 120, 0),
        sample(250, 0, 0),
        sample(100, 0, 100),
    ] {
        assert_eq!(fields(&mut read(cpu, ""), p.as_ref(), &CfgInfo::default())["system-stats"]["cpu"], "0.0");
    }
}

const GW: &str = "02:00:00:00:00:fe";
const IP: &str = "192.0.2.1";
const DEVICE: &str = "02:00:00:00:00:01";
const CLIENT: &str = "02:00:00:00:00:22";

fn port(name: &str, bridge_port: i64, up: bool) -> Port {
    Port {
        name: name.into(),
        bridge_port,
        up,
        speed: 1000,
        mac: format!("02:00:00:00:00:{bridge_port:02x}"),
        ..Default::default()
    }
}

fn fdb(mac: &str, port: i64, age: i64) -> FDBEntry {
    FDBEntry { mac: mac.into(), port, age, ..Default::default() }
}

fn wired(ports: Vec<Port>, gw_port: i64, rear_uplink: i64) -> Snapshot {
    Snapshot {
        mac: DEVICE.into(),
        gateway: IP.into(),
        arp: BTreeMap::from([(GW.into(), IP.into())]),
        ports,
        rear_uplink,
        fdb: if gw_port > 0 { vec![fdb(GW, gw_port, 1)] } else { vec![] },
        ..Default::default()
    }
}
fn three_ports() -> Vec<Port> {
    vec![port("lan1", 1, true), port("lan2", 2, false), port("wan", 4, true)]
}

fn layout(rows: &Value) -> Value {
    Value::Array(
        rows.as_array()
            .unwrap()
            .iter()
            .map(|r| json!([r["port_idx"], r["name"], r["ifname"], r["is_uplink"]]))
            .collect(),
    )
}

#[test]
fn port_table() {
    let mut s = Snapshot {
        mac: DEVICE.into(),
        ports: vec![
            Port { full_duplex: true, rx_bytes: 5, ..port("lan1", 1, true) },
            Port { name: "teql0".into(), ..Default::default() },
            Port { speed: -1, ..port("wan", 4, false) },
        ],
        ..Default::default()
    };
    let f = report(&mut s);
    let rows = &f["port_table"];
    assert_eq!(layout(rows), json!([[1, "Main", "lan1", true], [2, "Secondary", "wan", false]]));
    assert_eq!(rows[0]["speed"], 1000);
    assert_eq!(rows[1]["up"], false);
    assert_eq!(rows[1]["speed"], 0);
    assert_eq!(f["has_eth1"], true);
    assert_eq!(f["if_table"][0]["num_port"], 2);
}

#[test]
fn wired_clients() {
    let mut s = wired(three_ports(), 4, 0);
    s.fdb.extend([
        FDBEntry { local: true, ..fdb(DEVICE, 1, 0) },
        fdb(CLIENT, 1, 30),
        fdb(CLIENT, 1, 3),
        fdb("02:00:00:00:00:23", 4, 5),
    ]);
    let rows = &report(&mut s)["port_table"];
    assert_eq!(rows.as_array().unwrap().len(), 3);
    assert_eq!(rows[0]["ifname"], "wan");
    assert_eq!(rows[0]["is_uplink"], true);
    assert!(rows[0].get("mac_table").is_none());
    assert_eq!(rows[1]["ifname"], "lan1");
    assert_eq!(rows[1]["mac_table"], json!([{"mac":CLIENT,"age":3,"vlan":1,"static":false}]));
    assert_eq!(rows[2]["ifname"], "lan2");
    assert_eq!(rows[2]["mac_table"], json!([]));
}

#[test]
fn rear_uplink() {
    let mut s =
        Snapshot { rear_uplink: 5, uplink_name: "wan".into(), ports: three_ports(), ..Default::default() };
    assert_eq!(
        layout(&report(&mut s)["port_table"]),
        json!([
            [1, "Port 1", "lan1", false],
            [2, "Port 2", "lan2", false],
            [5, "PoE In + Data", "wan", true]
        ])
    );
    s.rear_uplink = 3;
    s.ports.push(port("lan3", 3, false));
    assert_eq!(
        layout(&report(&mut s)["port_table"]),
        json!([
            [1, "Port 1", "lan1", false],
            [2, "Port 2", "lan2", false],
            [3, "PoE In + Data", "wan", true],
            [4, "Port 4", "lan3", false]
        ])
    );
    s.rear_uplink = 0;
    assert_eq!(layout(&report(&mut s)["port_table"])[0], json!([1, "Main", "wan", true]));
}

#[test]
fn uplink_forced() {
    let mut s = wired(three_ports(), 1, 0);
    assert_eq!(s.uplink_port().unwrap().name, "lan1");
    s.uplink_name = "wan".into();
    assert_eq!(s.uplink_port().unwrap().name, "wan");
}

#[test]
fn uplink_fallback() {
    let s = wired(vec![port("wan", 4, true), port("lan1", 1, true)], 0, 0);
    assert_eq!(s.uplink_port().unwrap().name, "lan1");
}

fn downlinks(items: &[(i64, &str)]) -> BTreeMap<i64, String> {
    items.iter().map(|&(i, n)| (i, n.into())).collect()
}

#[test]
fn downlink_mapping() {
    let mut s = wired(three_ports(), 4, 0);
    assert_eq!(s.uplink_port_name(), "wan");
    assert_eq!(s.downlink_ports(), downlinks(&[(2, "lan1"), (3, "lan2")]));
    s.rear_uplink = 5;
    s.ports.push(Port { name: "teql0".into(), ..Default::default() });
    assert_eq!(s.uplink_port_name(), "wan");
    assert_eq!(s.downlink_ports(), downlinks(&[(1, "lan1"), (2, "lan2")]));
    s.rear_uplink = 3;
    s.uplink_name = "wan".into();
    s.ports.push(port("lan3", 3, false));
    assert_eq!(s.downlink_ports(), downlinks(&[(1, "lan1"), (2, "lan2"), (4, "lan3")]));
    let single =
        Snapshot { uplink_name: "eth0".into(), ports: vec![port("eth0", 1, true)], ..Default::default() };
    assert_eq!(single.uplink_port_name(), "eth0");
    assert!(single.downlink_ports().is_empty());
    let guess = wired(vec![port("wan", 4, true), port("lan1", 1, true)], 0, 5);
    assert_eq!(guess.uplink_port().unwrap().name, "lan1");
    assert_eq!(guess.uplink_port_name(), "");
    assert!(guess.downlink_ports().is_empty());
}

#[test]
fn mac_vlans() {
    let info = info_from_cfg(
        "switch.status=enabled
switch.vlan.status=enabled
switch.port.1.pvid=40
switch.port.2.pvid=20
switch.port.3.pvid=0
switch.port.4.pvid=4095
switch.port.5.pvid=+40
switch.port.06.pvid=30
",
    );
    assert_eq!(info.port_vlan, BTreeMap::from([(1, 40), (2, 20)]));
    let m = "02:00:00:00:00:11";
    let mut s = Snapshot {
        mac: DEVICE.into(),
        rear_uplink: 3,
        uplink_name: "wan".into(),
        ports: vec![port("lan1", 1, true), port("lan2", 2, true), port("wan", 3, true)],
        fdb: vec![fdb(m, 1, 5), fdb(CLIENT, 2, 7)],
        ..Default::default()
    };
    let rows = &fields(&mut s, None, &info)["port_table"];
    assert_eq!(rows[0]["mac_table"], json!([{"mac":m,"age":5,"vlan":40,"static":false}]));
    assert_eq!(rows[1]["mac_table"], json!([{"mac":CLIENT,"age":7,"vlan":20,"static":false}]));
    let off = info_from_cfg("switch.status=disabled\nswitch.vlan.status=disabled\nswitch.port.1.pvid=40\n");
    assert!(off.port_vlan.is_empty());
    assert_eq!(
        fields(&mut s, None, &off)["port_table"][0]["mac_table"],
        json!([{"mac":m,"age":5,"vlan":1,"static":false}])
    );
}

#[test]
fn numbering_across_cable_move() {
    for (gateway, forced, order) in [
        (1, "", ["lan2", "lan3", "lan1"]),
        (3, "", ["lan1", "lan2", "lan3"]),
        (1, "lan1", ["lan2", "lan3", "lan1"]),
    ] {
        let mut s =
            wired(vec![port("lan1", 1, true), port("lan2", 2, true), port("lan3", 3, true)], gateway, 3);
        s.uplink_name = forced.into();
        s.fdb.push(fdb(CLIENT, 2, 5));
        s.lldp.push(LLDPNeighbor {
            port: "lan2".into(),
            chassis_id: "02:00:00:00:00:44".into(),
            port_id: "eth0".into(),
            ..Default::default()
        });
        let [first, second, rear] = order;
        assert_eq!(s.downlink_ports(), downlinks(&[(1, first), (2, second)]));
        let info =
            info_from_cfg("switch.status=enabled\nswitch.vlan.status=enabled\nswitch.port.1.pvid=40\n");
        let f = fields(&mut s, None, &info);
        let rows = &f["port_table"];
        assert_eq!(
            layout(rows),
            json!([
                [1, "Port 1", first, false],
                [2, "Port 2", second, false],
                [3, "PoE In + Data", rear, true]
            ])
        );
        assert!(rows[2].get("mac_table").is_none());
        if gateway == 1 {
            assert_eq!(rows[0]["mac_table"], json!([{"mac":CLIENT,"age":5,"vlan":40,"static":false}]));
            assert_eq!(f["lldp_table"].as_array().unwrap().len(), 1);
            assert_eq!(f["lldp_table"][0]["local_port_idx"], 1);
        }
    }
    let mut one = wired(vec![port("eth0", 1, true)], 1, 5);
    assert_eq!(layout(&report(&mut one)["port_table"]), json!([[5, "PoE In + Data", "eth0", true]]));
    assert!(one.downlink_ports().is_empty());
    let mut plain = wired(vec![port("wan", 1, false), port("lan1", 2, true)], 2, 0);
    assert_eq!(
        layout(&report(&mut plain)["port_table"]),
        json!([[1, "Main", "lan1", true], [2, "Secondary", "wan", false]])
    );
    assert_eq!(plain.downlink_ports(), downlinks(&[(2, "wan")]));
    for up in [true, false] {
        let mut s =
            wired(vec![port("lan1", 1, up), port("lan2", 2, up), port("wan", 4, up)], i64::from(up), 5);
        assert_eq!(
            s.downlink_ports(),
            if up { downlinks(&[(2, "lan2"), (5, "wan")]) } else { BTreeMap::new() }
        );
        let rows = &report(&mut s)["port_table"];
        assert_eq!(
            layout(rows),
            json!([
                [1, "Port 1", "lan1", up],
                [2, "Port 2", "lan2", false],
                [5, "PoE In + Data", "wan", false]
            ])
        );
        if up {
            assert!(rows[0].get("mac_table").is_none());
        }
    }
}

#[test]
fn wired_with_station() {
    for (name, gw_port, uplink) in [("", 5, "eth0"), ("wan", 5, "eth0"), ("wan", 8, "ath1"), ("", 0, "ath1")]
    {
        let mut s = wired(vec![port("wan", 5, true)], gw_port, 0);
        s.uplink_name = name.into();
        let mut r = test_radio("ng");
        r.channel = 6;
        r.vaps.push(Radio {
            mode: "Client".into(),
            stations: vec![Station { mac: CLIENT.into(), ..Default::default() }],
            ..Default::default()
        });
        s.radios.push(r);
        let f = report(&mut s);
        assert_eq!(f["uplink"], uplink);
        assert_eq!(f["if_table"][0]["up"], uplink == "eth0");
        assert_eq!(f["vap_table"].as_array().unwrap().len(), if uplink == "eth0" { 1 } else { 2 });
        assert_eq!(f["vap_table"][0]["usage"], "user");
        assert_eq!(f["num_sta"], 0);
    }
}

#[test]
fn mesh_uplink() {
    let mut r = test_radio("na");
    r.channel = 149;
    r.vaps[0].stations.push(Station { mac: CLIENT.into(), signal: -60, noise: -95, ..Default::default() });
    let parent = "02:00:00:00:00:04";
    let p = Station {
        mac: parent.into(),
        signal: -57,
        noise: -95,
        tx_rate: 866700,
        rx_rate: 780000,
        ..Default::default()
    };
    r.vaps.push(Radio {
        mode: "Client".into(),
        iface: "phy1-sta0".into(),
        ssid: "vwire-x".into(),
        bssid: "02:00:00:00:00:55".into(),
        stations: vec![p],
        ..Default::default()
    });
    let mut s = Snapshot {
        arp: BTreeMap::from([(DEVICE.into(), IP.into()), ("02:00:00:00:00:a3".into(), "192.0.2.53".into())]),
        ports: vec![port("lan1", 1, false)],
        radios: vec![r],
        ..Default::default()
    };
    let info = CfgInfo {
        dev_name: BTreeMap::from([("vwire-x|wifi0".into(), "vwireap4".into())]),
        ..Default::default()
    };
    let f = fields(&mut s, None, &info);
    assert_eq!(f["uplink"], "ath1");
    assert_eq!(f["num_sta"], 1);
    let up = &f["vap_table"][1];
    assert_eq!(up["usage"], "uplink");
    assert_eq!(up["ap_mac"], parent);
    assert_eq!(up["rssi"], 38);
    assert_eq!(up["name"], "ath1");
    assert_eq!(up["sta_table"].as_array().unwrap().len(), 1);
    assert_eq!(up["sta_table"][0]["mac"], parent);
    assert_eq!(up["sta_table"][0]["serialno"], DEVICE);
    if let Some(table) = f.get("if_table") {
        assert_eq!(table[0]["up"], false);
    }
}

#[test]
fn neighbours_from_fdb() {
    let s = Snapshot {
        arp: BTreeMap::from([(CLIENT.into(), "192.0.2.9".into())]),
        fdb: vec![
            fdb(DEVICE, 8, 0),
            fdb("02:00:00:00:00:0A", 8, 0),
            FDBEntry { local: true, ..fdb(GW, 1, 0) },
        ],
        ..Default::default()
    };
    let n = s.neighbours();
    assert!(!n.contains_key(GW));
    assert_eq!(n[CLIENT], "192.0.2.9");
    assert_eq!(parent_device("02:00:00:00:00:0a", &n), DEVICE);
    assert_eq!(parent_device("02:00:00:00:00:0a", &s.arp), "");
}

#[test]
fn separate_bridge() {
    let dump = r#"=== iface sta0 phy0
{"mode":"Client","frequency":5180,"channel":36}
=== assoc sta0
{"results":[{"mac":"06:00:00:00:00:06"}]}
=== brif br-other
0x102 sta1
=== brfdb br-other
020000000003 2 0 0 1
=== brif br-radio
0x102 sta0
0x2 lan1
=== brfdb br-radio
020000000004 2 0 0 0
020000000005 2 1 0 1
"#;
    let found = "020000000001 2 0 0 1\n";
    for (rows, arp, want) in
        [("", "", ""), (found, "", DEVICE), (found, DEVICE, DEVICE), (found, "02:00:00:00:00:02", "")]
    {
        let text = format!("{dump}{rows}");
        let v = crate::parse_radio("sta0", "phy0", &crate::sections(&text)).unwrap();
        let mut s = Snapshot {
            radios: vec![Radio { band: "na".into(), channel: 36, vaps: vec![v], ..Default::default() }],
            ..Default::default()
        };
        if !arp.is_empty() {
            s.arp.insert(arp.into(), IP.into());
        }
        let f = report(&mut s);
        assert_eq!(f["vap_table"][0]["sta_table"][0]["serialno"].as_str().unwrap_or_default(), want);
        assert_eq!(s.neighbours().len(), s.arp.len());
    }
}

// iwinfo prints MCS for HT and newer, and NSS for VHT and newer.
const LEGACY: &str = r#""ht":false,"vht":false,"he":false,"eht":false,"mhz":20,"rate":1000"#;
const HT7: &str = r#""ht":true,"vht":false,"he":false,"eht":false,"mhz":20,"rate":72200,"mcs":7,"40mhz":false,"short_gi":true"#;
const HT15: &str = r#""ht":true,"vht":false,"he":false,"eht":false,"mhz":20,"rate":144400,"mcs":15,"40mhz":false,"short_gi":true"#;
const VHT2: &str =
    r#""ht":false,"vht":true,"he":false,"eht":false,"mhz":80,"rate":866700,"mcs":9,"nss":2,"short_gi":true"#;
const HOST_HT: &str = r#"{"freq":2437,"clients":{"MAC":{"auth":true,"assoc":true,"authorized":true,"preauth":false,"wds":false,"wmm":true,"ht":true,"vht":false,"he":false,"wps":false,"mfp":true,"aid":1}}}"#;

fn sta_entry(rx: &str, tx: &str, packets: i64, retries: i64, failed: i64) -> String {
    format!(
        r#"{{"mac":"MAC","signal":-50,"noise":-95,"authorized":true,"connected_time":60,
 "rx":{{"packets":500,"bytes":50000,{rx}}},"tx":{{"packets":{packets},"bytes":90000,"retries":{retries},"failed":{failed},{tx}}}}}"#
    )
}

fn sta_reading(entry: &str, hostapd: &str) -> Snapshot {
    let text = format!(
        r#"=== board
{{"hostname":"ap","model":"m","release":{{"description":"OpenWrt"}}}}
=== iface phy0-ap0 phy0
{{"ssid":"x","bssid":"02:00:00:00:00:01","mode":"Master","channel":6,"frequency":2437,"txpower":17}}
=== assoc phy0-ap0
{{"results":[{entry}]}}
=== hostapd phy0-ap0
{hostapd}
"#
    );
    crate::parse(text.replace("MAC", CLIENT).as_bytes(), Time::default()).unwrap()
}

#[test]
fn sta_table_fields() {
    let single = |rx, tx| sta_entry(rx, tx, 100, 0, 0);
    for (prev, cur, host, want) in [
        (
            None,
            single(LEGACY, LEGACY),
            HOST_HT,
            json!({"is_11n":true,"state_ht":true,"is_11ac":false,"is_11ax":false,"tx_mcs":-1,"nss":null}),
        ),
        (None, single(LEGACY, HT7), "", json!({"is_11n":true,"is_11ac":false})),
        (None, single(HT7, VHT2), HOST_HT, json!({"is_11n":true,"is_11ac":true})),
        (None, single(HT7, HT7), HOST_HT, json!({"nss":1,"tx_mcs":7})),
        (None, single(HT7, HT15), HOST_HT, json!({"nss":2,"tx_mcs":15})),
        (None, single(HT7, VHT2), "", json!({"nss":2,"tx_mcs":9,"is_11ac":true})),
        (
            Some(single(HT15, HT15)),
            sta_entry(LEGACY, LEGACY, 200, 0, 0),
            HOST_HT,
            json!({"nss":2,"tx_mcs":-1}),
        ),
        (
            None,
            sta_entry(HT7, HT7, 750, 250, 30),
            HOST_HT,
            json!({"wifi_tx_attempts":720,"wifi_tx_attempts_mov":0,"tx_retries_mov":0,"wifi_tx_dropped":30,"wifi_tx_dropped_mov":0}),
        ),
        (
            Some(sta_entry(HT7, HT7, 1000, 100, 10)),
            sta_entry(HT7, HT7, 1900, 200, 15),
            HOST_HT,
            json!({"wifi_tx_attempts":1885,"wifi_tx_attempts_mov":895,"tx_retries_mov":100,"wifi_tx_dropped":15,"wifi_tx_dropped_mov":5}),
        ),
        (
            Some(sta_entry(HT7, HT7, 5000, 400, 50)),
            sta_entry(HT7, HT7, 100, 10, 1),
            HOST_HT,
            json!({"wifi_tx_attempts":99,"wifi_tx_attempts_mov":0,"tx_retries_mov":0,"wifi_tx_dropped":1,"wifi_tx_dropped_mov":0}),
        ),
    ] {
        let sink = StationSink::default();
        let read = |entry: &str, prev: Option<&Snapshot>| {
            let mut s = sta_reading(entry, host);
            let f = s.fields(prev, &CfgInfo::default(), &BTreeMap::new(), &sink);
            assert_eq!(f["vap_table"].as_array().unwrap().len(), 1);
            let rows = f["vap_table"][0]["sta_table"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            (s, rows[0].clone())
        };
        let old = prev.map(|entry| read(&entry, None).0);
        let (_, row) = read(&cur, old.as_ref());
        assert_eq!(row["tx_power"], 34);
        assert_eq!(row["tx_retry_burst_count"], 0);
        assert!(row.get("ccq").is_none());
        for (key, value) in want.as_object().unwrap() {
            assert_eq!(row.get(key), (!value.is_null()).then_some(value), "{key} in {cur}");
        }
    }
}

#[test]
fn sta_table_ipv4() {
    let mut s = sta_reading(&sta_entry(HT7, HT7, 1, 0, 0), HOST_HT);
    let now = Time::unix(123);
    s.time = now;
    let info = CfgInfo {
        station_info: Some(Arc::new(move |iface, mac, connected, at| {
            assert_eq!((iface, mac, connected, at), ("phy0-ap0", CLIENT, 60, now));
            ("192.0.2.2".into(), "sample".into())
        })),
        ..Default::default()
    };
    let row = &fields(&mut s, None, &info)["vap_table"][0]["sta_table"][0];
    assert_eq!(row["hostname"], "sample");
    assert_eq!(row["ip"], "192.0.2.2");
    assert!(s.arp.is_empty());
    s.arp.insert(CLIENT.into(), "192.0.2.3".into());
    assert_eq!(report(&mut s)["vap_table"][0]["sta_table"][0]["ip"], "192.0.2.3");
}

#[test]
fn address_on_the_bridge_of_the_client() {
    let lan = format!("192.0.2.3 0x1 0x2 {CLIENT} * br-lan\n");
    let filtered = format!("192.0.2.4 0x1 0x2 {CLIENT} * br-lan.1\n");
    let guest = format!("198.51.100.30 0x1 0x2 {CLIENT} * br-uow30\n");
    let other = format!("203.0.113.5 0x1 0x2 {CLIENT} * br-mgmt\n");
    for (bridge, entries, want) in [
        ("br-uow30", [&guest, &lan], "198.51.100.30"),
        ("br-uow30", [&lan, &guest], "198.51.100.30"),
        ("br-lan", [&lan, &guest], "192.0.2.3"),
        ("br-lan", [&guest, &filtered], "192.0.2.4"),
        // The AP has no address on the VLAN, so the entry of the LAN is all there is
        ("br-uow20", [&lan, &guest], ""),
        ("br-uow20", [&other, &other], "203.0.113.5"),
    ] {
        let host = format!(
            "{HOST_HT}\n=== master phy0-ap0\n../../{bridge}\n=== arp\nIP address HW type Flags HW address Mask Device\n{}{}",
            entries[0], entries[1]
        );
        let mut s = sta_reading(&sta_entry(HT7, HT7, 1, 0, 0), &host);
        let row = &report(&mut s)["vap_table"][0]["sta_table"][0];
        assert_eq!(row["ip"].as_str().unwrap_or_default(), want, "{bridge} {entries:?}");
    }
}

#[test]
fn station_metadata() {
    for (bridge, ps, akm, vlan, ft, state) in [
        ("br-uow20", "1", "00-0f-ac-9", true, true, 31),
        ("br-uow4095", "0", "00-0f-ac-2", false, false, 15),
        ("br-uow02", "?", "00-0f-ac-4-extra", false, false, 15),
    ] {
        let host = format!("{HOST_HT}\n=== master phy0-ap0\n../../{bridge}\n=== ps phy0-ap0\nMAC={ps}\n=== akm phy0-ap0\nMAC={akm}");
        let mut s = sta_reading(&sta_entry(HT7, HT7, 1, 0, 0), &host);
        let info = CfgInfo { guest_vap: BTreeSet::from(["ath0".into()]), ..Default::default() };
        let vap = &fields(&mut s, None, &info)["vap_table"][0];
        let row = &vap["sta_table"][0];
        assert_eq!(vap["usage"], "guest");
        assert_eq!(vap["is_guest"], true);
        assert_eq!(row["is_guest"], true);
        assert_eq!(row["state"], state);
        assert_eq!(row["vlan_id"] == 20, vlan);
        assert_eq!(row["is_11r"] == true, ft);
        assert_eq!(row.get("state_pwrmgt"), (ps != "?").then_some(&json!(ps == "1")));
    }
}

#[test]
fn vap_counter_lifetime() {
    let sink = StationSink::default();
    let mut prev = None;
    let mut now = Time::unix(100);
    // A rename keeps the totals. A new association skips one delta, a
    // recreated interface or a reboot starts the totals over.
    for (iface, index, bssid, uptime, sample, want) in [
        ("phy0-ap1", 5, DEVICE, 1000, Some((2, 1)), 0),
        ("phy0-ap1", 5, DEVICE, 1000, Some((12, 2)), 1),
        ("phy0-ap0", 5, DEVICE, 1000, Some((22, 3)), 2),
        ("phy0-ap0", 5, DEVICE, 1000, None, 2),
        ("phy0-ap0", 5, DEVICE, 1000, Some((32, 4)), 2),
        ("phy0-ap0", 5, DEVICE, 1000, Some((1, 5)), 2),
        ("phy0-ap0", 5, DEVICE, 1000, Some((11, 6)), 3),
        ("phy0-ap0", 6, DEVICE, 1000, Some((21, 7)), 0),
        ("phy0-ap0", 6, DEVICE, 1000, Some((31, 8)), 1),
        ("phy0-ap0", 6, GW, 1000, Some((41, 9)), 0),
        ("phy0-ap0", 6, GW, 1000, Some((51, 10)), 1),
        ("phy0-ap0", 6, GW, 10, None, 0),
    ] {
        now = now + Dur::secs(10);
        let stations = sample
            .into_iter()
            .map(|(connected, n): (i64, i64)| Station {
                mac: CLIENT.into(),
                connected,
                tx_packets: n.saturating_mul(100),
                tx_retries: n.saturating_mul(10),
                tx_failed: n,
                ..Default::default()
            })
            .collect();
        let v = Radio {
            iface: iface.into(),
            if_index: index,
            bssid: bssid.into(),
            mode: "Master".into(),
            stations,
            ..Default::default()
        };
        let mut s = Snapshot {
            time: now,
            uptime,
            radios: vec![Radio { vaps: vec![v], ..Default::default() }],
            ..Default::default()
        };
        let f = s.fields(prev.as_ref(), &CfgInfo::default(), &BTreeMap::new(), &sink);
        let row = &f["vap_table"][0];
        for (key, scale) in [
            ("tx_total", 100i64),
            ("tx_retries", 10),
            ("wifi_tx_dropped", 1),
            ("tx_success", 99),
            ("wifi_tx_attempts", 99),
        ] {
            assert_eq!(row[key], scale.saturating_mul(want), "{key} at {now:?}");
        }
        prev = Some(s);
    }
}

#[test]
fn vap_roam() {
    let mut prev = None;
    for (i, counter) in [10, 11, 12].into_iter().enumerate() {
        let st =
            Station { mac: CLIENT.into(), connected: counter, tx_packets: counter, ..Default::default() };
        let mut vaps = vec![
            Radio { if_index: 2, bssid: DEVICE.into(), ..Default::default() },
            Radio { if_index: 3, bssid: GW.into(), ..Default::default() },
        ];
        vaps[i.min(1)].stations.push(st);
        let mut s = Snapshot {
            time: Time::unix(i64::try_from(i).unwrap()),
            radios: vec![Radio { vaps, ..Default::default() }],
            ..Default::default()
        };
        let rows = &fields(&mut s, prev.as_ref(), &CfgInfo::default())["vap_table"];
        assert_eq!(rows[0]["tx_total"], 0);
        assert_eq!(rows[1]["tx_total"], i.saturating_sub(1));
        prev = Some(s);
    }
}

#[test]
fn vap_status_and_idle_score() {
    for (status, want) in [
        (r#"{"status":"DFS"}"#, "INIT"),
        (r#"{"status":"DISABLED"}"#, "INIT"),
        (r#"{"status":"ACS","bssid":"02:00:00:00:00:01"}"#, "INIT"),
        (r#"{"status":"ACS","bssid":"02:00:00:00:00:02"}"#, "RUN"),
        (r#"{"status":"ENABLED"}"#, "RUN"),
        (r#"{"status":"UNKNOWN"}"#, "RUN"),
        ("", "RUN"),
    ] {
        let raw = format!(
            r#"=== board
{{}}
=== iface phy0-ap0 phy0
{{"mode":"Master","frequency":2437,"bssid":"02:00:00:00:00:01"}}
=== assoc phy0-ap0
{{"results":[]}}
=== bss phy0-ap0
{status}
"#
        );
        let mut s = crate::parse(raw.as_bytes(), Time::unix(100)).unwrap();
        let f = report(&mut s);
        let v = &f["vap_table"][0];
        assert_eq!(v["state"], want, "{status}");
        assert_eq!(v["up"], want == "RUN");
        assert_eq!(v["satisfaction"], -1);
        assert_eq!(v["satisfaction_real"], -1);
        assert_eq!(f["radio_table_stats"][0]["satisfaction"], -1);
        assert_eq!(f["radio_table"][0]["athstats"]["satisfaction"], -1);
    }
}
