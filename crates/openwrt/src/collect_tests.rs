// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::golden;
use serde_json::{json, Value};
use std::fmt::Write;

#[test]
fn golden_collect_script() {
    for case in golden::cases("openwrt/collect_script.jsonl") {
        let want = crate::guest_golden_tests::changed_script(&case.name, case.output.as_str().unwrap());
        golden::same(&case.name, collect_script(), &want);
    }
}

#[test]
fn golden_parse() {
    for c in golden::cases("openwrt/parse.jsonl") {
        let raw = c.input["text"].as_str().unwrap();
        let now = Time::unix(c.input["now"].as_i64().unwrap());
        let report = c.input["report"].as_bool().unwrap();
        let got = match parse_snapshot(raw.as_bytes(), now, report) {
            Ok(s) => json!({"snapshot":snapshot(&s),"error":""}),
            Err(e) => json!({"snapshot":null,"error":e.to_string()}),
        };
        golden::same(
            &c.name,
            &base::json::marshal_indent(&got, "  "),
            &base::json::marshal_indent(&c.output, "  "),
        );
    }
}

// The form of the recorded results, where an empty list is null. Keep it out of
// the router binary.
fn list<T>(items: &[T], f: fn(&T) -> Value) -> Value {
    if items.is_empty() {
        Value::Null
    } else {
        Value::Array(items.iter().map(f).collect())
    }
}
fn snapshot(s: &Snapshot) -> Value {
    json!({
        "Time":s.time.utc("%Y-%m-%dT%H:%M:%SZ"),"Model":s.model,"Hostname":s.hostname,"Release":s.release,
        "Uptime":s.uptime,"Load":s.load,"CPUTotal":s.cpu_total,"CPUIdle":s.cpu_idle,"MemTotal":s.mem_total,
        "MemUsed":s.mem_used,"MemBuf":s.mem_buf,"MAC":s.mac,"IP":s.ip,"Netmask":s.netmask,"Gateway":s.gateway,
        "Radios":list(&s.radios,|r|radio(r,false)),"Ports":list(&s.ports,port),"ARP":s.arp,
        "FDB":list(&s.fdb,|e|json!({"MAC":e.mac,"Port":e.port,"Local":e.local,"Age":e.age})),
        "LLDP":list(&s.lldp,|n|json!({"Port":n.port,"ChassisID":n.chassis_id,"ChassisDes":n.chassis_des,"PortID":n.port_id,"PortDescr":n.port_descr})),
        "WiFi6E":s.wifi6e,"OffRadios":list(&s.off_radios,|v|json!(v)),"UplinkName":s.uplink_name,
        "RearUplink":s.rear_uplink,"VAPNames":(!s.vap_names.is_empty()).then_some(&s.vap_names)
    })
}
fn radio(r: &Radio, vap: bool) -> Value {
    let survey = r.survey;
    let stations = if r.stations_read || !r.stations.is_empty() {
        Value::Array(r.stations.iter().map(station).collect())
    } else {
        Value::Null
    };
    json!({
        "Iface":r.iface,"Phy":r.phy,"IfIndex":r.if_index,"Section":r.section,"Mode":r.mode,"Band":r.band,
        "SSID":r.ssid,"BSSID":r.bssid,"Channel":r.channel,"Freq":r.freq,"Width":r.width,"TxPower":r.tx_power,
        "TxMin":r.tx_min,"TxMax":r.tx_max,"Noise":r.noise,"NSS":r.nss,"HWName":r.hw_name,"Encryption":r.encryption,
        "VHT":r.vht,"HE":r.he,"W160":r.w160,
        "Survey":{"Active":survey.active,"Busy":survey.busy,"Rx":survey.rx,"Tx":survey.tx},
        "Stats":vap.then_some(&r.stats),"Stations":stations,"Children":list(&r.children,|c|station(&c.station)),
        "VAPs":list(&r.vaps,|v|radio(v,true))
    })
}
fn station(s: &Station) -> Value {
    json!({
        "VLAN":s.vlan,"PowerSave":s.power_save,"FT":s.ft,"MAC":s.mac,"Signal":s.signal,"SignalAvg":s.signal_avg,
        "Noise":s.noise,"Inactive":s.inactive,"Connected":s.connected,"Authorized":s.authorized,"RxBytes":s.rx_bytes,
        "TxBytes":s.tx_bytes,"RxPackets":s.rx_packets,"TxPackets":s.tx_packets,"RxRate":s.rx_rate,"TxRate":s.tx_rate,
        "TxRetries":s.tx_retries,"TxFailed":s.tx_failed,"HT":s.ht,"VHT":s.vht,"HE":s.he,"MHz":s.mhz,"NSS":s.nss,"TxMCS":s.tx_mcs
    })
}
fn port(p: &Port) -> Value {
    json!({
        "Name":p.name,"MAC":p.mac,"Speed":p.speed,"FullDuplex":p.full_duplex,"Up":p.up,"RxBytes":p.rx_bytes,
        "TxBytes":p.tx_bytes,"RxPkts":p.rx_pkts,"TxPkts":p.tx_pkts,"BridgePort":p.bridge_port,"Switch":p.switch,
        "SwitchPort":p.switch_port,"SwitchMACs":list(&p.switch_macs,|v|json!(v)),"SwitchVLAN":p.switch_vlan,
        "SwitchCPU":list(&p.switch_cpu,|v|json!(v)),"SwitchMACVLAN":(!p.switch_mac_vlan.is_empty()).then_some(&p.switch_mac_vlan),
        "RxErrors":p.rx_errors,"TxErrors":p.tx_errors,"RxDropped":p.rx_dropped,"TxDropped":p.tx_dropped,"RxMulticast":p.rx_multicast
    })
}

#[test]
fn forwarding_database() {
    let rows = parse_fdb("020000000001 2 0 1234 0\n020000000002 1 1 0 0\n020000000003 3 0 5 1\nbad line\n");
    assert_eq!(
        rows,
        [
            FDBEntry { mac: "02:00:00:00:00:01".into(), port: 2, age: 12, ..Default::default() },
            FDBEntry { mac: "02:00:00:00:00:02".into(), port: 1, local: true, ..Default::default() },
            FDBEntry { mac: "02:00:00:00:00:03".into(), port: 259, ..Default::default() },
        ]
    );
}

#[test]
fn bridge_port() {
    let s=parse(b"=== board\n{}\n=== port lan1\nmac=02:00:00:00:00:01\nspeed=1000\nduplex=full\noper=up\nbrport=0x3\n=== fdb\n020000000002 3 0 200 0\n",Time::ZERO).unwrap();
    assert_eq!(s.ports.len(), 1);
    assert_eq!(s.ports[0].bridge_port, 3);
    assert_eq!(s.fdb.len(), 1);
    assert_eq!((s.fdb[0].port, s.fdb[0].age), (3, 2));
}

#[test]
fn bridge_vlan() {
    let s=parse(b"=== board\n{}\n=== lan\n12: br-lan.1@br-lan: UP\n inet 192.0.2.10/24 brd 192.0.2.255 scope global br-lan.1\n10: br-lan: UP\n inet 192.0.2.99/24 brd 192.0.2.255 scope global br-lan\n02:00:00:00:00:01\n",Time::ZERO).unwrap();
    assert_eq!(s.ip, "192.0.2.10");
    assert_eq!(s.netmask, "255.255.255.0");
    assert_eq!(s.mac, "02:00:00:00:00:01");
}

#[test]
fn vlan_dedup() {
    let mk = |iface: &str, phy: &str| Radio {
        iface: iface.into(),
        phy: phy.into(),
        mode: "Master".into(),
        stations: vec![Station { mac: "02:00:00:00:00:01".into(), authorized: true, ..Default::default() }],
        ..Default::default()
    };
    let mut rs = vec![
        mk("ap", "a"),
        mk("ap-v4", "a"),
        mk("ap-v8", "a"),
        mk("ap-v9", "b"),
        mk("ap-v2", "a"),
        mk("ap-vbad", "a"),
    ];
    merge_vlan_stations(&mut rs, &sections("=== apvlans\nap-v4 ap-v8 ap-v9\n"));
    assert_eq!(rs.len(), 4);
    assert_eq!(rs[0].stations.len(), 1);
    assert_eq!(rs[0].stations[0].vlan, -1);
}

#[test]
fn ap_before_uplink() {
    let mut v = ["phy1-sta0", "wlan-main", "phy1-ap0"].map(|name| Radio {
        iface: name.into(),
        mode: if name.ends_with("sta0") { "Client" } else { "Master" }.into(),
        ..Default::default()
    });
    sort_vaps(&mut v);
    assert_eq!(v.map(|r| r.iface), ["phy1-ap0", "wlan-main", "phy1-sta0"]);
}

#[test]
fn unknown_band_fallback() {
    let mut s = Snapshot::default();
    s.group_radios(
        vec![
            Radio { phy: "phy0".into(), band: "na".into(), ..Default::default() },
            Radio { phy: "phy1".into(), ..Default::default() },
        ],
        &SecMap::default(),
    );
    assert_eq!(s.radios.len(), 2);
    assert_eq!(s.radios[0].band, "ng");
    assert_eq!(s.radios[1].band, "na");
}

#[test]
fn damaged_output() {
    let raw=b"=== board\r\n{}\r\n=== port\n===   \n=== iface ap phy\n{\"mode\":\"Master\",\"ssid\":\"x\xff\"}\n=== assoc ap\n{\"results\":[]}";
    let s = parse(raw, Time::ZERO).unwrap();
    assert_eq!(s.ports, Vec::<Port>::new());
    assert_eq!(s.radios[0].vaps[0].ssid, "x\u{fffd}");
    assert!(s.radios[0].vaps[0].stations_read);
    assert_eq!(sections("=== x\nfirst\n=== x\nlast").get("x"), "last\n");
}

#[test]
fn inform_wait() {
    let ap = crate::Client::func(|cmd, _| {
        assert_eq!(cmd, collect_script());
        Ok(b"=== board\n{}\n=== iface x phy0\n{\"mode\":\"Master\"}\n".to_vec())
    });
    let mut called = false;
    let s = ap
        .collect_for_inform(Some(&mut |done| {
            assert!(done.recv().is_err());
            called = true;
        }))
        .unwrap();
    assert!(called);
    assert_eq!(s.radios, Vec::<Radio>::new());
    assert!(ap.collect().is_err());
}

#[test]
fn truncated_json_string() {
    for report in [false, true] {
        let err = parse_snapshot(b"=== board\n{\"hos", Time::ZERO, report).unwrap_err();
        assert_eq!(err.to_string(), r"board: invalid character '\n' in string");
    }
}

const ONHUB: &str = include_str!("../testdata/onhub-collect.txt");
fn parsed(raw: &str) -> Snapshot {
    parse(raw.as_bytes(), Time::unix(1)).unwrap()
}

fn report(s: &mut Snapshot, prev: Option<&Snapshot>, info: &crate::CfgInfo) -> Value {
    Value::Object(s.fields(prev, info, &BTreeMap::new(), &crate::StationSink::default()))
}

#[test]
fn onhub() {
    let mut s = parsed(ONHUB);
    assert_eq!(s.model, "TP-Link OnHub");
    assert_eq!(s.ip, "192.168.1.2");
    assert_eq!(s.gateway, "192.168.1.1");
    assert_ne!(s.mac, "");
    assert_eq!(s.radios.len(), 2);
    let (a, b) = (&s.radios[0], &s.radios[1]);
    assert_eq!((&*a.band, a.channel, a.width, a.nss, a.tx_max), ("ng", 6, 20, 3, 30));
    assert_eq!((&*b.band, b.channel, b.width), ("na", 36, 80));
    assert_eq!(a.vaps.len(), 1);
    let stations = &a.vaps[0].stations;
    assert_eq!(stations.len(), 1);
    assert!(stations[0].signal <= -10 && stations[0].tx_rate != 0);
    let info = crate::CfgInfo {
        ids: BTreeMap::from([("HomeWiFi".into(), "abc123".into())]),
        dev_name: BTreeMap::from([("HomeWiFi|wifi1".into(), "ath7".into())]),
        ..Default::default()
    };
    let prev = s.clone();
    let f = report(&mut s, Some(&prev), &info);
    let v = f["vap_table"].as_array().unwrap();
    assert_eq!(v.len(), 2);
    for (k, val) in [("name", "ath0"), ("radio_name", "wifi0"), ("state", "RUN"), ("id", "abc123")] {
        assert_eq!(v[0][k], val);
    }
    assert_eq!(v[1]["name"], "ath7");
    assert_eq!(v[0]["sta_table"].as_array().unwrap().len(), 1);
    assert!(v[0]["sta_table"][0]["rssi"].as_i64().unwrap() > 0);
    assert_eq!(f["if_table"].as_array().unwrap().len(), 1);
    assert_eq!(f["if_table"][0]["name"], "eth0");
    assert_eq!(f["if_table"][0]["speed"], 1000);
}

#[test]
fn tx_power_limits() {
    let sentinel = r#"{"dbm":255}"#;
    let current = "* 6055.0 MHz [21] (30.0 dBm)";
    for (list, line, min, max) in [
        (sentinel, current, None, Some(30)),
        (sentinel, "* 6055 MHz [21] (23.5 dBm) (no IR)", None, Some(23)),
        (sentinel, "* 5180.0 MHz [36] (24.0 dBm)", None, None),
        (sentinel, "* 6055.0 MHz [21] (disabled)", None, None),
        (sentinel, "", None, None),
        (r#"{"dbm":255},{"dbm":6},{"dbm":24},{"dbm":255}"#, current, Some(6), Some(24)),
        (r#"{"dbm":0},{"dbm":1},{"dbm":22}"#, current, Some(0), Some(22)),
        ("", current, None, Some(30)),
        (r#"{"mw":2}"#, current, None, Some(30)),
        ("", "* 6055 MHz [5] (27.0 dBm)", None, None),
    ] {
        let mut s = parsed(&format!(
            r#"=== board
{{}}
=== iface wlan0 phy0
{{"mode":"Master","frequency":6055,"channel":21,"txpower":20}}
=== assoc wlan0
{{"results":[]}}
=== txpw wlan0
{{"results":[{list}]}}
=== freqpower wlan0
{line}
"#
        ));
        let f = report(&mut s, None, &crate::CfgInfo::default());
        let r = &f["radio_table"][0];
        assert_eq!(r["min_txpower"].as_i64(), min);
        assert_eq!(r["max_txpower"].as_i64(), max);
        assert_eq!(r["tx_power"], 20);
        assert_eq!(s.radio_tx_power().get("wifi0").copied(), min.zip(max));
    }
}

#[test]
fn wlan_ids() {
    let info = crate::info_from_cfg(
        "wireless.1.ssid=Example\nwireless.1.id=6aa0\naaa.1.wpa.psk=example\nwireless.2.ssid=guest\n",
    );
    assert_eq!(info.ids, BTreeMap::from([("Example".into(), "6aa0".into())]));
}

#[test]
fn group_by_phy() {
    let i = ONHUB.find("=== iface phy1-ap0 phy1").unwrap();
    let j = ONHUB.find("=== iface phy2-ap0 phy2").unwrap();
    let mut raw = ONHUB.to_owned();
    raw.insert_str(j, &ONHUB.get(i..j).unwrap().replace("phy1-ap0", "phy1-ap1"));
    let mut s = parsed(&raw);
    assert_eq!(s.radios.len(), 2);
    assert_eq!(s.radios[0].vaps.len(), 2);
    let f = report(&mut s, None, &crate::CfgInfo::default());
    assert_eq!(f["radio_table"].as_array().unwrap().len(), 2);
    assert_eq!(f["vap_table"].as_array().unwrap().len(), 3);
}

#[test]
fn ppsk_attribution() {
    let mut raw = String::from("=== board\n{}\n=== apvlans\nphy1-ap0-v4\n");
    for (iface, ssid, first, count) in
        [("phy1-ap1", "other", 29, 1), ("phy1-ap0-v4", "", 1, 28), ("phy1-ap0", "home", 0, 0)]
    {
        let rows:Vec<_>=(first..first+count).map(|i|json!({"mac":format!("02:00:00:00:00:{i:02x}"),"authorized":true,"signal":-51,"rx":{"bytes":123}})).collect();
        let radio = json!({"mode":"Master","frequency":2412,"ssid":ssid});
        let assoc = json!({"results":rows});
        writeln!(raw, "=== iface {iface} phy1\n{radio}\n=== assoc {iface}\n{assoc}").unwrap();
    }
    let mut s = parsed(&raw);
    let info=crate::info_from_cfg("wireless.1.ssid=home\nwireless.1.id=test-wlan\nwireless.1.devname=wifi0ap0\nwireless.1.parent=wifi0\n");
    let f = report(&mut s, None, &info);
    let vs = f["vap_table"].as_array().unwrap();
    assert_eq!(vs.len(), 2);
    assert_eq!(f["num_sta"], 29);
    assert_eq!(vs[0]["name"], "wifi0ap0");
    assert_eq!(vs[0]["id"], "test-wlan");
    assert_eq!(vs[0]["num_sta"], 28);
    assert_eq!(vs[1]["num_sta"], 1);
    let rows = vs[0]["sta_table"].as_array().unwrap();
    assert_eq!(rows.len(), 28);
    assert_eq!(rows[0]["vlan_id"], 4);
    assert_eq!(rows[0]["signal"], -51);
    assert_eq!(rows[0]["rx_bytes"], 123);
}

#[test]
fn operating_width() {
    for (mode, channel, width, ext) in [
        ("VHT80", "36 5180 40 5190", 40, Some(1)),
        ("HT40", "36 5180 40 5170", 40, Some(-1)),
        ("HT40", "36 5180 20 5180", 20, None),
        ("HT20", "36 5180 80 5210", 80, None),
        ("HE160", "36 5180 40 5200", 160, None),
        ("HT40+", "40 5200 40 5190", 40, None),
        ("EHT320", "", 320, None),
        ("VHT80+80", "", 0, None),
        ("", "36 5180 20 5180 extra", 0, None),
    ] {
        let mut s = parsed(&format!(
            r#"=== board
{{}}
=== iface wlan0 phy0
{{"mode":"Master","frequency":5180,"channel":36,"htmode":"{mode}","txpower":0}}
=== assoc wlan0
{{"results":[]}}
=== channel wlan0
{channel}
"#
        ));
        let f = report(&mut s, None, &crate::CfgInfo::default());
        let (r, v) = (&f["radio_table"][0], &f["vap_table"][0]);
        assert_eq!(v["bw"].as_i64(), (width != 0).then_some(width));
        assert_eq!(r.get("ht").cloned(), (width != 0).then(|| json!(width.to_string())));
        assert_eq!(v["extchannel"].as_i64(), ext);
        assert_eq!(v["tx_power"], 0);
        assert_eq!(r["tx_power"], 0);
        for k in [
            "builtin_antenna",
            "builtin_ant_gain",
            "antenna_gain",
            "has_restricted_channels",
            "min_txpower",
            "max_txpower",
        ] {
            assert!(r.get(k).is_none());
        }
    }
}
const FROM_STATUS: &str = r#"=== board
{"hostname":"ap","model":"m","release":{"description":"OpenWrt"}}
=== iface phy1-ap0 phy1
{"ssid":"x","bssid":"02:00:00:00:00:01","mode":"Master","channel":11,"frequency":2462}
=== assoc phy1-ap0
{"results":[]}
=== iface phy2-ap0 phy2
{"ssid":"x","bssid":"02:00:00:00:00:02","mode":"Master","channel":0,"frequency":0}
=== assoc phy2-ap0
{"results":[]}
=== wstatus
{"radio0":{"up":false,"disabled":false,"config":{"band":"5g","channel":"auto","htmode":"HE80"},"interfaces":[{"section":"default_radio0"}]},
 "radio1":{"up":true,"disabled":false,"config":{"band":"2g","channel":"11","htmode":"HE20"},"interfaces":[{"ifname":"phy1-ap0"}]},
 "radio2":{"up":true,"disabled":false,"config":{"band":"5g","channel":"100","htmode":"HE80"},"interfaces":[{"ifname":"phy2-ap0"}]},
 "radio3":{"up":false,"disabled":true,"config":{"band":"5g"},"interfaces":[]}}
"#;
pub(crate) const MULTI: &str = r#"=== board
{"hostname":"ap","model":"m","release":{"description":"OpenWrt"}}
=== iface wl0.0-ap0 wl0
{"ssid":"x","bssid":"02:00:00:00:00:00","mode":"Master","channel":33,"frequency":6115}
=== assoc wl0.0-ap0
{"results":[]}
=== iface wl0.0-ap1 wl0
{"ssid":"e","bssid":"02:00:00:00:00:10","mode":"Master","channel":33,"frequency":6115}
=== assoc wl0.0-ap1
{"results":[]}
=== iface wl0.1-ap0 wl0
{"ssid":"x","bssid":"02:00:00:00:00:01","mode":"Master","channel":36,"frequency":5180}
=== assoc wl0.1-ap0
{"results":[]}
=== iface wl0.2-ap0 wl0
{"ssid":"x","bssid":"02:00:00:00:00:02","mode":"Master","channel":3,"frequency":2422}
=== assoc wl0.2-ap0
{"results":[]}
=== wstatus
{"radio0":{"up":true,"disabled":false,"config":{"band":"6g","channel":"auto","htmode":"EHT40"},"interfaces":[{"ifname":"wl0.0-ap0"},{"ifname":"wl0.0-ap1"}]},
 "radio1":{"up":true,"disabled":false,"config":{"band":"5g","channel":"36","htmode":"EHT40"},"interfaces":[{"ifname":"wl0.1-ap0"}]},
 "radio2":{"up":true,"disabled":false,"config":{"band":"2g","channel":"auto","htmode":"EHT20"},"interfaces":[{"ifname":"wl0.2-ap0"}]}}
"#;
pub(crate) const HT160: &str = r#"=== board
{"hostname":"ap","model":"m","release":{"description":"OpenWrt"}}
=== iface phy0-ap0 phy0
{"ssid":"x","bssid":"02:00:00:00:00:01","mode":"Master","channel":36,"frequency":5180,"hwmodes":["a","n","ac","ax"],"htmodes":["HT20","VHT80","VHT160","HE80","HE160"]}
=== assoc phy0-ap0
{"results":[]}
=== iface phy1-ap0 phy1
{"ssid":"x","bssid":"02:00:00:00:00:02","mode":"Master","channel":6,"frequency":2437,"hwmodes":["b","g","n","ax"],"htmodes":["HT20","HT40","HE20","HE40"]}
=== assoc phy1-ap0
{"results":[]}
"#;
const UNNAMED: &str = r#"=== board
{"hostname":"ap","model":"m","release":{"description":"OpenWrt"}}
=== iface phy1-sta0 phy1
{"bssid":"02:00:00:00:00:05","mode":"Client"}
=== assoc phy1-sta0
{"results":[]}
=== iface phy1-ap0 phy1
{"ssid":"x","bssid":"02:00:00:00:00:05","mode":"Master","channel":36,"frequency":5180}
=== assoc phy1-ap0
{"results":[]}
=== wstatus
{"radio0":{"up":false,"pending":true,"disabled":false,"config":{"band":"2g","channel":"auto","htmode":"HT20"},"interfaces":[{"section":"a","ifname":"phy0-ap0"},{"section":"b","ifname":"phy0-ap1"}]},
 "radio1":{"up":false,"pending":true,"disabled":false,"config":{"band":"5g","channel":"36","htmode":"HT40"},"interfaces":[{"section":"c"}]}}
=== devphy
radio0 phy0
radio1 phy1
"#;
const MANAGED: &str = r#"=== board
{}
=== uowdisabled
radio0
radio2
=== wstatus
{"radio0":{"disabled":true,"config":{"band":"2g","channel":"6","htmode":"HT20"}},
"radio1":{"disabled":true,"config":{"band":"2g"}},
"radio2":{"disabled":true,"config":{"band":"5g","channel":"36","htmode":"VHT80"}},
"radio3":{"config":{"band":"5g"},"interfaces":[{"ifname":"phy3-ap0"}]}}
=== iface phy3-ap0 phy3
{"mode":"Master","txpower":18,"frequency":5745}
=== assoc phy3-ap0
{"results":[]}
=== txpw phy3-ap0
{"results":[{"dbm":10},{"dbm":18}]}
"#;

#[test]
fn radios_from_status() {
    let mut s = parsed(FROM_STATUS);
    assert_eq!(json!(s.radio_names()), json!({"wifi0":"2g","wifi1":"5g","wifi2":"5g"}));
    let want = json!({"wifi0":"radio1","wifi1":"radio0","wifi2":"radio2"});
    assert_eq!(json!(s.radio_sections()), want);
    let idle = &s.radios[1];
    assert!(idle.phy.is_empty() && idle.vaps.is_empty());
    assert_eq!((idle.width, idle.channel), (80, 0));
    let up = FROM_STATUS.replace(r#""section":"default_radio0""#, r#""ifname":"phy0-ap0""#).replace(
        "=== iface phy1-ap0 phy1",
        r#"=== iface phy0-ap0 phy0
{"ssid":"x","bssid":"02:00:00:00:00:00","mode":"Master","channel":36,"frequency":5180}
=== assoc phy0-ap0
{"results":[]}
=== iface phy1-ap0 phy1"#,
    );
    assert_eq!(json!(parsed(&up).radio_sections()), want);
    let f = report(&mut s, None, &crate::CfgInfo::default());
    assert_eq!(f["radio_table"].as_array().unwrap().len(), 3);
    assert_eq!(f["radio_table"][2]["radio"], "na");
}

#[test]
fn multi_radio_wiphy() {
    let s = parsed(MULTI);
    assert_eq!(s.radios.len(), 3);
    assert_eq!(json!(s.radio_sections()), json!({"wifi0":"radio2","wifi1":"radio1","wifi2":"radio0"}));
    assert_eq!(s.radios[2].vaps.len(), 2);
}

#[test]
fn ht160() {
    let f = report(&mut parsed(HT160), None, &crate::CfgInfo::default());
    let rows = f["radio_table"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["radio"] == "na" && r["has_ht160"] == true));
    assert!(rows.iter().any(|r| r["radio"] == "ng" && r.get("has_ht160").is_none()));
}

#[test]
fn multi_radio_channel_use() {
    let snap = |a2, b2, a5, b5| Snapshot {
        radios: [("radio2", "ng", 3, a2, b2), ("radio1", "na", 36, a5, b5)]
            .map(|(section, band, channel, active, busy)| Radio {
                phy: "wl0".into(),
                section: section.into(),
                band: band.into(),
                channel,
                survey: Survey { active, busy, ..Default::default() },
                ..Default::default()
            })
            .to_vec(),
        ..Default::default()
    };
    let prev = snap(1000, 100, 50000, 40000);
    let mut cur = snap(2000, 200, 51000, 40500);
    let f = report(&mut cur, Some(&prev), &crate::CfgInfo::default());
    let rows = f["radio_table"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (r, want) in rows.iter().zip([10, 50]) {
        assert_eq!(r["athstats"]["cu_total"], want);
    }
}

#[test]
fn off_radios() {
    let on = r#""radio0":{"config":{"band":"2g","channel":"6"},"interfaces":[{"ifname":"phy1-ap0"}]},"radio1":{"config":{"band":"5g","channel":"36"},"interfaces":[{"ifname":"phy2-ap0"}]}"#;
    for (extra, off) in [
        (
            r#","radio2":{"up":false,"disabled":true,"config":{"band":"5g","channel":"149"},"interfaces":[]}"#,
            vec!["radio2"],
        ),
        ("", vec![]),
    ] {
        let s = parsed(&format!("{ONHUB}=== wstatus\n{{{on}{extra}}}\n"));
        assert_eq!(s.radios.len(), 2);
        assert_eq!(s.off_radios, off);
    }
}

/// Seen with an MT7915 radio: Its driver makes wlan1 on the 5 GHz
/// radio, which is switched off. That was taken for a second 2.4 GHz radio.
#[test]
fn driver_interface_of_an_off_radio() {
    let raw = |off: bool| {
        format!(
            r#"=== board
{{}}
=== iface phy0-ap0 phy0
{{"mode":"Master","ssid":"x","channel":1,"frequency":2412}}
=== assoc phy0-ap0
{{"results":[]}}
=== iface wlan1 phy1
{{"mode":"Client","htmode":"NOHT","hwmode":"a/g"}}
=== assoc wlan1
{{"results":[]}}
=== wstatus
{{"radio0":{{"up":true,"disabled":false,"config":{{"band":"2g","channel":"1","htmode":"HE20"}},"interfaces":[{{"ifname":"phy0-ap0"}}]}},
"radio1":{{"up":false,"disabled":{off},"config":{{"band":"5g","channel":"36","htmode":"HE80"}},"interfaces":[]}}}}
=== devphy
radio0 phy0
radio1 phy1
"#
        )
    };
    let s = parsed(&raw(true));
    assert_eq!(json!(s.radio_names()), json!({"wifi0":"2g"}));
    assert_eq!(s.off_radios, ["radio1"]);
    let s = parsed(&raw(false));
    assert_eq!(json!(s.radio_names()), json!({"wifi0":"2g","wifi1":"5g"}));
    assert_eq!(s.off_radios, Vec::<String>::new());
}

#[test]
fn unnamed_interfaces() {
    let s = parsed(UNNAMED);
    assert_eq!(json!(s.radio_names()), json!({"wifi0":"2g","wifi1":"5g"}));
    assert_eq!(json!(s.radio_sections()), json!({"wifi0":"radio0","wifi1":"radio1"}));
    assert_eq!(parsed(&UNNAMED.replace("radio0 phy0", "radio0 phy1")).radios.len(), 3);
}

#[test]
fn managed_radio_off() {
    let mut s = parsed(MANAGED);
    assert_eq!(json!(s.radio_sections()), json!({"wifi0":"radio0","wifi1":"radio2","wifi2":"radio3"}));
    assert_eq!(s.off_radios, ["radio1"]);
    assert_eq!(s.radio_names()["wifi0"], "2g");
    assert_eq!(s.radio_tx_power()["wifi2"].1, 18);
    let f = report(&mut s, None, &crate::CfgInfo::default());
    let rows = f["radio_table"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["channel"], 6);
    assert_eq!(rows[1]["ht"], "80");
    assert_eq!(rows[2]["name"], "wifi2");
    assert_eq!(s.radios[0].vaps, Vec::<Radio>::new());
}

#[test]
fn wifi6e_probe() {
    let script = collect_script();
    let start = script.find("echo \"=== wifi6e\"").unwrap();
    let probe = script.get(start..).unwrap().split_once("\niwdev=").unwrap().0;
    let five = "Wiphy phy7\nBand 2:\n HE Iftypes: AP\n HE160/5GHz\n * 5180 MHz [36]\n";
    let six = "Band 4:\n HE Iftypes: managed\n * 5955.0 MHz [1] (disabled)\n";
    for (phy, want) in [
        ("Wiphy phy0\nBand 4:\n HE Iftypes: AP\n * 5955.0 MHz [1] (disabled)".to_owned(), true),
        (format!("{five}Band 4:\n EHT Iftypes: managed, AP, P2P-GO\n * 6115 MHz [33]"), true),
        (format!("{five}Band 1:\n HE Iftypes: AP\n * 2412 MHz [1]"), false),
        (format!("{five}{six}"), false),
        (format!("{five}Wiphy phy0\n{six}"), false),
        (format!("{five} * 6135x MHz [37]"), false),
        (format!("{five} * 60480 MHz [2]"), false),
        (String::new(), false),
    ] {
        let out = base::exec::shell(&format!("iw() {{ cat; }}\n{probe}"), Some(phy.as_bytes())).unwrap();
        let data = [b"=== board\n{}\n".as_slice(), &out].concat();
        assert_eq!(parse(&crate::scrub(&data), Time::ZERO).unwrap().wifi6e, want, "{phy}");
    }
}

fn probe(block: &str, args: &[&str]) -> String {
    let out = std::process::Command::new("sh").args(["-c", block, "probe"]).args(args).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn station_flags_script() {
    let dir = crate::guest_testutil::TempDir::new();
    let mac = "02:00:00:00:00:02";
    dir.write(&format!("phy0/netdev:phy0-ap0/stations/{mac}/flags"), "ASSOC\nPS_STA\n");
    let block = collect_script()
        .split_once(r#"echo "=== ps $i""#)
        .unwrap()
        .1
        .split_once(r#"echo "=== txpw $i""#)
        .unwrap()
        .0
        .replace("/sys/kernel/debug/ieee80211", dir.path("").to_str().unwrap())
        .replace(r#"[ -S "/var/run/hostapd/$i" ]"#, "true");
    let script = format!(
        r"p=phy0; i=phy0-ap0; stations=$1; clients=$2
hostapd_cli() {{ printf '%s\n' '{mac}' 'other=data' 'AKMSuiteSelector=00-0f-ac-4'; }}
{block}"
    );
    for (stations, clients, akm) in [
        (r#"{"results":[]}"#, r#"{"clients":{}}"#, false),
        (r#"{"results":[{"mac":"02:00:00:00:00:02"}]}"#, "", true),
        (r#"{"results":[]}"#, r#"{"clients":{"02:00:00:00:00:02":{}}}"#, true),
    ] {
        let akm = if akm { format!("{mac}=00-0f-ac-4\n") } else { String::new() };
        assert_eq!(probe(&script, &[stations, clients]), format!("{mac}=1\n=== akm phy0-ap0\n{akm}"));
    }
}

#[test]
fn wireless_sections() {
    let block = collect_script()
        .split_once(r#"echo "=== uowdisabled""#)
        .unwrap()
        .1
        .split_once("for e in $(ls")
        .unwrap()
        .0;
    let script = r#"uci() { cat <<'END'
wireless.radio0=wifi-device
wireless.radio0.uow_disabled='1'
wireless.radio1=wifi-device
wireless.radio1.uow_disabled='0'
wireless.radio1.extra='$(echo bad)'
wireless.foo;echo=wifi-device
wireless.*.uow_disabled='1'
END
}
ubus() { printf '%s\n' "$4"; }
jsonfilter() { cat; }
"#;
    assert_eq!(collect_script().matches("uci show wireless").count(), 1);
    assert_eq!(
        probe(&format!("{script}{block}"), &[]),
        r#"radio0
=== devphy
radio0 {"device":"radio0"}
radio1 {"device":"radio1"}
"#
    );
}

#[test]
fn ubus_fields_in_input_order() {
    let data = br#"=== board
{"Model":"old","model":"new","model":null,"Release":{"Descripti\u006fn":"test"}}
=== info
{"UPTIME":1,"uptime":null,"Load":[65536,null,32768,{}],"Memory":{"Total":16,"FREE":4}}
=== iface wlan0 phy0
{"MODE":"Master","Frequency":2412,"SSID":"a\ud800b","txpower":12,"TxPower":null,
 "hwmodes":[null,"ax"],"encryption":{"wpa":[null,2],"authentication":[null,"sae"]}}
=== assoc wlan0
{"RESULTS":[{"Tx":{"MHZ":40,"mCs":5,"HT":true}}]}
=== txpw wlan0
{"Results":[{"dBm":14},{"DBM":19}]}
=== port
=== port lan1
mac=\ud800
"#;
    let s = parse(data, Time::ZERO).unwrap();
    assert_eq!(s.model, "new");
    assert_eq!(s.release, "test");
    assert!(!s.uptime_read);
    assert_eq!(s.load, [1.0, 0.0, 0.5]);
    assert_eq!(s.mem_used, 12);
    let r = &s.radios[0].vaps[0];
    assert_eq!(r.ssid, "a�b");
    assert!(r.he);
    assert_eq!(r.encryption, "+sae");
    assert_eq!((r.tx_min, r.tx_max), (14, 19));
    assert!(!r.tx_measured);
    assert_eq!(r.stations[0].mhz, 40);
    assert_eq!(r.stations[0].tx_mcs, 5);
    assert_eq!(s.ports.len(), 1);
    assert_eq!(s.ports[0].mac, r"\ud800");
    assert!(parse(b"=== board\n[]", Time::ZERO).is_err());
    assert!(parse(b"=== board\n{}\n=== iface ap phy0\n{}\n=== assoc ap\n[]", Time::ZERO).is_err());
}
