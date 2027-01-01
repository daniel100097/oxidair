// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{lldp::parse_lldp, parse, scrub, CfgInfo, StationSink};
use base::Time;
pub(crate) const LEGACY: &str = r#"=== board
{"hostname":"ap","model":"test AP","release":{"description":"OpenWrt"}}
=== route
default via 192.0.2.1 dev br-lan
=== arp
IP address HW type Flags HW address Mask Device
192.0.2.1 0x1 0x2 02:00:00:00:00:01 * br-lan
=== lan
inet 192.0.2.2/24
02:00:00:00:00:02
=== port eth0
mac=02:00:00:00:00:02
oper=up
speed=1000
=== switchmeta
{"switch0":{"ports":[{"num":0,"device":"eth0"},{"num":2,"role":"lan","index":1},{"num":3,"role":"lan","index":2},{"num":4,"role":"lan","index":3},{"num":5,"role":"lan","index":4},{"num":1,"role":"wan"}]}}
=== swconfig switch0
arl_table: address resolution table
Port 0: MAC 02:00:00:00:00:02
Port 1: MAC 02:00:00:00:00:01
Port 1: MAC 02:00:00:00:00:03
Port 2: MAC 02:00:00:00:00:04
Port 2: MAC 02:00:00:00:00:04
Port 3: MAC 02:00:00:00:00:05
Port 0:
 link: port:0 link:up speed:1000baseT full-duplex
Port 1:
 RxGoodByte : 1500 (1.5 KiB)
 TxByte : 2512 (2.5 KiB)
 pvid: 1
 link: port:1 link:up speed:1000baseT full-duplex auto
Port 2:
 RxGoodByte : 200
 TxByte : 400
 pvid: 1
 link: port:2 link:up speed:100baseT full-duplex auto
Port 3:
 pvid: 1
 link: port:3 link:down
Port 4:
 pvid: 1
 link: port:4 link:down
Port 5:
 pvid: 1
 link: port:5 link:down
Port 6:
 link: port:6 link:down
VLAN 1:
 vid: 1
 ports: 0t 1 2 3 4 5
=== lldp
{"lldp":{"interface":{"eth0.1":{"chassis":{"switch":{"id":{"value":"02:00:00:00:00:03"}}},"port":{"id":{"value":"Port 17"}}}}}}
"#;
const SHARED: &str = r#"{"lldp":[{"interface":[
{"name":"eth0.1","chassis":[{"id":[{"value":"02:00:00:00:00:03"}]}],"port":[{"id":[{"value":"Port 17"}]}]},
{"name":"eth0.1","chassis":[{"id":[{"value":"02:00:00:00:00:04"}]}],"port":[{"id":[{"value":"02:00:00:00:00:04"}]}]},
{"name":"eth0.1","chassis":[{"id":[{"value":"02:00:00:00:00:99"}]}],"port":[{"id":[{"value":"unknown"}]}]}
]}]}"#;
pub(crate) const BRIDGES: &str = r#"=== brif br-lan
0x1 eth0.1
0x2 wlan0
=== brfdb br-lan
020000000001 1 0 100 0
020000000007 1 0 300 0
=== brif br-vlan10
0x1 eth0.10
=== brfdb br-vlan10
020000000006 1 0 200 0
=== brif br-vlan90
0x1 eth0.90
=== brfdb br-vlan90
020000000004 1 0 150 0
020000000007 1 0 900 0
=== lldp"#;

fn reading(data: impl AsRef<[u8]>) -> Snapshot {
    parse(data.as_ref(), Time::ZERO).unwrap()
}

fn fields(s: &mut Snapshot) -> Value {
    Value::Object(s.fields(None, &CfgInfo::default(), &BTreeMap::new(), &StationSink::default()))
}

#[test]
fn legacy_monitoring() {
    for raw in [LEGACY.as_bytes(), &scrub(LEGACY.as_bytes())] {
        let mut s = reading(raw);
        s.rear_uplink = 5;
        assert_eq!(s.ports.len(), 5);
        assert_eq!(s.gateway_port().unwrap().name, "wan");
        let f = fields(&mut s);
        let rows = f["port_table"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0]["ifname"], "lan1");
        assert_eq!(rows[4]["ifname"], "wan");
        assert_eq!(rows[4]["is_uplink"], true);
        assert_eq!(rows[0]["speed"], 100);
        assert_eq!(rows[0]["rx_bytes"], 200);
        assert_eq!(rows[4]["tx_bytes"], 2512);
        assert!(rows[4].get("mac_table").is_none());
        let clients = rows[0]["mac_table"].as_array().unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["vlan"], 1);
        assert_eq!(rows[1]["mac_table"], json!([]));
        let lldp = f["lldp_table"].as_array().unwrap();
        assert_eq!(lldp.len(), 1);
        assert_eq!(lldp[0]["local_port_idx"], 5);
        assert_eq!(lldp[0]["port_id"], "Port 17");
    }
}

#[test]
fn conservative_fallback() {
    let s = reading(LEGACY.replace("=== lldp", "VLAN 2:\n vid: 20\n ports: 0t 2t\n=== lldp"));
    assert_eq!(s.ports[0].switch_vlan, 0);
    assert_eq!(s.switch_mac_rows(&s.ports[0]), Vec::<Value>::new());
    let s = reading(LEGACY.replace("link: port:5 link:down", "unsupported"));
    assert_eq!(s.ports.len(), 1);
    assert_eq!(s.ports[0].name, "eth0");
    let other = LEGACY
        .replace(r#""num":0,"device":"eth0""#, r#""num":6,"device":"eth0""#)
        .replace(r#""num":1,"role":"wan""#, r#""num":0,"role":"wan""#);
    let s = reading(other);
    assert_eq!(s.ports.len(), 5);
    assert_eq!(s.ports[4].switch_port, 0);
}

fn without_gateway() -> Snapshot {
    reading(LEGACY.replace("Port 1: MAC 02:00:00:00:00:01", ""))
}

#[test]
fn uncertain_uplink() {
    let mut s = without_gateway();
    assert!(!s.switch_uplink_known());
    for r in fields(&mut s)["port_table"].as_array().unwrap() {
        assert!(r.get("mac_table").is_none());
    }
}

#[test]
fn shared_lldp() {
    let mut s = reading(LEGACY);
    s.rear_uplink = 5;
    s.lldp = parse_lldp(SHARED);
    let f = fields(&mut s);
    let rows = f["lldp_table"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["local_port_idx"], 5);
    assert_eq!(rows[1]["local_port_idx"], 1);
}

#[test]
fn trunk_clients() {
    let trunk=LEGACY.replace("Port 2: MAC 02:00:00:00:00:04\nPort 2: MAC 02:00:00:00:00:04","Port 2: MAC 02:00:00:00:00:04\nPort 2: MAC 02:00:00:00:00:06\nPort 2: MAC 02:00:00:00:00:07\nPort 2: MAC 02:00:00:00:00:af")
        .replace(" pvid: 1\n link: port:2"," pvid: 90\n link: port:2")
        .replace(" ports: 0t 1 2 3 4 5"," ports: 0t 1 2t 3 4 5\nVLAN 2:\n vid: 10\n ports: 0t 1t\nVLAN 3:\n vid: 90\n ports: 0t 1t 2")
        .replace("=== lldp",BRIDGES);
    let scrubbed = String::from_utf8(scrub(trunk.as_bytes())).unwrap();
    assert!(!scrubbed.to_lowercase().contains("0200000000af"));
    assert!(!scrubbed.to_lowercase().contains("02:00:00:00:00:af"));
    for data in [trunk, scrubbed] {
        let mut s = reading(data);
        s.rear_uplink = 5;
        assert_eq!(s.ports[0].name, "lan1");
        assert_eq!(s.ports[0].switch_vlan, 0);
        let f = fields(&mut s);
        let clients = f["port_table"][0]["mac_table"].as_array().unwrap();
        let mut vlans: Vec<_> = clients.iter().map(|c| c["vlan"].as_i64().unwrap()).collect();
        vlans.sort_unstable();
        // .07 was learned on 1 most recently, .06 only on a non-member
        // VLAN and the last address on no bridge.
        assert_eq!(vlans, [1, 90]);
    }
}

#[test]
fn lldp_fallback() {
    fn lldp(ids: &[&str]) -> Vec<LLDPNeighbor> {
        let rows:Vec<_>=ids.iter().map(|id|json!({"name":"eth0.1","chassis":[{"id":[{"value":id}]}],"port":[{"id":[{"value":"Port 17"}]}]})).collect();
        parse_lldp(&json!({"lldp":[{"interface":rows}]}).to_string())
    }
    let a = "02:00:00:00:00:99";
    let b = "02:00:00:00:00:98";
    let up = "02:00:00:00:00:03";
    let down = "02:00:00:00:00:04";
    for (ids, want) in [
        (vec![a], vec![(a, "wan")]),
        (vec![a, a], vec![(a, "wan")]),
        (vec![up, up], vec![(up, "wan")]),
        (vec![b, a], vec![]),
        (vec![up, a], vec![(up, "wan")]),
        (vec![down, a], vec![(down, "lan1"), (a, "wan")]),
    ] {
        let mut s = reading(LEGACY);
        s.lldp = lldp(&ids);
        let f = fields(&mut s);
        let rows = f["lldp_table"].as_array().map_or_default(Vec::as_slice);
        assert_eq!(rows.len(), want.len());
        for (mac, jack) in want {
            assert!(rows.iter().any(|r| r["chassis_id"] == mac && r["local_port_name"] == jack));
        }
    }
    let mut s = without_gateway();
    s.lldp = lldp(&[a]);
    assert!(fields(&mut s).get("lldp_table").is_none());
}

#[test]
fn jacks_are_not_configured() {
    for rear in [0, 5] {
        for name in ["", "wan"] {
            let mut s = reading(LEGACY);
            s.rear_uplink = rear;
            name.clone_into(&mut s.uplink_name);
            assert_eq!(s.uplink_port_name(), "");
            assert_eq!(s.downlink_ports(), BTreeMap::new());
            let f = fields(&mut s);
            let rows = f["port_table"].as_array().unwrap();
            assert_eq!(rows.len(), 5);
            let want = if rear == 5 {
                ["lan1", "lan2", "lan3", "lan4", "wan"]
            } else {
                ["wan", "lan1", "lan2", "lan3", "lan4"]
            };
            for (n, jack) in (1..).zip(want) {
                assert!(rows.iter().any(|r| r["ifname"] == jack && r["port_idx"] == n));
            }
        }
    }
    let s = reading(LEGACY);
    assert!(s.switch_jack("wan") && s.switch_jack("lan3") && !s.switch_jack("eth0"));
}

#[test]
fn nullable_switch_metadata() {
    let ports = LEGACY
        .replace(r#""ports":["#, r#""Ports":[null,"#)
        .replace(r#""num":0"#, r#""Num":null,"role":null"#)
        .replace(r#""role":"wan""#, r#""Role":"wan","device":null,"index":null"#);
    assert_eq!(reading(ports).ports, reading(LEGACY).ports);
}
