// SPDX-License-Identifier: GPL-2.0-or-later

//! Network Override: The AP's own address on br-oxmgmt, and br-lan as a network
//! without one.

use crate::guest::{guest_nat, guest_ruleset};
use crate::guest_arp::parse_guest_lan;
use crate::guest_binding::parse_guest_stations;
use crate::guest_testutil::{chain_of, names, portal};
use crate::guest_vlan::parse_guest_vlans;
use crate::{Client, Port, Snapshot};
use translate::Guest;

/// The gateway is behind br-oxmgmt. Guests: phy0-ap1 in the AP's own VLAN,
/// phy0-ap2 on br-lan, phy0-ap3 on VLAN 77.
const LAN: &str = "own br-oxmgmt
ip 192.0.2.60
net 192.0.2.60/24
mac 02:00:00:00:00:a0
dns 192.0.2.53
gateway 192.0.2.1 02:00:00:00:00:01
port eth0.20 0x0001
port phy0-ap1 0x0002
020000000001 1 0 12 0
live phy0-ap1
live phy0-ap2
live phy0-ap3
vlan br-uow77 eth0.77 phy0-ap3
vlan br-lan eth0 phy0-ap0 phy0-ap2
";

#[test]
fn guest_rules() {
    let all = names(&["phy0-ap1", "phy0-ap2", "phy0-ap3"]);
    let (lan, dns) = parse_guest_lan(LAN, &all);
    assert!(lan.shared && lan.gateway_known() && lan.uplink == "eth0.20", "{lan:?}");
    let rules = guest_ruleset(&all, &Guest::default(), &dns, lan).unwrap();
    // br-lan is a network like VLAN 77 now, and br-oxmgmt the one with the gateway
    for br in ["br-lan", "br-uow77"] {
        assert!(
            chain_of(&rules, "guest_arp").contains(&format!("ibrname \"{br}\" goto arp_from_guest")),
            "{br}"
        );
        assert!(chain_of(&rules, "guest_source").contains(&format!("ibrname \"{br}\" return")), "{br}");
    }
    let input = chain_of(&rules, "guest_ap");
    assert!(input.contains("ibrname \"br-oxmgmt\" tcp dport 8882") && !input.contains("br-lan"), "{input}");
    assert!(chain_of(&rules, "prerouting_hook").contains("\"br-oxmgmt\""));
    assert!(!chain_of(&rules, "prerouting_hook").contains("br-lan"), "guests on br-lan sent to the AP");

    // With the portal those on br-lan are cut off: The AP has no address there
    let (lan, dns) = parse_guest_lan(LAN, &names(&["phy0-ap2"]));
    assert!(!lan.shared && lan.pending().is_ok(), "waits for a gateway on br-lan");
    let rules = guest_ruleset(&names(&["phy0-ap2"]), &portal(), &dns, lan).unwrap();
    assert!(!rules.contains("br-lan"), "{rules}");
    assert!(guest_nat(false, "br-oxmgmt").contains(r#"iifname { "br-oxmgmt", "br-oxmgmt.1" } meta mark"#));

    // Only the AP itself can say so, and only with this name
    for own in ["", "own br-lan\n", "own br-evil\n"] {
        let (lan, _) = parse_guest_lan(&LAN.replace("own br-oxmgmt\n", own), &all);
        assert!(!lan.moved && !lan.vlans.contains(&"br-lan".to_string()), "{own:?}");
    }
}

#[test]
fn portal_vlans() {
    let f = parse_guest_vlans("mgmt 20\nlink br-uow30 9 02:00:00:00:00:a0\n");
    assert_eq!(f.own, "20");
    for bad in ["mgmt", "mgmt 020", "mgmt 99999", "mgmt x", "mgmt br-uow20"] {
        assert_eq!(parse_guest_vlans(bad).own, "", "{bad}");
    }
    // Its guests are on the bridge with the AP's address, which needs no second one
    let ap = Client::func(|_, _| Ok("mgmt 20\n".into()));
    let g = Guest { vlans: vec!["20".into()], ..portal() };
    let (state, _) = ap.guest_vlans(&g, "");
    assert_eq!(state, []);
}

#[test]
fn stations() {
    const MAC: &str = "02:00:00:00:00:0a";
    let boot = "00000000-0000-4000-8000-000000000001";
    for (bridge, moved, vlan, missing) in [
        ("br-lan", false, Some(false), true),
        ("br-lan", true, Some(true), false),
        ("br-oxmgmt", true, Some(false), true),
        ("br-oxmgmt", false, None, false),
        ("br-uow30", true, Some(true), false),
    ] {
        let mark = if moved { "moved\n" } else { "" };
        let data = format!("{boot}\nIP address HW type\n{mark}\nBSS phy0-ap0 {bridge}\n{{\"clients\":{{\"{MAC}\":{{\"assoc\":true,\"authorized\":true}}}}}}\nIW\nStation {MAC} (on phy0-ap0)\n\tassociated at [boottime]:\t12.5s\n");
        let (stations, _) = parse_guest_stations(&data).unwrap();
        let got = stations.get(MAC);
        assert_eq!(got.map(|s| s.vlan), vlan, "{bridge}, moved {moved}");
        assert_eq!(got.is_some_and(|s| s.missing), missing, "{bridge}, moved {moved}");
    }
}

#[test]
fn uplink() {
    let port = |name: &str| Port { name: name.into(), up: true, ..Port::default() };
    let mut s = Snapshot { ports: vec![port("lan1"), port("lan2")], ..Snapshot::default() };
    assert_eq!((s.uplink_port_name(), s.own_bridge()), ("", "br-lan"));
    s.mgmt_port = "lan2.20".into();
    assert_eq!((s.uplink_port_name(), s.own_bridge()), ("lan2", "br-oxmgmt"));
    s.uplink_name = "lan1".into();
    assert_eq!(s.uplink_port_name(), "lan1");
    // through a br-lan that filters VLANs: Its FDB tells the port
    s.uplink_name.clear();
    s.mgmt_port = "br-lan.20".into();
    assert_eq!(s.uplink_port_name(), "");
}
