// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

const LAN: &str = "02:00:00:00:00:01";
fn mac_ap(own: &str, state: &[&str]) -> MeshAP {
    let a = MeshAP::new(MESH_SCRIPT, &[state, &["gw", "icmp", "parent", "vlan20"]].concat());
    a.link("lan1", false);
    a.write("s/mac", &format!("{own}\n"));
    a.write("net/br-lan/address", &format!("{LAN}\n"));
    a.write("net/br-uow20/address", "02:00:00:00:00:20\n");
    a
}

#[test]
fn station_mac() {
    for own in [LAN, "02:00:00:00:00:20"] {
        let mut a = mac_ap(own, &[]);
        // The first two candidates are taken. The next two are unusable.
        a.write("net/lan1/address", "06:00:00:00:00:0f\n");
        a.mkdir("phy/phy1");
        a.write("phy/phy1/addresses", "02:00:00:00:00:09\n06:00:00:00:00:0e\n");
        a.write("s/gen.13", "06:00:00:00:00:0d; reboot\n");
        a.write("s/gen.12", "07:00:00:00:00:0c\n");
        a.start();
        let want = "06:00:00:00:00:0b";
        a.until("another address", || a.file("net/mesh0/address") == want);
        a.until("the VLAN over the mesh", || a.vlan_meshed());
        let reloads = a.count("reloads");
        a.seconds(100);
        assert_eq!((reloads, a.count("reloads")), (2, 2));
        assert_eq!(a.file("mesh.mac"), want);
        assert_eq!(a.file("net/br-lan/address"), LAN);
        assert_eq!(a.read("log").matches(&format!("It gets {want}")).count(), 1);
        a.write("s/cable", "");
        a.link("lan1", true);
        a.until("the cable", || a.vlan_wired());
        a.remove("cable");
        a.link("lan1", false);
        let reloads = a.count("reloads");
        a.until("the next join", || a.vlan_meshed());
        a.seconds(5);
        assert_eq!(a.count("reloads") - reloads, 1);
        assert_eq!(a.file("net/mesh0/address"), want);
        a.guarded();
    }
}

#[test]
fn station_mac_mask() {
    let mut a = mac_ap(LAN, &[]);
    a.mkdir("phy/mesh0");
    a.write("phy/mesh0/address_mask", "00:00:00:00:00:07\n");
    a.start();
    a.until("another address", || a.file("net/mesh0/address") == "06:00:00:00:00:07");
}

#[test]
fn station_mac_fine() {
    let mut a = mac_ap("06:00:00:00:00:01", &[]);
    a.start();
    a.until("the VLAN over the mesh", || a.vlan_meshed());
    a.seconds(30);
    assert!(!a.has("cfgmac") && a.file("mesh.mac").is_empty() && a.count("reloads") == 1);
}

#[test]
fn station_mac_refused() {
    for how in ["fixmac", "badmac"] {
        let mut a = mac_ap(LAN, &[how]);
        a.start();
        a.until("the log", || a.read("log").contains("cannot be changed"));
        a.until("the VLAN over the mesh", || a.vlan_meshed());
        let reloads = a.count("reloads");
        a.seconds(200);
        assert_eq!(a.count("reloads"), reloads);
        assert!(a.vlan_meshed() && a.file("mesh.mac").is_empty());
        assert_eq!(a.read("log").matches("cannot be changed").count(), 1);
    }
}
