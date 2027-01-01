// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::rollback::tests::with_network;
use crate::rollback::{retry_rollback, ApplyState};
use crate::sim::{sim_on, Sim};
use base::clock::{self, MINUTE};
use device::RollbackReason;
use std::sync::{Arc, Mutex};

#[test]
fn rollback_refused_bridge() {
    const SWITCH: &str = "switch.status=enabled\nswitch.vlan.status=enabled\nswitch.port.1.opmode=switch\n\
        switch.vlan.1.id=1\nswitch.vlan.1.status=enabled\nswitch.vlan.1.port.1.mode=exclude\n\
        switch.vlan.2.id=20\nswitch.vlan.2.status=enabled\nswitch.vlan.2.port.1.mode=untagged\n";
    const FILTERING: &str = "network.lan.device='br-lan.1'\nnetwork.br.vlan_filtering='1'\n\
        network.uowbv1=bridge-vlan\nnetwork.uowbv1.device='br-lan'\nnetwork.uowbv1.ports='wan:u*'\n";
    for (direction, more, lan) in
        [("enable", SWITCH, "network.lan.device='br-lan'\n"), ("disable", "", FILTERING)]
    {
        let mut s = Sim::new(3);
        s.send(&[sim_on("One", 0)]);
        s.idle(65);
        s.d.core.uplink.detected = "wan".into();
        s.d.core.uplink.switch_ports = [(1, "lan".to_string())].into();
        s.s().wlans.extend([sim_on("Two", 1), sim_on("Three", 2)]);
        s.write_cfg(&(s.s().config() + "bridge.1.devname=br0.20\nbridge.1.port.1.devname=ath3\n" + more));
        let network = format!("network.lan=interface\nnetwork.br=device\nnetwork.br.name='br-lan'\nnetwork.br.type='bridge'\nnetwork.br.ports='wan' 'lan'\n{lan}");
        let batch = Arc::new(Mutex::new(String::new()));
        let all = batch.clone();
        let ap = with_network(&s, &network, move |cmd, stdin| {
            if cmd.contains("uci batch") {
                *all.lock().unwrap() += stdin;
            }
            None
        });
        let sig = net_sig(&s.d.plan(&ap, false).unwrap().ops);
        assert!(sig.contains("network.lan.device"), "{direction}: expected a LAN move, got {sig:?}");
        let path = refused_path(&s.d.core.cfg_path());
        std::fs::write(&path, &sig).unwrap();
        let ports = std::mem::take(&mut s.d.core.uplink.switch_ports);
        for op in s.d.plan(&ap, true).unwrap().ops {
            let vlan = op.key.starts_with("network.") || op.value() == "uow20";
            assert!(!vlan, "{direction}: changed VLANs without a port map: {op}");
        }
        s.d.core.uplink.switch_ports = ports;
        s.d.core.save_rollback(ApplyState::ControllerOutage, RollbackReason::Controller);
        assert!(
            retry_rollback(&mut s.d.core.x, true, clock::now() + MINUTE),
            "{direction}: missing recovery"
        );
        s.d.sync_ap(&ap);
        let batch = batch.lock().unwrap().clone();
        let air = s.s().on_air();
        assert!(!batch.contains("network.") && !batch.contains("uow20"), "{direction}: {batch}");
        let has = |ssid: &str| air.iter().any(|a| a == ssid);
        assert!(has("Three") && !has("Two") && !s.d.core.x.s.rolled_back, "{direction}: WLANs {air:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), sig, "{direction}: lost the refusal");
        assert_eq!(s.d.plan(&ap, false).unwrap().ops, [], "{direction}: plan did not settle");
    }
}

/// Network Override that cut the AP off: It is not tried again, the rest of the
/// settings is applied, and another choice in UniFi gets its try.
#[test]
fn refused_management() {
    let settings = |own: &str| {
        let mut c = String::from("netconf.status=enabled\nnetconf.1.devname=br0\nnetconf.1.ip=0.0.0.0\ndhcpc.1.devname=br0\ndhcpc.1.status=enabled\n");
        if own.is_empty() {
            return c + "bridge.1.devname=br0\nbridge.1.port.1.devname=eth0\nbridge.1.port.2.devname=ath1\n";
        }
        c = format!("{c}bridge.1.devname=br0\nbridge.1.port.1.devname=eth0.{own}\n");
        c + "bridge.2.devname=br-trunk\nbridge.2.port.1.devname=eth0\nbridge.2.port.2.devname=ath1\n"
    };
    const LAN: &str = "network.lan=interface\nnetwork.lan.proto='dhcp'\nnetwork.br=device\nnetwork.br.name='br-lan'\nnetwork.br.type='bridge'\nnetwork.br.ports='eth0'\n";
    let untagged = format!("{LAN}network.lan.device='br-lan'\n");
    let moved = format!("{LAN}network.br.ipv6='0'\nnetwork.br.uow_ipv6='1'\nnetwork.lan.device='br-oxmgmt'\nnetwork.uowlan=interface\nnetwork.uowlan.device='br-lan'\nnetwork.uowlan.proto='none'\nnetwork.uowmgmt=device\nnetwork.uowmgmt.name='br-oxmgmt'\nnetwork.uowmgmt.type='bridge'\nnetwork.uowmgmt.ports='eth0.20'\n");
    for (name, network, own, other) in [
        ("to a VLAN", &untagged, "20", "30"),
        ("back", &moved, "", "30"),
        ("to another VLAN", &moved, "30", "40"),
    ] {
        let mut s = Sim::new(3);
        s.send(&[sim_on("One", 0)]);
        s.idle(65);
        s.s().wlans.push(sim_on("Two", 1));
        let wlans = s.s().config();
        s.write_cfg(&(wlans.clone() + &settings(own)));
        let batch = Arc::new(Mutex::new(String::new()));
        let all = batch.clone();
        let ap = with_network(&s, network, move |cmd, stdin| {
            if cmd.contains("uci batch") {
                *all.lock().unwrap() += stdin;
            }
            None
        });
        let sig = net_sig(&s.d.plan(&ap, false).unwrap().ops);
        assert!(sig.contains("uowmgmt"), "{name}: the VLAN is not in the refusal: {sig:?}");
        let path = refused_path(&s.d.core.cfg_path());
        std::fs::write(&path, &sig).unwrap();

        s.d.core.save_rollback(ApplyState::ControllerOutage, RollbackReason::Controller);
        assert!(retry_rollback(&mut s.d.core.x, true, clock::now() + MINUTE), "{name}: missing recovery");
        s.d.sync_ap(&ap);
        let text = batch.lock().unwrap().clone();
        assert!(!text.contains("network."), "{name}: {text}");
        assert!(s.s().on_air().iter().any(|a| a == "Two"), "{name}: the other settings wait too");
        assert!(!s.d.core.x.s.rolled_back, "{name}");
        for _ in 0..2 {
            let p = s.d.plan(&ap, true).unwrap();
            assert!(!p.ops.iter().any(|op| op.key.starts_with("network.")), "{name}: tried again");
            assert!(p.notes.iter().any(|n| n.contains("Network Override")), "{name}: {:?}", p.notes);
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), sig, "{name}: lost the refusal");

        // Another VLAN is another request. So is the present network again
        s.write_cfg(&(wlans + &settings(other)));
        let p = s.d.plan(&ap, true).unwrap();
        let port = p.ops.iter().find(|op| op.key == "network.uowmgmt.ports").map(|op| op.values().to_vec());
        assert_eq!(port, Some(vec![format!("eth0.{other}")]), "{name}");
        assert!(!path.exists(), "{name}: the old refusal stays");
    }
}

/// The ports of an in-wall AP make br-lan filter VLANs, and the AP's own VLAN
/// has to go through it then. Refused, none of it is applied in parts.
#[test]
fn refused_ports_under_management() {
    let mut s = Sim::new(3);
    s.send(&[sim_on("One", 0)]);
    s.idle(65);
    s.d.core.uplink.detected = "wan".into();
    s.d.core.uplink.switch_ports = [(1, "lan".to_string())].into();
    let cfg = s.s().config();
    s.write_cfg(&(cfg + "bridge.1.devname=br0\nbridge.1.port.1.devname=eth0.20\nbridge.2.devname=br-trunk\nbridge.2.port.1.devname=eth0\nbridge.2.port.2.devname=ath1\nswitch.status=enabled\nswitch.vlan.status=enabled\nswitch.port.1.opmode=switch\nswitch.vlan.1.id=1\nswitch.vlan.1.status=enabled\nswitch.vlan.1.port.1.mode=exclude\nswitch.vlan.2.id=30\nswitch.vlan.2.status=enabled\nswitch.vlan.2.port.1.mode=untagged\n"));
    let network = "network.lan=interface\nnetwork.lan.device='br-oxmgmt'\nnetwork.br=device\nnetwork.br.name='br-lan'\nnetwork.br.type='bridge'\nnetwork.br.ports='wan' 'lan'\nnetwork.br.ipv6='0'\nnetwork.uowlan=interface\nnetwork.uowlan.device='br-lan'\nnetwork.uowlan.proto='none'\nnetwork.uowmgmt=device\nnetwork.uowmgmt.name='br-oxmgmt'\nnetwork.uowmgmt.type='bridge'\nnetwork.uowmgmt.ports='wan.20'\n";
    let ap = with_network(&s, network, |_, _| None);
    let ops = s.d.plan(&ap, false).unwrap().ops;
    let sig = net_sig(&ops);
    assert!(sig.contains("br-lan.20") && ops.iter().any(|op| op.key == "network.uowbv20"), "{ops:#?}");
    std::fs::write(refused_path(&s.d.core.cfg_path()), &sig).unwrap();
    let left = s.d.plan(&ap, true).unwrap().ops;
    assert!(!left.iter().any(|op| op.key.starts_with("network.")), "{left:#?}");
}
