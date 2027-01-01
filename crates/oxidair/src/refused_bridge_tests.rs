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
