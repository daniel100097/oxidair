// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::rollback::tests::with_network;
use crate::sim::{sim_on, Sim};
use base::clock::MINUTE;
use base::exec::Failed;
use base::log::capture;
use base::Error;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};
use std::sync::Arc;

#[test]
fn vlan_protection_retry() {
    #[derive(Default)]
    struct Seen {
        fixed: AtomicBool,
        tries: AtomicI32,
        batches: AtomicI32,
    }
    let mut s = Sim::new(3);
    s.send(&[sim_on("Example", 0)]);
    s.idle(65);
    s.s().wlans.push(sim_on("Two", 1));
    s.write_cfg(&(s.s().config() + "radio.1.channel=11\nbridge.1.devname=br0.20\nbridge.1.port.1.devname=ath3\nbridge.1.port.2.devname=ath4\n"));
    let seen = Arc::new(Seen::default());
    let v = seen.clone();
    let network = "network.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.br=device\nnetwork.br.name='br-lan'\nnetwork.br.type='bridge'\nnetwork.br.ports='eth0'\n";
    let ap = with_network(&s, network, move |cmd, stdin| {
        let fixed = v.fixed.load(SeqCst);
        if cmd.contains("nft list table bridge unifi_vlan") {
            v.tries.fetch_add(1, SeqCst);
            return Some(if fixed { Ok(Vec::new()) } else { Err(Failed::new(Error::new("bridge missing"))) });
        }
        if cmd.contains("uci batch") {
            v.batches.fetch_add(1, SeqCst);
            let harmless =
                stdin.contains("channel=") && !stdin.contains("uowvlan20") && !stdin.contains("Two");
            assert!(fixed || harmless, "unexpected batch {stdin}");
        }
        None
    });
    s.d.guests.ap = ap.clone();
    let ((), log) = capture(|| s.d.sync_ap(&ap));
    assert_eq!(seen.batches.load(SeqCst), 1, "{log}");
    assert!(s.d.guests.vlan_pending && log.contains("kmod-nft-bridge"), "{log}");
    let wants = [1, 2, 4, 8, 10];
    for minutes in wants {
        clock::sleep(s.d.guests.bridge_retry.next.since(clock::now()));
        let prior = seen.tries.load(SeqCst);
        assert!(!s.d.guests.due(&mut s.d.core) && !s.d.guests.due(&mut s.d.core));
        assert_eq!(seen.tries.load(SeqCst), prior + 1, "one look each time");
        assert_eq!(s.d.guests.bridge_retry.delay, MINUTE * minutes);
    }
    seen.fixed.store(true, SeqCst);
    clock::sleep(Dur::secs(600));
    assert!(s.d.guests.due(&mut s.d.core) && !s.d.guests.vlan_pending, "no recovery");
}
