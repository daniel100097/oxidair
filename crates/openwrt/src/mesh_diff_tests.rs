// SPDX-License-Identifier: GPL-2.0-or-later

//! For a change of the watcher: runs it beside an older one through the same
//! events. Set MESHDIFF_OLD to a trusted older mesh.sh, as an AP has it in
//! /etc/oxidair, and use --ignored.

use super::*;
use std::env;

fn older_script() -> String {
    fs::read_to_string(env::var("MESHDIFF_OLD").expect("path of an older mesh.sh")).unwrap()
}

#[test]
#[ignore = "set MESHDIFF_OLD to a trusted older mesh.sh"]
fn compare_directed() {
    let old = older_script();
    for (name, c, _) in directed() {
        let (was, now) = (c.run(&old), c.run(MESH_SCRIPT));
        eprintln!(
            "{name}: pair {} -> {}, offline {} -> {}, misplaced {} -> {}",
            was.pair, now.pair, was.offline, now.offline, was.misplaced, now.misplaced
        );
    }
}

// Reproducible sequences.
struct Random(u64);
impl Random {
    fn pick(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 32) as usize % n
    }
}

fn sequence(mix: &str, seed: u64) -> Case {
    let mut r = Random(seed);
    let mut c = Case { ports: 1 + r.pick(3), extra: r.pick(2) == 0, ..Default::default() };
    for (chance, name) in [(60, "gw"), (80, "icmp"), (80, "parent"), (50, "noecho")] {
        if r.pick(100) < chance {
            c.state.push(name);
        }
    }
    for (i, name) in ["cable", "cable2", "cable3"].into_iter().take(c.ports).enumerate() {
        if r.pick(2) == 0 {
            c.state.push(name);
        }
        if r.pick(3) == 0 {
            c.down.push(i + 1);
        }
    }
    if r.pick(100) < 12 {
        c.state.push("vlans");
    }
    if mix != "none" && r.pick(100) < 6 {
        c.state.push("vlans.other");
    }
    if mix == "wild" {
        if r.pick(100) < 20 {
            c.state.push("other");
        }
        if r.pick(100) < 10 {
            c.state.push("vlans.other");
        }
    }
    c.wifi = ["", "1 1", "6 2", "3 10", "12 6"][r.pick(5)];
    let mut bursts = Vec::new();
    if mix == "wild" {
        for _ in 0..=r.pick(3) {
            bursts.push(5 + r.pick(END - 60));
        }
    }
    let mut pick = |set: &[&str], min: usize, range: usize| {
        for _ in 0..min + r.pick(range) {
            let mut cmd = set[r.pick(set.len())].to_string();
            if cmd.contains("PORT") {
                cmd = cmd.replace("PORT", &format!("lan{}", 1 + r.pick(c.ports)));
            }
            let at = if bursts.is_empty() {
                5 + r.pick(END - 60)
            } else {
                bursts[r.pick(bursts.len())] + r.pick(12)
            };
            c.events.push((at, cmd));
        }
    };
    pick(BASE, 2, 5);
    match mix {
        "ports" => pick(PORTS, 1, 3),
        "lan" | "wild" => {
            pick(LAN, 1, 3);
            pick(PORTS, 0, 3);
            if mix == "wild" {
                pick(WILD, 2, 4);
            }
        }
        _ => {}
    }
    c.events.sort_by_key(|(at, _)| *at);
    let mut prev = 0;
    for (at, _) in &mut c.events {
        *at = (*at).max(prev + 1);
        prev = *at;
    }
    c
}

#[test]
#[ignore = "set MESHDIFF_OLD to a trusted older mesh.sh"]
fn compare_sequences() {
    let old = older_script();
    let number = |k: &str, d: u64| env::var(k).ok().and_then(|x| x.parse().ok()).unwrap_or(d);
    let first = number("MESHDIFF_SEED", 1);
    let filter = env::var("MESHDIFF_MIX").unwrap_or_default();
    for mix in ["none", "ports", "lan", "wild"] {
        if !filter.is_empty() && filter != mix {
            continue;
        }
        for i in 0..number("MESHDIFF_N", 100) {
            let seed = first.wrapping_add(i);
            let c = sequence(mix, seed);
            let (was, now) = (c.run(&old), c.run(MESH_SCRIPT));
            if env::var("MESHDIFF_TRACE").is_ok() {
                eprintln!("{mix} seed {seed}: {c:?}\n{was:?}\n{now:?}");
            }
            // A previously working path may only have worked by bridging
            // both uplinks or borrowing a port from the wrong bridge.
            let traded = was.pair.saturating_sub(now.pair) + was.borrowed.saturating_sub(now.borrowed);
            assert!(
                now.pair <= was.pair + 2
                    && now.offline <= was.offline + 45 + traded
                    && now.misplaced <= was.misplaced + 2,
                "{mix} seed {seed}: {c:?}"
            );
            if mix == "none" {
                assert_eq!((&was.trace, &was.log), (&now.trace, &now.log), "{mix} seed {seed}");
            }
            if matches!(mix, "none" | "ports") {
                assert!(now.pair <= was.pair && now.misplaced <= was.misplaced, "{mix} seed {seed}");
                assert!(now.offline <= was.offline || was.misplaced > 0, "{mix} seed {seed}");
            }
        }
    }
}
const BASE: &[&str] = &[
    "echo 0 > $S/../net/PORT/carrier",
    "echo 1 > $S/../net/PORT/carrier",
    "rm -f $S/gw",
    ": > $S/gw",
    "rm -f $S/parent",
    ": > $S/parent",
    "$S/../bin/wifi reload",
    ": > $S/lost",
    "echo 8 9 > $S/wifi",
    "reload",
    ": > $S/full",
    "rm -f $S/full",
    "echo respawn > $S/action; kill -TERM $G",
    "echo respawn > $S/action; kill -9 -$G",
    "echo stop > $S/action; kill -TERM $G",
    "echo stop > $S/action; kill -9 -$G",
    ": > $S/go",
    "[ -f $S/../mesh.conf ] && mv $S/../mesh.conf $S/../mesh.off; rm -f $S/cfg; $S/../bin/wifi reload",
    "[ -f $S/../mesh.conf ] && mv $S/../mesh.conf $S/../mesh.off",
    "[ -f $S/../mesh.off ] && mv $S/../mesh.off $S/../mesh.conf",
    "rm -f $S/cfg; $S/../bin/wifi reload",
    ": > $S/noubus",
    "rm -f $S/noubus",
    ": > $S/unread",
    "rm -f $S/unread",
];
const PORTS: &[&str] = &[
    "echo br-lan > $S/conf.PORT; reload",
    "echo br-lan > $S/conf.PORT; reload",
    "echo br-other > $S/conf.PORT; reload",
    "echo br-other > $S/conf.PORT; reload",
    "echo none > $S/conf.PORT; reload",
];
const LAN: &[&str] = &[
    "echo br-other > $S/lan; reload",
    "echo br-other.10 > $S/lan; reload",
    "rm -f $S/lan $S/nolan; reload",
    "all br-lan br-other; echo br-other > $S/lan; : > $S/nolan; rm -f $S/br.phy1-ap0; reload",
    "all br-lan br-other; echo br-other > $S/lan; rm -f $S/br.phy1-ap0; reload",
    "all br-other br-lan; rm -f $S/lan $S/nolan; reload",
];
const WILD: &[&str] = &[
    "echo lan_vlan > $S/ucilan",
    "echo lan_vlan > $S/ucilan",
    "echo eth9 br-other > $S/ucilan",
    "echo br-lan > $S/ucilan",
    ": > $S/ucilan",
    "rm -f $S/ucilan",
    ": > $S/stuck",
    "rm -f $S/stuck",
    ": > $S/noroute",
    "rm -f $S/noroute",
    ": > $S/nomesh",
    "rm -f $S/nomesh",
    "echo reload > $S/readd",
    "echo up > $S/readd",
    "rm -f $S/readd",
    "echo 1 > $S/vlans",
    "echo 0 > $S/vlans",
    "echo 1 > $S/vlans.other",
    "echo 0 > $S/vlans.other",
];
