// SPDX-License-Identifier: GPL-2.0-or-later

//! Any settings of a controller on any configuration of an AP.

use crate::testutil::{CFG, CUR, ENTERPRISE_CFG, PRIVATE_CFG};
use crate::*;
use base::ignore;
use base::robust::{number, parts, text, Counting, Parts, Target};
use base::text::atoi;
use serde_json::Value;

#[global_allocator]
static COUNTING: Counting = Counting;

/// The maps of a golden case as the texts they came from.
fn lines(v: &Value, quoted: bool) -> String {
    let all = v.as_object().into_iter().flatten().map(|(k, v)| {
        let v = v.as_str().unwrap_or_default();
        if quoted && k.matches('.').count() > 1 {
            format!("{k}='{v}'\n")
        } else {
            format!("{k}={v}\n")
        }
    });
    all.collect()
}

fn seeds() -> Vec<Parts> {
    let mut seeds: Vec<Parts> = [CFG, PRIVATE_CFG, ENTERPRISE_CFG].map(|c| parts([c, CUR, "65535"])).into();
    for file in ["translate/plan.jsonl", "translate/plan_vlans.jsonl", "translate/guest_policy.jsonl"] {
        for c in base::golden::cases(file) {
            let of = |k: &str| c.input.get(k).unwrap_or(&Value::Null);
            let cfg = if file.contains("guest") { &c.input } else { of("cfg") };
            let cur = lines(of("cur"), true);
            let cur = if cur.is_empty() { CUR.to_string() } else { cur };
            seeds.push(parts([lines(cfg, false), cur, seeds.len().wrapping_mul(2743).to_string()]));
        }
    }
    let moved = format!("{CUR}\nnetwork.lan.device='br-oxmgmt'\nnetwork.uowmgmt=device\nnetwork.uowmgmt.ports='wan.20'\nnetwork.uowlan=interface\n");
    for (own, address) in [("20", ""), ("20", "192.0.2.60"), ("", "")] {
        for cur in [CUR, &moved] {
            seeds.push(parts([&management::tests::settings(own, address), cur, "896"]));
        }
    }
    seeds
}

/// Each bit of `n` is one thing that the AP can do.
fn features(n: i64, cur: &UCI) -> Features {
    let bit = |i: u32| n >> i & 1 != 0;
    let port = |i, name: &str| if bit(i) { name.to_string() } else { String::new() };
    Features {
        defer_vlans: bit(0) && bit(1),
        refused_bridge: bit(2) && bit(3),
        tdls: bit(4),
        pmksa: bit(4),
        owe_transition: bit(5),
        owe: bit(6),
        uplink_port: port(7, "wan"),
        switch_uplink: port(8, "wan"),
        switch_ports: (1..).zip(["lan1", "lan2"]).filter(|_| bit(9)).map(|(i, p)| (i, p.into())).collect(),
        k: bit(10),
        v: bit(11),
        r: bit(12),
        bridge_filter: bit(13),
        bridge_multicast: bit(14),
        force11k: bit(15),
        keep_management: bit(0) && bit(2),
        mac: port(6, "02:00:00:00:00:a0"),
        mesh_down: port(1, "dd0a00"),
        phys: bit(3).then(|| {
            let radios = cur.iter().filter(|(_, v)| *v == "wifi-device").enumerate();
            radios
                .map(|(i, (k, _))| {
                    (format!("wifi{i}"), cur.get(&format!("{k}.band")).cloned().unwrap_or_default())
                })
                .collect()
        }),
        channels: [("wifi0", [1, 6, 11, 13]), ("wifi1", [36, 40, 100, 149])]
            .map(|(radio, all)| (radio.into(), all.map(|c| (c, c > 48 && c < 149)).into()))
            .into(),
        ..Features::default()
    }
}

#[test]
fn robust_plan() {
    Target::new("translate::plan", seeds()).run(|p| {
        let (cfg, cur) = (parse_cfg(&text(p, 0)), parse_uci(&text(p, 1)));
        for n in [number(p, 2), 0xfffe, 0] {
            let r = plan(&cfg, &cur, &features(n, &cur));
            r.ops.iter().for_each(|op| ignore(op.to_string()));
        }
    });
}

#[test]
fn robust_policies() {
    Target::new("translate policies", seeds()).run(|p| {
        let (cfg, cur) = (parse_cfg(&text(p, 0)), parse_uci(&text(p, 1)));
        let sections =
            [("wifi0", "radio0"), ("wifi1", "radio1")].map(|(a, b)| (a.to_string(), b.to_string()));
        ignore((vaps(&cfg, &sections.into()), broadcast_filters(&cfg), winners(&cfg), qos_limits(&cfg)));
        ignore((band_steering(&cfg), roam_assist(&cfg), users(&cfg), device_logins(&cfg)));
        let guest = guest_policy(&cfg);
        ignore(guest.portal_addresses());
        let names: Vec<&str> =
            cur.iter().filter(|(_, v)| *v == "wifi-iface").map(|(k, _)| k.as_str()).collect();
        ignore(acls_from_uci(&cur, &names));
        for v in cfg.values().chain(cfg.keys()).take(50) {
            ignore((guest_name(v), broadcast_source(v), ht_width(v), mobility_domain(v), handled(v)));
            ignore((block5(atoi(v), ht_width(v)), mesh_element(v, 1)));
        }
    });
}
