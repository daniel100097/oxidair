// SPDX-License-Identifier: GPL-2.0-or-later

//! Damaged files, command output and frames for the daemon and its tools.

use crate::doctor::tests::Ap;
use crate::sim::{self, sim_on, wlan, Sim, Wlan};
use crate::tool_tests::TempDir;
use base::ignore;
use base::robust::{each, golden, parts, text, Counting, Target};
use serde_json::{json, Value};
use std::io::BufReader;
use std::sync::Arc;

#[global_allocator]
static COUNTING: Counting = Counting;

const FIELDS: [&str; 8] = ["uci", "setup", "collect", "features", "policy", "bridge", "state", "cfg"];

/// What the AP says to `-doctor` and `-plan`.
fn ap(p: &[Vec<u8>]) -> Ap {
    let mut input: Value =
        FIELDS.iter().enumerate().map(|(i, k)| ((*k).to_string(), json!(text(p, i)))).collect();
    input["state"] = serde_json::from_slice(&p[6]).unwrap_or(Value::Null);
    Ap::golden(&input)
}

#[test]
fn robust_doctor() {
    Target::new("oxidair doctor", golden("uow/doctor.jsonl", &FIELDS)).every(5).run(|p| {
        ignore(ap(p).run());
    });
}

#[test]
fn robust_show_plan() {
    Target::new("oxidair plan", golden("uow/show_plan.jsonl", &FIELDS)).every(5).run(|p| {
        let a = ap(p);
        if !a.dir.exists() {
            std::fs::create_dir_all(&a.dir).unwrap();
        }
        std::fs::write(a.dir.join("system_cfg.txt"), &p[7]).unwrap();
        ignore(crate::showplan::show_plan(&mut Vec::new(), &Arc::new(a.client()), &a.dir));
    });
}

#[test]
fn robust_files_and_lines() {
    let mut seeds = golden("uow/parse_radar.jsonl", &[]);
    seeds.extend(golden("uow/show_plan.jsonl", &["cfg"]));
    seeds.extend(golden("openwrt/parse_roaming_peers.jsonl", &[]));
    seeds.extend(each([
        "Fri Nov 13 00:35:06 2026 daemon.err oxidair[550]: msg\r\nSat Jan  2 local7.warn x\n",
        "uci set network.lan.ipaddr='192.0.2.2'\nuci delete network.lan.gateway\nuci set list network.lan.dns='x'",
        "a=1,b=c=2",
        r#"{"radio0":36,"radio1":-1}"#,
    ]));
    let dir = TempDir::new();
    Target::new("oxidair files", seeds).run(|p| {
        let s = text(p, 0);
        ignore((crate::radar::parse_radar(&s), crate::refused_bridge::refused_sig(&s)));
        ignore((crate::traffic::traffic_from_cfg(&s), crate::run::parse_wlan_ids(&s)));
        let mut lines = BufReader::new(&p[0][..]);
        while let Some(line) = crate::syslog::read_line(&mut lines) {
            ignore(crate::syslog::uaf_syslog_line(
                &String::from_utf8_lossy(&line),
                "ap",
                "U7PG2,020000000001,6.8.2:",
            ));
        }
        std::fs::write(dir.join("roaming_peers.json"), &p[0]).unwrap();
        ignore(crate::ft::load_roaming_peers(&dir));
        crate::acs::Acs::default().load(&dir.join("roaming_peers.json"));
    });
}

#[test]
fn robust_arp() {
    let mac = [2, 0, 0, 0, 0, 1];
    let ip = std::net::Ipv4Addr::new(192, 0, 2, 1);
    let frame = |op: u8, sender: [u8; 4], target: [u8; 4]| {
        [&[0xff; 6][..], &mac, &[8, 6, 0, 1, 8, 0, 6, 4, 0, op], &mac, &sender, &mac, &target].concat()
    };
    let seeds = [parts([frame(1, [0; 4], ip.octets())]), parts([frame(2, ip.octets(), [0; 4])])];
    Target::new("oxidair arp", seeds).run(|p| {
        use crate::wireprobe_linux::{arp_probe_answer, arp_probe_own};
        ignore((arp_probe_answer(&p[0], ip, &[mac]), arp_probe_own(&p[0], ip, &[mac])));
    });
}

/// The whole daemon on the simulated AP, with damaged settings of the
/// controller one after the other.
#[test]
fn robust_daemon() {
    let wlans = [sim_on("G1", 0), sim_on("O2", 1), wlan("F3", 2, [true, false])];
    let config = |wlans: &[Wlan]| {
        let mut ap = sim::Ap::default();
        ap.wlans = wlans.to_vec();
        ap.config()
    };
    let mut seeds = vec![
        parts([config(&wlans), config(&wlans[..1]), config(&wlans[1..])]),
        parts([config(&wlans[..2]), String::new(), config(&wlans)]),
    ];
    seeds.extend(golden("uow/show_plan.jsonl", &["cfg"]));
    Target::new("oxidair daemon", seeds).sequence().every(20).run(|p| {
        let mut s = Sim::new(1);
        for (i, cfg) in p.iter().take(5).enumerate() {
            s.write_cfg(&String::from_utf8_lossy(cfg));
            s.sync();
            s.idle(if i == 0 { 30 } else { 7 });
        }
        s.restart();
        s.sync();
        s.idle(12);
    });
}
