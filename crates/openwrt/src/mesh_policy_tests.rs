// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

// Disarming stops future joins. Only a missing config drops the uplink.
#[test]
fn watcher_policy() {
    for (policy, cable, sta, link, joins, uplink, bridged) in [
        ("missing", "none", true, true, false, false, true),
        ("missing", "none", true, false, false, false, true),
        ("disabled", "none", true, true, false, true, false),
        ("disabled", "none", true, false, false, true, false),
        ("disabled", "none", false, true, false, false, true),
        ("disabled", "leads", true, true, false, false, true),
        ("disabled", "leads", false, true, false, false, true),
        ("disabled", "elsewhere", true, true, false, true, false),
        ("disabled", "elsewhere", true, false, false, false, true),
        ("disabled", "elsewhere", false, true, false, false, true),
        ("enabled", "leads", true, true, false, false, true),
        ("enabled", "none", false, true, true, true, false),
        ("enabled", "none", true, true, false, true, false),
        ("enabled", "none", true, false, true, true, false),
        ("enabled", "elsewhere", false, true, true, true, false),
    ] {
        let mut state = vec!["gw", "icmp"];
        if link {
            state.push("parent");
        }
        if cable == "leads" {
            state.push("cable");
        }
        let mut a = MeshAP::new(MESH_SCRIPT, &state);
        if cable == "none" {
            a.link("lan1", false);
        }
        if sta {
            a.write("s/cfg", "");
            a.write("s/br.mesh0", "in\n");
            a.remove("br.lan1");
            a.mkdir("run");
            a.write("run/mesh.held", "lan1\n");
        }
        match policy {
            "missing" => a.unlink("mesh.conf"),
            "disabled" => a.write("mesh.disabled", ""),
            _ => {}
        }
        a.start();
        a.seconds(100);
        if uplink {
            a.until("the uplink", || a.has("cfg") && a.has("br.mesh0"));
        }
        assert_eq!(
            (a.has("joins"), a.has("cfg"), a.has("br.mesh0"), a.has("br.lan1")),
            (joins, uplink, uplink, bridged),
            "{policy} {cable} {sta} {link}\n{}",
            a.read("log")
        );
        a.never();
    }
}

#[test]
fn disarmed_and_armed() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
    a.link("lan1", false);
    a.until("the uplink", || a.uplink_alone());
    a.write("mesh.disabled", "");
    a.seconds(100);
    assert!(a.uplink_alone() && a.count("joins") == 1);
    a.link("lan1", true);
    a.until("the cable alone", || a.cable_alone());
    a.link("lan1", false);
    a.seconds(100);
    assert!(!a.has("cfg") && a.count("joins") == 1);
    a.unlink("mesh.disabled");
    a.until("the uplink again", || a.uplink_alone());
    a.never();
}

#[test]
fn halt_join() {
    for carrier in [true, false] {
        let mut a = MeshAP::new(MESH_SCRIPT, &["gw", "icmp", "parent"]);
        a.link("lan1", carrier);
        a.mkdir("run");
        a.write("s/uptime", "100.00 0.00\n");
        a.pause(600);
        a.start();
        a.seconds(70);
        assert!(!a.has("joins") && a.has("br.lan1"));
        a.write("s/uptime", "699.99 0.00\n");
        a.pause(600);
        a.write("s/uptime", "700.00 0.00\n");
        a.pause(600);
        a.until("pause expired", || a.uplink_alone());
        a.never();
    }
}

#[test]
fn halt_parent() {
    let a = MeshAP::prefer("", FIRST, &[FIRST, OTHER]);
    a.write("s/uptime", "100.00 0.00\n");
    a.pause(600);
    a.write(&format!("s/dead.{FIRST}"), "");
    a.seconds(90);
    assert!(a.at(FIRST) && !a.has("asked") && a.uplink_alone());
    a.write("s/cable", "");
    a.link("lan1", true);
    a.until("return to cable while paused", || a.cable_alone());
    a.write("mesh.disabled", "");
    a.link("lan1", false);
    a.write("s/uptime", "701.00 0.00\n");
    a.seconds(50);
    assert_eq!(a.count("joins"), 1);
    a.never();
}
