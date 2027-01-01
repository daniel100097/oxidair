// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

#[test]
fn auto() {
    let a = MeshAP::prefer("", OTHER, &[OTHER, FIRST]);
    a.seconds(LOOK * 3 / 2);
    assert!(!a.has("asked") && a.at(OTHER));
}

#[test]
fn at_join() {
    for (near, want, scans) in [(vec![OTHER, SECOND, FIRST], FIRST, 0), (vec![OTHER, SECOND], SECOND, 1)] {
        let a = MeshAP::prefer(&format!("{FIRST} {SECOND}"), OTHER, &near);
        let from = a.count("clock");
        a.until("the wanted parent", || a.at(want));
        assert!(a.count("clock") - from <= 10);
        a.seconds(LOOK * 3 / 2);
        assert_eq!(a.read("asked").matches("scan").count(), scans);
        assert_eq!(a.read("log").matches("moving").count(), 1);
        assert_eq!((a.count("joins"), a.count("reloads")), (1, 1));
    }
}

#[test]
fn later() {
    let a = MeshAP::prefer(FIRST, OTHER, &[OTHER]);
    a.seconds(LOOK / 2);
    assert!(a.at(OTHER) && a.uplink_alone());
    a.near(&[OTHER, FIRST]);
    a.until("the wanted parent", || a.at(FIRST));
    assert_eq!(a.read("asked").matches("scan").count(), 1);
}

#[test]
fn just_gone() {
    let a = MeshAP::prefer(FIRST, FIRST, &[OTHER, FIRST]);
    a.until("the wanted parent", || a.read("asked").contains("pick"));
    a.seconds(3);
    a.near(&[OTHER]);
    a.remove("parent");
    a.seconds(3);
    a.write("s/at", &format!("{OTHER}\n"));
    a.write("s/parent", "");
    a.seconds(LOOK / 2);
    assert!(!a.read("log").contains("moving") && a.at(OTHER));
    a.near(&[OTHER, FIRST]);
    a.until("the wanted parent again", || a.at(FIRST));
}

#[test]
fn dead_end() {
    let a = MeshAP::prefer(FIRST, OTHER, &[OTHER, FIRST]);
    a.write(&format!("s/dead.{FIRST}"), "");
    a.until("a move", || a.at(FIRST));
    let from = a.count("clock");
    a.until("back", || a.at(OTHER));
    assert!((30..=120).contains(&(a.count("clock") - from)));
    let mut tries = Vec::new();
    for _ in 0..2 {
        let from = a.count("clock");
        a.until("the next try", || a.at(FIRST));
        tries.push(a.count("clock") - from);
        a.until("back from try", || a.at(OTHER));
    }
    // Each look at a dead gateway takes seconds and the next scan can lag.
    assert!(tries[0] >= LOOK - 30 && (2 * LOOK - 30..=4 * LOOK).contains(&tries[1]), "{tries:?}");
    assert_eq!(a.read("log").matches("going back").count(), 3);
}

#[test]
fn no_flapping() {
    let a = MeshAP::prefer(FIRST, OTHER, &[OTHER, FIRST]);
    a.until("a move", || a.at(FIRST));
    a.remove("parent");
    a.seconds(5);
    a.write("s/at", &format!("{OTHER}\n"));
    a.write("s/parent", "");
    a.seconds(LOOK * 3 / 4);
    assert_eq!(a.read("log").matches("moving").count(), 1);
    assert!(a.at(OTHER));
    // A changed preference counts at once.
    a.write("s/heard", &format!("{OTHER}\n{SECOND}\n"));
    a.write("mesh.conf", &(a.file("mesh.conf").replacen(FIRST, SECOND, 1) + "\n"));
    a.near(&[OTHER, SECOND]);
    let from = a.count("clock");
    a.until("the new choice", || a.at(SECOND));
    assert!(a.count("clock") - from <= 20);
}

#[test]
fn no_helper() {
    let a = MeshAP::prefer(FIRST, OTHER, &[OTHER, FIRST]);
    a.until("a move", || a.at(FIRST));
    let mut b = MeshAP::new(MESH_SCRIPT, &["gw", "icmp", "parent"]);
    b.link("lan1", false);
    b.write(
        "mesh.conf",
        &format!("MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW=\nMESH_PREFER={FIRST}\n"),
    );
    b.start();
    b.until("the uplink", || b.uplink_alone());
    b.seconds(50);
    assert!(b.uplink_alone() && !b.has("asked"));
}

#[test]
fn path_lost() {
    for pref in ["", FIRST] {
        let a = MeshAP::prefer(pref, FIRST, &[FIRST, OTHER]);
        a.seconds(15);
        a.write(&format!("s/dead.{FIRST}"), "");
        a.seconds(25);
        assert!(a.at(FIRST));
        a.until("a path to the gateway", || a.at(OTHER));
        a.seconds(45);
        assert!(a.at(OTHER) && a.uplink_alone() && a.count("reloads") == 1);
        a.never();
    }
}

#[test]
fn path_outage() {
    let a = MeshAP::prefer("", FIRST, &[FIRST, OTHER]);
    a.remove("gw");
    a.until("another parent", || a.at(OTHER));
    a.until("original parent", || a.at(FIRST));
    a.seconds(2 * LOOK);
    assert!(a.at(FIRST) && a.read("asked").matches("other from").count() == 1 && a.count("reloads") == 1);
    a.write("s/gw", "");
    a.seconds(15);
    a.write(&format!("s/dead.{FIRST}"), "");
    a.until("next outage", || a.at(OTHER));
    a.never();
}

#[test]
fn path_stay() {
    for why in ["alone", "disarmed", "ARP only", "returned during scan"] {
        let a = MeshAP::prefer("", FIRST, &[FIRST, OTHER]);
        match why {
            "alone" => a.near(&[FIRST]),
            "disarmed" => a.write("mesh.disabled", ""),
            "ARP only" => a.remove("icmp"),
            _ => {}
        }
        if why != "ARP only" {
            a.remove("gw");
        }
        if why == "returned during scan" {
            a.until("scan", || a.has("asked"));
            a.write("s/gw", "");
        }
        a.seconds(90);
        assert!(a.at(FIRST) && a.count("reloads") == 1 && a.uplink_alone(), "{why}");
        if matches!(why, "ARP only" | "disarmed") {
            assert!(!a.has("asked"));
        }
        a.never();
    }
}

#[test]
fn path_held_cable() {
    let a = MeshAP::prefer("", FIRST, &[FIRST, OTHER]);
    a.link("lan1", true);
    a.seconds(110);
    a.write(&format!("s/dead.{FIRST}"), "");
    a.until("a path beside a held cable", || a.at(OTHER));
    a.seconds(80);
    assert!(a.uplink_alone() && a.count("reloads") == 1);
    a.write("s/cable", "");
    a.until("return to cable", || a.cable_alone());
    a.never();
}
