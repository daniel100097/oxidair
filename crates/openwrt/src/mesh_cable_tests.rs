// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

// The gateway goes down, the switch and the parent AP stay up: The cable and
// the wireless uplink lead to one network and must not both be in the bridge.
#[test]
fn gateway_down_no_loop() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
    a.seconds(40);
    assert!(!a.has("joins"), "{}", a.read("log"));
    a.remove("gw");
    a.until("a try over the mesh", || a.count("joins") == 1);
    a.until("the cable back and the uplink gone", || a.cable_alone());
    a.seconds(250); // 42 s to the first try, then 84, then 168
    let n = a.count("joins");
    assert!((2..=3).contains(&n), "{}", a.read("log"));
    a.write("s/gw", "");
    a.until("the cable alone again", || a.cable_alone());
    a.never();
}

// The gateway comes back while the cable is held out of the bridge and the
// uplink has not associated: The cable has to go back in.
#[test]
fn gateway_back_while_held() {
    let a = MeshAP::watching(&["gw", "icmp", "cable"]);
    a.remove("gw");
    a.until("the cable held", || a.uplink_alone());
    a.write("s/gw", "");
    a.until("the cable back in the bridge", || a.cable_alone());
    a.never();
}

// A cable to an empty VLAN: The uplink stays, the cable stays out.
#[test]
fn cable_elsewhere() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(300);
    let n = a.count("joins");
    assert!(n == 1 && a.uplink_alone(), "{}", a.read("log"));
    let n =
        a.read("log").matches("The cable stays out of the bridge while the wireless uplink is up").count();
    assert!(n == 1, "{}", a.read("log"));
    a.never();
}

// A gateway that answers ARP but no ping is there.
#[test]
fn gateway_arp_only() {
    let a = MeshAP::watching(&["gw", "cable", "parent"]);
    a.seconds(300);
    assert!(!a.has("joins"), "{}", a.read("log"));
    let n = a.count("asks");
    assert!((5..=12).contains(&n), "{}", a.read("log"));
}

// On a cable whose gateway answers a ping the helper is not started at all.
#[test]
fn cable_no_helper_runs() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
    a.seconds(300);
    let n = a.count("asks");
    assert!(n == 0 && !a.has("joins"), "{}", a.read("log"));
}

// A cable gets link while the AP is meshing, and the switch port forwards
// only some seconds later (spanning tree), with the daemon's helper and
// without it.
#[test]
fn cable_forwards_late() {
    for helper in [true, false] {
        for late in [4, 12, 33] {
            let a = MeshAP::watching(&["gw", "icmp", "parent"]);
            if !helper {
                a.write("mesh.conf", "MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW=\n");
            }
            a.link("lan1", false);
            a.until("the uplink", || a.uplink_alone());
            a.seconds(3);
            a.link("lan1", true);
            a.seconds(late);
            a.write("s/cable", "");
            let from = a.count("clock");
            a.until("the cable alone", || a.cable_alone());
            let n = a.count("clock") - from;
            assert!(n <= 6, "{}", a.read("log"));
            a.never();
        }
    }
}

// The watcher is stopped while it holds the cable out of the bridge: The
// cable has to go back in, and the uplink has to go, as nothing watches the
// two any more.
#[test]
fn stopped_while_held() {
    for parent in [false, true] {
        let mut state = vec!["gw", "icmp", "cable", "noecho"];
        if parent {
            state.push("parent");
        }
        let mut a = MeshAP::watching(&state);
        a.remove("gw");
        a.until("the cable held", || a.uplink_alone());
        a.stop();
        a.until("the cable back, its list and the uplink gone", || a.cable_alone() && !a.held_file());
        a.never();
    }
}

// Stopped with no cable plugged in: The uplink stays, as the AP needs it.
#[test]
fn stopped_without_cable() {
    let mut a = MeshAP::watching(&["gw", "parent"]);
    a.link("lan1", false);
    a.until("the uplink", || a.uplink_alone());
    a.stop();
    a.until("the port back in", || a.has("br.lan1") && !a.held_file());
    assert!(a.has("cfg") && a.has("br.mesh0"), "{}", a.read("log"));
}

// The port of the fast roaming relay is in the bridge and always has link. On
// an OnHub its probe came back in (exit 3), so the watcher took it for a cable
// that is the uplink and never joined. It is no cable.
#[test]
fn relay_port_is_no_cable() {
    let a = MeshAP::watching(&["gw", "parent"]);
    a.mkdir("net/uowft0");
    a.write("net/uowft0/carrier", "1\n");
    a.write("s/br.uowft0", "in\n");
    a.link("lan1", false);
    a.until("the uplink", || a.uplink_alone());
    assert!(a.has("br.uowft0"), "{}", a.read("log"));
}
