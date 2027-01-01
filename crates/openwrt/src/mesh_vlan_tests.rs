// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

// The cable is pulled and comes back. The VLAN follows the LAN both ways.
#[test]
fn vlan() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent", "vlan20"]);
    a.seconds(5);
    assert!(!a.has("guard") && a.vlan_wired(), "{}", a.read("log"));
    for _ in 0..2 {
        a.link("lan1", false);
        a.until("the VLAN over the mesh", || a.vlan_meshed());
        let g = format!(" {} ", a.read("guard"));
        assert!(g.contains(" lan1 ") && g.contains(" lan1.20 "), "{}", a.read("log"));
        a.seconds(10);
        a.link("lan1", true);
        a.until("the VLAN on the cable", || a.vlan_wired());
    }
    a.never();
    a.no_vlan_loop(0);
}

#[test]
fn guard_recheck() {
    let a = MeshAP::watching(&["gw", "icmp", "parent", "vlan20"]);
    a.link("lan1", false);
    a.until("the VLAN over the mesh", || a.vlan_meshed());
    let ports = a.read("guard");
    a.remove("guard");
    a.write("run/mesh.recheck", "");
    a.until("the same guard again", || !ports.is_empty() && a.read("guard") == ports);
    assert!(a.vlan_meshed(), "{}", a.read("log"));
}

// A Wi-Fi reload makes the station again, without its VLANs.
#[test]
fn vlan_wifi_reload() {
    let a = MeshAP::watching(&["gw", "icmp", "parent", "vlan20"]);
    a.link("lan1", false);
    a.until("the VLAN over the mesh", || a.vlan_meshed());
    a.run("wifi reload");
    a.seconds(4);
    assert!(a.vlan_meshed(), "{}", a.read("log"));
    a.no_vlan_loop(0);
}

// A network reload puts the cable's ports back, with a watcher and without one.
// For that time the kernel guard is what prevents the loop.
#[test]
fn vlan_network_reload() {
    for killed in [false, true] {
        let mut a = MeshAP::watching(&["gw", "icmp", "parent", "noecho", "vlan20"]);
        a.until("the VLAN over the mesh", || a.vlan_meshed());
        a.seconds(3);
        if killed {
            a.kill();
            a.wait();
        }
        a.write("s/cable", "");
        a.remove("gw");
        a.reload();
        if killed {
            a.idle(30);
            let n = a.count("vpair");
            assert!(n >= 25, "{}", a.read("log"));
            a.start();
        }
        let from = a.count("vpair");
        a.seconds(5);
        let n = a.count("vpair") - from;
        assert!(n <= 2, "{}", a.read("log"));
        a.guarded();
    }
}

// Without the kernel guard nothing would keep the VLANs apart when the watcher
// dies. They stay off the mesh then, and the LAN goes over it as before.
#[test]
fn vlan_no_guard() {
    let a = MeshAP::watching(&["gw", "icmp", "parent", "cable", "vlan20", "nonft"]);
    a.link("lan1", false);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(20);
    assert!(!a.has("br.uowm20"), "{}", a.read("log"));
    let n = a.read("log").matches("No VLAN is carried").count();
    assert!(n == 1, "{}", a.read("log"));
    a.link("lan1", true);
    a.until("the VLAN on the cable", || a.vlan_wired());
    a.never();
    a.no_vlan_loop(0);
}

// The cable's port does not leave the bridge of the VLAN: That VLAN is not
// carried. One that was carried before goes out again.
#[test]
fn vlan_port_stuck() {
    for late in [false, true] {
        let a = MeshAP::watching(&["gw", "icmp", "parent", "noecho", "vlan20"]);
        if late {
            a.until("the VLAN over the mesh", || a.vlan_meshed());
        }
        a.write("s/stuck", "lan1.20\n");
        if late {
            a.write("s/br.lan1.20", "br-uow20\n");
        }
        a.until("the uplink", || a.uplink_alone());
        a.seconds(4);
        assert!(!a.has("br.uowm20") && a.uplink_alone(), "{}", a.read("log"));
        a.remove("stuck");
        a.until("the VLAN over the mesh", || a.vlan_meshed());
        a.never();
        a.no_vlan_loop(2);
    }
}

// The radio does not start again after the uplink was removed, and netifd tries for
// ever. The cable is used after 30 s all the same. The kernel then blocks the
// station, so one that comes up late is no loop.
#[test]
fn radio_never_settles() {
    for killed in [false, true] {
        let mut a = MeshAP::watching(&["gw", "icmp", "cable", "parent", "vlan20"]);
        a.fail_command(
            "jsonfilter",
            r###"case "$*" in *pending*) [ -f $S/broken ] && { echo true; exit 0; };; esac"###,
        );
        a.link("lan1", false);
        a.until("the VLAN over the mesh", || a.vlan_meshed());
        a.seconds(3);
        a.write("s/broken", "");
        a.link("lan1", true);
        a.until("the uplink gone", || !a.has("cfg"));
        let from = a.count("clock");
        a.until("the cable in use", || a.cable_alone() && a.has("br.lan1.20"));
        let n = a.count("clock") - from;
        assert!((25..=40).contains(&n), "{}", a.read("log"));
        a.never();
        a.no_vlan_loop(0);
        for _ in 0..2 {
            a.write("s/br.mesh0", "in\n");
            a.until("the late station down", || !a.has("br.mesh0"));
            if killed {
                a.kill();
                a.wait();
                a.start();
            }
        }
        a.reload();
        a.seconds(70);
        assert!(
            a.has("br.lan1") && a.has("br.lan1.20") && a.read("guard").contains("mesh0"),
            "{}",
            a.read("log")
        );
        let n = a.read("log").matches("The cable is in use again").count();
        assert!(n == 1, "{}", a.read("log"));
        a.remove("broken");
        a.until("all as before", || a.vlan_wired());
        a.guarded();
        // and it can join again
        a.remove("gw");
        a.until("a join", || a.has("br.uowm20") && !a.has("br.lan1.20"));
        a.guarded();
    }
}

// The controller adds a VLAN while the AP meshes, and takes it away again.
#[test]
fn vlan_added_and_removed() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.link("lan1", false);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(3);
    for d in ["net/lan1.20", "net/br-uow20/bridge"] {
        a.mkdir(d);
    }
    a.write("s/members.br-uow20", "lan1.20\n");
    a.write("s/br.lan1.20", "br-uow20\n");
    a.until("the VLAN over the mesh", || a.vlan_meshed());
    let g = format!(" {} ", a.read("guard"));
    assert!(g.contains(" lan1.20 "), "{}", a.read("log"));
    fs::remove_dir_all(a.path("net/br-uow20")).unwrap();
    a.until("its device gone", || !a.exists("net/uowm20"));
    a.never();
    a.guarded();
}

// Stopped, or killed and then "mesh.sh release". Without a cable the uplink
// stays, and nothing watches a cable that is plugged in later: The guard stays.
// Next to a cable the uplink goes, and all is on the cable again.
#[test]
fn vlan_stopped() {
    for link in [false, true] {
        for killed in [false, true] {
            let mut a = MeshAP::watching(&["gw", "icmp", "parent", "noecho", "vlan20"]);
            a.link("lan1", link);
            a.until("the VLAN over the mesh", || a.vlan_meshed());
            a.seconds(3);
            if killed {
                a.kill();
            } else {
                a.stop();
            }
            a.wait();
            if killed {
                a.release_wait();
            }
            if link {
                assert!(a.vlan_wired(), "{}", a.read("log"));
                a.no_vlan_loop(0);
                continue;
            }
            assert!(a.has("br.mesh0") && a.has("br.uowm20") && a.has("guard"), "{}", a.read("log"));
            a.write("s/cable", "");
            a.link("lan1", true);
            a.idle(60);
            assert!(a.count("vpair") >= 50, "{}", a.read("log"));
            a.guarded();
            a.start();
            a.until("the VLAN on the cable", || a.vlan_wired());
        }
    }
}

// Meshing is switched off on the AP: The daemon removes the uplink, and
// "mesh.sh release" puts all back, also when only the guard is left.
#[test]
fn vlan_switched_off() {
    for vlans in [false, true] {
        let mut a = MeshAP::watching(&["gw", "icmp", "parent", "cable", "vlan20"]);
        a.link("lan1", false);
        if vlans {
            a.write("s/vlans", "1\n");
        }
        a.until("the uplink", || a.has("br.mesh0") && a.has("br.uowm20") && a.has("guard"));
        a.kill();
        a.wait();
        a.run("uci delete wireless.unifi_mesh; wifi reload");
        a.link("lan1", true);
        a.release_wait();
        assert!(a.vlan_wired(), "{}", a.read("log"));
    }
}

// On a br-lan that filters VLANs its own ports are not held, and the bridge of
// the VLAN is on br-lan.20. The guard alone keeps a cable apart until the uplink
// is gone, also when it gets link while the watcher is dead.
#[test]
fn vlan_filtering_bridge() {
    for killed in [false, true] {
        let mut a = MeshAP::new(MESH_SCRIPT, &["gw", "icmp", "parent", "cable", "vlan20"]);
        a.link("lan1", false);
        a.write("s/vlans", "1\n");
        fs::rename(a.path("net/lan1.20"), a.path("net/br-lan.20")).unwrap();
        a.write("s/members.br-uow20", "br-lan.20\n");
        a.remove("br.lan1.20");
        a.write("s/br.br-lan.20", "br-uow20\n");
        a.start();
        a.until("the VLAN over the mesh", || a.has("br.mesh0") && a.has("br.uowm20"));
        assert!(a.has("br.lan1") && a.has("br.br-lan.20"), "{}", a.read("log"));
        a.seconds(3);
        if killed {
            a.kill();
            a.wait();
        }
        a.link("lan1", true);
        if killed {
            a.idle(10);
            a.start();
        }
        a.until("the cable alone", || a.cable_alone() && !a.has("guard"));
        assert!(!a.has("br.uowm20") && a.has("br.br-lan.20"), "{}", a.read("log"));
        a.guarded();
    }
}

// A cable moved to a different bridge must work there.
#[test]
fn guard_rules() {
    let rules = MESH_SCRIPT.split_once("<<NFT\n").unwrap().1.split_once("\nNFT\n").unwrap().0;
    let mut count = 0;
    for line in rules.lines().filter(|l| l.ends_with(" drop")) {
        assert!(
            [r#"ibrname "br-lan""#, r#"ibrname "br-uow*""#, r#"obrname "br-lan""#, r#"obrname "br-uow*""#]
                .iter()
                .any(|name| line.contains(name)),
            "rule for any bridge: {line}"
        );
        count += 1;
    }
    assert_eq!(count, 4);
    assert!(MESH_SCRIPT.contains("*[!A-Za-z0-9._-]*) return 1"));
}
