// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

// The config cannot be written, and the watcher ends (stopped, or killed and
// then "mesh.sh release"). Nothing watches after that, so the station stays
// down: Later a network reload puts the cable back.
#[test]
fn stopped_config_full() {
    for killed in [false, true] {
        let mut a = MeshAP::watching(&["cable", "parent", "noecho"]);
        a.until("the uplink", || a.uplink_alone());
        a.seconds(5);
        a.write("s/full", "");
        if killed {
            a.kill();
        } else {
            a.stop();
        }
        a.wait();
        if killed {
            a.release_wait();
        }
        assert!(!a.has("br.mesh0"), "{}", a.read("log"));
        a.reload();
        a.idle(200);
        a.never();
    }
}

// Two faults: The config cannot be written, and the cable that a network
// reload has put back does not leave the bridge. The pass that sees it sets
// the station down for good, also when a Wi-Fi reload sets it up again.
#[test]
fn config_full_port_stuck() {
    let a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.write("s/full", "");
    a.write("s/stuck", "");
    a.reload();
    a.seconds(3);
    let first = a.count("pair");
    a.seconds(200);
    let rest = a.count("pair") - first;
    assert!(first <= 2 && rest == 0, "{}", a.read("log"));
    for _ in 0..3 {
        let from = a.count("pair");
        a.run("wifi reload");
        a.seconds(20);
        let n = a.count("pair") - from;
        assert!(n <= 2, "{n} seconds side by side\n{}", a.read("log"));
    }
    // the port leaves again: The uplink is the one path, and goes up
    a.remove("stuck");
    a.until("the uplink alone", || a.uplink_alone());
}

// A bridge that filters VLANs, so nothing is held, and a config that cannot be
// written: Each Wi-Fi reload sets the station up next to the cable. The next
// pass sets it down, whenever the last try to remove it was.
#[test]
fn vlan_filtering_config_full() {
    for off in [false, true] {
        let a = MeshAP::watching(&["parent", "cable"]);
        a.link("lan1", false);
        a.write("s/vlans", "1\n");
        a.until("the uplink", || a.has("br.mesh0"));
        a.seconds(3);
        a.write("s/full", "");
        a.link("lan1", true);
        a.until("the station down", || !a.has("br.mesh0"));
        if off {
            a.unlink("mesh.conf");
        }
        a.seconds(5);
        for i in 0..6 {
            let from = a.count("pair");
            a.run("wifi reload");
            // at another point of the minute, and of a pass, each time
            a.seconds(23 + i);
            let n = a.count("pair") - from;
            assert!(n <= 2, "{}", a.read("log"));
        }
        a.remove("full");
        a.until("the cable alone", || a.cable_alone());
    }
}

// Killed, and a network reload puts the cable back before procd has started
// the watcher again. docs/internals.md names the result.
#[test]
fn reload_after_kill() {
    let mut a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.kill();
    a.wait();
    let from = a.count("pair");
    a.reload();
    a.idle(respawn());
    a.start();
    a.seconds(20);
    let n = a.count("pair") - from;
    assert!(n <= 2, "{}", a.read("log"));
}

// A new mesh.sh while the AP meshes without a cable: The old watcher puts the
// ports back and ends. A cable gets link before the new one starts.
#[test]
fn replaced_then_cable() {
    let mut a = MeshAP::watching(&["gw", "icmp", "parent", "cable"]);
    a.link("lan1", false);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.stop();
    a.wait();
    let from = a.count("pair");
    a.link("lan1", true);
    a.idle(respawn());
    a.start();
    a.until("the cable alone", || a.cable_alone());
    let n = a.count("pair") - from;
    assert!(n <= 2, "{}", a.read("log"));
}

// The reload of a join puts the held ports back, at once or when the station
// comes up.
#[test]
fn put_back_during_join() {
    for when in ["reload", "up"] {
        for wifi in ["", "6 2\n"] {
            let a = MeshAP::watching(&["gw", "icmp", "cable", "parent", "noecho"]);
            if !wifi.is_empty() {
                a.write("s/wifi", wifi);
            }
            a.write("s/readd", &format!("{when}\n"));
            a.remove("gw");
            a.until("a join", || a.has("joins"));
            a.until("the uplink alone", || a.uplink_alone());
            a.seconds(20);
            let n = a.count("pair");
            assert!(n <= 2 && (when != "reload" || wifi.is_empty() || n == 0), "{}", a.read("log"));
            a.write("s/gw", "");
            a.until("the cable alone", || a.cable_alone());
            a.seconds(12);
            let m = a.count("pair");
            assert!(m == n, "{}", a.read("log"));
        }
    }
}

// The config cannot be written and a port does not leave the bridge, but it has
// no link: There is no loop to prevent, and the uplink is the one path.
#[test]
fn config_full_stuck_port_without_link() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.link("lan1", false);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.write("s/full", "");
    a.write("s/stuck", "");
    a.reload();
    let mut up = 0;
    for _ in 0..100 {
        a.seconds(2);
        if a.has("br.mesh0") {
            up += 1;
        }
    }
    assert!(up >= 95, "{}", a.read("log"));
    // now it gets link: One pass, and the station is down
    let from = a.count("pair");
    a.link("lan1", true);
    a.seconds(100);
    let n = a.count("pair") - from;
    assert!(n <= 2, "{}", a.read("log"));
}

// A port with link in another bridge (br-wan) is no loop: It does not keep the
// station down when the config cannot be written. Neither one that was never in
// br-lan, nor a held one that somebody has moved and that cannot be taken back.
#[test]
fn config_full_other_bridge() {
    for port in ["wan", "lan1"] {
        let a = MeshAP::watching(&["gw", "icmp", "parent"]);
        a.until("the uplink", || a.uplink_alone());
        a.mkdir(&format!("net/{port}"));
        a.link(port, true);
        a.write("s/stuck", "");
        a.write(&format!("s/br.{port}"), "elsewhere\n");
        a.fail_command("uci", r###"[ -f $S/full ] && case "$*" in *delete*) echo x >> $S/tries;; esac"###);
        a.write("s/full", "");
        a.write("s/cable", "");
        a.until("a failed try", || a.has("tries"));
        a.seconds(3);
        assert!(a.has("br.mesh0"), "{}", a.read("log"));
    }
}

// The station cannot be set down. "mesh.sh release" gives up after a minute,
// says so once and leaves the cable out. No script runs after that, so a network
// reload then bridges both with no limit (docs/internals.md).
#[test]
fn release_station_stays() {
    let mut a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.kill();
    a.wait();
    a.fail_command("ip", r###"[ "$*" = "link set mesh0 down" ] && exit 1"###);
    a.fail_command("wifi", "exit 0");
    a.release_wait();
    a.idle(100);
    assert!(!a.has("br.lan1") && a.held_file(), "{}", a.read("log"));
    let n = a.read("log").matches("is not down yet").count();
    assert!(n == 1, "{}", a.read("log"));
    a.never();
}

// Stopped next to a cable that leads elsewhere, with a config that cannot be
// written, the station is down. The next start sets it up at once, with the
// cable out, also when a network reload has put the cable back meanwhile.
#[test]
fn start_restores_station() {
    for reload in [false, true] {
        let mut a = MeshAP::watching(&["gw", "icmp", "parent"]);
        a.until("the uplink", || a.uplink_alone());
        a.seconds(5);
        a.write("s/full", "");
        a.stop();
        a.wait();
        assert!(!a.has("br.mesh0"), "{}", a.read("log"));
        // the stand-in names a station only while it is up, netifd any
        a.fail_command(
            "jsonfilter",
            r###"case "$*" in *bridge-members*|*pending*) ;; *) echo mesh0; exit 0;; esac"###,
        );
        if reload {
            a.reload();
        }
        let from = a.count("clock");
        a.start();
        a.until("the uplink alone", || a.uplink_alone());
        let n = a.count("clock") - from;
        assert!(n <= 5, "{}", a.read("log"));
        a.seconds(100);
        a.never();
    }
}

// A network reload comes between the hold of a pass and a try to remove the
// uplink that fails: The station stays down for a while, and comes back.
#[test]
fn reload_before_failed_drop() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.fail_command(
        "uci",
        r###"[ ! -f $S/hit ] && case "$*" in *delete*) echo x > $S/hit; echo in > $S/br.lan1;; esac"###,
    );
    a.write("s/full", "");
    a.write("s/cable", "");
    a.until("the reload", || a.has("hit"));
    let from = a.count("clock");
    a.until("the uplink alone", || a.uplink_alone());
    let n = a.count("clock") - from;
    assert!(n <= 130, "{}", a.read("log"));
    a.never();
}

// A bridge that filters VLANs, and a cable gets link while the join is being
// set up. The station comes up at the end of it, and is there until the reload
// that removes it is done.
#[test]
fn vlan_filtering_cable_during_join() {
    let a = MeshAP::watching(&["gw", "icmp", "parent", "cable"]);
    a.link("lan1", false);
    a.write("s/vlans", "1\n");
    a.write("s/wifi", "6 4\n");
    a.until("a join", || a.has("joins"));
    a.seconds(2);
    a.link("lan1", true);
    a.seconds(30);
    assert!(a.cable_alone(), "{}", a.read("log"));
    let n = a.count("pair");
    assert!(n <= 6, "{}", a.read("log"));
}

// A list left from before br-lan filtered VLANs, the uplink in the config with
// its station down, and the cable in the bridge: The start must not set the
// station up, as nothing is held on such a bridge.
#[test]
fn start_vlan_filtering_stale_list() {
    for full in [false, true] {
        let mut a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
        a.seconds(2);
        a.kill();
        a.wait();
        a.write("s/vlans", "1\n");
        a.write("s/cfg", "");
        if full {
            a.write("s/full", "");
        }
        a.write("run/mesh.held", "lan1\n");
        a.fail_command("jsonfilter", r###"case "$*" in *bridge-members*|*pending*) ;; *) [ -f $S/cfg ] && echo mesh0; exit 0;; esac"###);
        a.start();
        a.seconds(100);
        a.never();
    }
}

// Meshing is switched off for a while and on again: The watcher joins then.
#[test]
fn switched_off_and_on() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.link("lan1", false);
    let conf = fs::read_to_string(a.path("mesh.conf")).unwrap();
    a.unlink("mesh.conf");
    a.seconds(30);
    a.write("mesh.conf", &conf);
    let from = a.count("clock");
    a.until("a join", || a.has("joins"));
    let n = a.count("clock") - from;
    assert!(n <= 30, "{}", a.read("log"));
}
