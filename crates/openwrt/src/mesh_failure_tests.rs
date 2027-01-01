// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

// The switch and parent stay up. The probe cannot open its socket once
// the station joins. The cable still leads to the parent's LAN.
#[test]
fn probe_error() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
    a.fail_command("helper", r###"if [ -f "$S/cfg" ]; then touch "$S/error"; exit 2; fi"###);
    a.remove("gw");
    a.until("probe error", || a.has("error"));
    let from = a.count("clock");
    a.until("the cable alone", || a.cable_alone());
    let n = a.count("clock") - from;
    assert!(n <= 12, "{}", a.read("log"));
    a.never();
}

#[test]
fn detach_error() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
    a.fail_command("ip", r###"if [ "$*" = "link set lan1 nomaster" ]; then touch "$S/error"; exit 1; fi"###);
    a.remove("gw");
    a.until("failed detach", || a.has("error"));
    a.seconds(6);
    assert!(!a.has("joins"), "{}", a.read("log"));
    a.never();
}

#[test]
fn restore_error() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
    a.fail_command(
        "ip",
        r###"if [ "$*" = "link set lan1 master br-lan" ] && [ ! -f "$S/error" ]; then
	touch "$S/error"
	exit 1
fi"###,
    );
    a.remove("gw");
    a.until("first restore failed", || a.has("error"));
    a.write("s/gw", "");
    a.seconds(20);
    assert!(a.has("br.lan1") || a.has("cfg"), "{}", a.read("log"));
}

// The daemon runs elsewhere. The cable comes back to the same LAN as
// the parent. The gateway answers ARP but filters ping.
#[test]
fn cable_back_no_helper() {
    let a = MeshAP::watching(&["gw", "parent"]);
    a.link("lan1", false);
    a.write("mesh.conf", "MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW=\n");
    a.until("wireless uplink", || a.has("br.mesh0"));
    a.seconds(3);
    a.write("s/cable", "");
    a.link("lan1", true);
    a.seconds(20);
    assert!(a.cable_alone(), "{}", a.read("log"));
    a.never();
}

// A probe that never works, with a silent gateway: No uplink is tried, as
// it could not be kept, and the log says so once.
#[test]
fn probe_never_works() {
    let a = MeshAP::watching(&["parent"]);
    a.fail_command("helper", "exit 2");
    a.until("the log line", || a.read("log").contains("no wireless uplink"));
    a.seconds(100);
    let n = a.read("log").matches("no wireless uplink").count();
    assert!(!a.has("joins") && n == 1, "{}", a.read("log"));
}

// One network, the gateway is down, and the network swallows the probe. The
// watcher cannot see that the two lead to one network. The cable stays out
// while the uplink is up. The uplink does not reach the gateway either, so
// each try ends after a minute.
#[test]
fn probe_never_returns() {
    let a = MeshAP::watching(&["cable", "parent", "noecho"]);
    for attempt in 1..=2 {
        a.until("the uplink", || a.count("joins") == attempt && a.uplink_alone());
        let from = a.count("clock");
        a.until("the cable alone", || a.cable_alone());
        let n = a.count("clock") - from;
        assert!((55..=80).contains(&n), "{}", a.read("log"));
    }
    a.write("s/gw", "");
    a.seconds(20);
    assert!(a.cable_alone(), "{}", a.read("log"));
    a.never();
}

// The cable's gateway is back, but the probe never sees it (a tagged VLAN, a
// switch that drops the request). With a mesh that leads to the gateway the
// AP stays there. With one that does not, it goes back to the cable.
#[test]
fn probe_sees_nothing() {
    for mesh in [true, false] {
        let a = MeshAP::watching(&["gw", "icmp", "cable", "parent", "noecho"]);
        if !mesh {
            a.write("s/nomesh", "");
        }
        a.fail_command("helper", "exit 1");
        a.remove("gw");
        a.until("the uplink", || a.uplink_alone());
        a.write("s/gw", "");
        if mesh {
            a.seconds(200);
            assert!(a.uplink_alone() && a.count("joins") == 1, "{}", a.read("log"));
        } else {
            let from = a.count("clock");
            a.until("the cable alone", || a.cable_alone());
            let n = a.count("clock") - from;
            assert!(n <= 80, "{}", a.read("log"));
            a.seconds(100);
            assert!(a.count("joins") == 1, "{}", a.read("log"));
        }
        a.never();
    }
}

// The cable has had link for long and led nowhere. Then it leads to the
// network of the mesh.
#[test]
fn cable_leads_to_lan_later() {
    for gw in [true, false] {
        let a = MeshAP::watching(&["parent", "gw"]);
        a.until("the uplink", || a.uplink_alone());
        a.seconds(120);
        if !gw {
            a.remove("gw");
        }
        a.write("s/cable", "");
        let from = a.count("clock");
        a.until("the cable alone", || a.cable_alone());
        let n = a.count("clock") - from;
        assert!(n <= 18, "{}", a.read("log"));
        a.never();
    }
}

// The cable gets link while the uplink is configured and does not
// associate. Then a parent comes into range.
#[test]
fn cable_before_association() {
    for d in [3, 20, 45] {
        let a = MeshAP::watching(&["cable", "noecho"]);
        a.link("lan1", false);
        a.until("the uplink configured", || a.uplink_alone());
        a.link("lan1", true);
        a.seconds(d);
        a.write("s/parent", "");
        a.seconds(30);
        a.never();
    }
}

// The watcher starts next to a station that is still there, with the cable
// left out by the one before it. The gateway is down.
#[test]
fn start_next_to_station() {
    let a = MeshAP::watching(&["held", "cfg", "br.mesh0", "cable", "parent"]);
    a.until("the cable alone", || a.cable_alone() && !a.held_file());
    a.never();
    let a = MeshAP::watching(&["gw", "held", "cfg", "br.mesh0", "parent"]);
    a.seconds(100);
    assert!(a.uplink_alone(), "{}", a.read("log"));
    a.never();
    let a = MeshAP::watching(&["gw", "held", "cable"]);
    a.until("the cable back", || a.cable_alone() && !a.held_file());
}

// A second cable gets link while the uplink is up: It is out already.
#[test]
fn second_cable() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.mkdir("net/lan2");
    a.link("lan2", false);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(100);
    a.write("s/cable2", "");
    a.link("lan2", true);
    let from = a.count("clock");
    a.until("the uplink gone, the cables back", || a.cable_alone() && a.has("br.lan2"));
    let n = a.count("clock") - from;
    assert!(n <= 7, "{}", a.read("log"));
    a.never();
}

// A network reload puts a held cable back into the bridge. The next pass
// takes it out: 2 s at most (the question in progress, and the pause). A
// port that does not leave then costs the uplink.
#[test]
fn held_port_put_back() {
    let a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(20);
    a.write("s/br.lan1", "in\n");
    a.until("the cable out again", || a.uplink_alone());
    let n = a.count("loops");
    assert!(n <= 2, "{}", a.read("log"));
    a.fail_command("ip", r###"[ "$*" = "link set lan1 nomaster" ] && exit 1"###);
    let n = a.count("loops");
    a.write("s/br.lan1", "in\n");
    a.until("the uplink gone", || a.cable_alone());
    let n = a.count("loops") - n;
    assert!(n <= 2 && a.count("joins") == 1, "{}", a.read("log"));
}

// The daemon removes the uplink from the config. The station stays up until
// the Wi-Fi has reloaded, whether the status still names it or not, and until
// then the cable stays out.
#[test]
fn station_outlives_config() {
    for named in [true, false] {
        let a = MeshAP::watching(&["cable", "parent", "noecho"]);
        if named {
            a.fail_command(
                "jsonfilter",
                r###"case "$*" in *bridge-members*) ;; *) [ -f $S/br.mesh0 ] && echo mesh0; exit 0;; esac"###,
            );
        }
        a.until("the uplink", || a.uplink_alone());
        a.seconds(5);
        a.remove("cfg");
        a.seconds(8);
        assert!(!a.has("br.lan1"), "{}", a.read("log"));
        a.remove("br.mesh0");
        a.until("the cable back", || a.cable_alone());
        a.never();
    }
}

// A network reload puts the cable back while the watcher, or "mesh.sh
// release" after it was killed, waits for the station to go.
#[test]
fn put_back_while_waiting() {
    for killed in [false, true] {
        let mut a = MeshAP::watching(&["cable", "parent", "noecho"]);
        a.until("the uplink", || a.uplink_alone());
        a.seconds(5);
        if killed {
            a.kill();
            a.wait();
        }
        a.remove("cfg");
        if killed {
            a.release();
        }
        a.seconds(4);
        a.write("s/br.lan1", "in\n");
        a.seconds(4);
        let n = a.count("loops");
        assert!(n <= 1 && !a.has("br.lan1"), "{}", a.read("log"));
        a.remove("br.mesh0");
        a.until("the cable back", || a.cable_alone());
    }
}

// The same with meshing switched off, and with the watcher stopped.
#[test]
fn switched_off() {
    for stop in [false, true] {
        let mut a = MeshAP::watching(&["cable", "parent", "noecho"]);
        a.until("the uplink", || a.uplink_alone());
        a.seconds(5);
        // the station goes down a little after the config
        a.fail_command("ip", r###"[ "$*" = "link set mesh0 down" ] && exit 0"###);
        a.fail_command("wifi", r###"exit 0"###);
        if stop {
            a.stop();
        } else {
            a.unlink("mesh.conf");
        }
        a.until("the uplink out of the config", || !a.has("cfg"));
        a.seconds(2);
        assert!(!a.has("br.lan1"), "{}", a.read("log"));
        a.remove("br.mesh0");
        a.until("the cable back", || a.cable_alone());
        a.never();
    }
}

// Stopped, and the cable does not go back in at once: It is tried again.
#[test]
fn stopped_restore_error() {
    let mut a = MeshAP::watching(&["cable"]);
    a.until("the cable held", || a.uplink_alone());
    a.fail_command(
        "ip",
        r###"if [ "$*" = "link set lan1 master br-lan" ] && [ ! -f "$S/error" ]; then
	touch "$S/error"
	exit 1
fi"###,
    );
    a.stop();
    a.until("the cable back", || a.has("error") && a.cable_alone() && !a.held_file());
}

// A held port that is gone from the AP does not stay in the list for good.
#[test]
fn held_port_gone() {
    let a = MeshAP::watching(&[]);
    a.until("the cable held", || a.uplink_alone());
    a.fail_command("ip", r###"case "$*" in *lan1*) exit 1;; esac"###);
    fs::remove_dir_all(a.path("net/lan1")).unwrap();
    a.until("the list gone", || !a.held_file());
}

// Nor is one that somebody else has put in another bridge. It stays there,
// also while netifd still lists it as a port of br-lan.
#[test]
fn held_port_moved() {
    let a = MeshAP::watching(&[]);
    a.until("the cable held", || a.uplink_alone());
    a.fail_command("ip", r###"case "$*" in "link set lan1 "*) echo "$*" >> $S/taken;; esac"###);
    a.write("s/br.lan1", "elsewhere\n");
    a.until("the list gone", || !a.held_file());
    a.seconds(8);
    a.unlink("mesh.conf");
    a.until("the uplink gone", || !a.has("cfg") && !a.has("br.mesh0"));
    a.seconds(8);
    let got = a.read("br.lan1");
    assert!(got == "elsewhere\n" && !a.has("taken"), "{}", a.read("log"));
}

// One of two held ports is moved to another bridge: It stays there, and the one
// that the same network reload puts back into br-lan is taken out again.
#[test]
fn one_of_two_moved() {
    let mut a = MeshAP::new(MESH_SCRIPT, &["gw", "icmp", "parent", "noecho"]);
    a.mkdir("net/lan2");
    a.write("net/lan2/carrier", "1\n");
    a.write("s/br.lan2", "in\n");
    a.start();
    a.until("both held", || a.has("br.mesh0") && !a.has("br.lan1") && !a.has("br.lan2"));
    a.write("s/br.lan2", "in\n");
    a.write("s/br.lan1", "elsewhere\n");
    a.until("lan2 held again", || !a.has("br.lan2"));
    a.seconds(5);
    let got = a.read("br.lan1");
    assert!(got == "elsewhere\n" && a.has("br.mesh0"), "{}", a.read("log"));
}

// lan and the held port move to one other bridge: The port next to the station
// is taken out, also when netifd says nothing any more, and by a new watcher
// that does not know the station yet.
#[test]
fn moved_next_to_station() {
    for how in ["known", "silent", "new watcher"] {
        let mut a = MeshAP::watching(&["gw", "icmp", "parent", "noecho"]);
        a.write("s/br.phy0-ap0", "in\n");
        a.until("the uplink", || a.uplink_alone());
        a.seconds(5);
        if how == "new watcher" {
            a.kill_group();
            a.wait();
        }
        if how == "silent" {
            a.write("s/noubus", "");
        }
        a.write("s/lan", "br-other\n");
        a.write("s/br.mesh0", "elsewhere\n");
        a.write("s/br.lan1", "elsewhere\n");
        if how == "new watcher" {
            a.start();
        }
        a.until("the port out", || !a.has("br.lan1"));
        a.seconds(10);
        let n = a.count("pair");
        assert!(n <= 2 && !a.has("br.lan1") && a.has("br.mesh0"), "{}", a.read("log"));
    }
}

// The same for "mesh.sh release", while the station takes 8 s to go.
#[test]
fn release_next_to_station() {
    let mut a = MeshAP::new(MESH_SCRIPT, &["gw", "icmp", "parent", "noecho"]);
    a.write("s/wifi", "1 8\n");
    a.start();
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.kill_group();
    a.wait();
    a.remove("cfg");
    a.write("s/setup", "8 0 0 0\n");
    a.write("s/lan", "br-other\n");
    a.write("s/br.mesh0", "elsewhere\n");
    a.write("s/br.lan1", "elsewhere\n");
    a.release();
    a.until("the uplink gone", || !a.has("br.mesh0"));
    let n = a.count("pair");
    assert!(n <= 2, "{}", a.read("log"));
}

// The master of a port cannot be read, of every one or only of the cable: The
// port is held and put back as one of br-lan.
#[test]
fn master_unreadable() {
    for which in ["every", "lan1"] {
        let a = MeshAP::watching(&["gw", "icmp", "parent", "noecho"]);
        if which == "every" {
            a.write("s/unread", "");
        } else {
            a.fail_command("readlink", r###"case "$1" in */br.lan1) exit 1;; esac"###);
        }
        a.until("the uplink", || a.uplink_alone());
        a.seconds(5);
        a.reload();
        a.until("the cable out again", || a.uplink_alone());
        let n = a.count("pair");
        assert!(n <= 2 && a.held_file(), "{}", a.read("log"));
        a.write("s/cable", "");
        a.until("the cable alone", || a.cable_alone() && !a.held_file());
    }
}

// A bridge that filters VLANs: Its ports would lose them on the way out and
// in. Nothing is held, and a cable's link removes the uplink.
#[test]
fn vlan_filtering() {
    let a = MeshAP::watching(&["parent"]);
    a.write("s/vlans", "1\n");
    a.fail_command("ip", r###"case "$*" in *"lan1 nomaster") echo x >> $S/taken;; esac"###);
    a.seconds(100);
    assert!(!a.has("joins"), "{}", a.read("log"));
    a.link("lan1", false);
    a.until("the uplink", || a.has("br.mesh0"));
    a.seconds(3);
    a.write("s/cable", "");
    a.link("lan1", true);
    a.until("the cable alone", || a.cable_alone());
    let n = a.count("loops");
    assert!(n <= 1 && !a.has("taken"), "{}", a.read("log"));
}

// The log names the time the gateway was silent.
#[test]
fn join_log_time() {
    let a = MeshAP::watching(&["gw", "icmp", "cable"]);
    a.seconds(10);
    let from = a.count("clock");
    a.remove("gw");
    a.until("a try over the mesh", || a.read("log").contains("joining"));
    let took = a.count("clock") - from;
    assert!(
        a.read("log").contains("6 times in a row (about 42 s)") && (36..=48).contains(&took),
        "{}",
        a.read("log")
    );
}

// The router is down for long, the cable is good. Without a parent in range
// each try takes the cable out for a minute, and the tries get rarer. With
// one, the probe comes back and ends the try.
#[test]
fn router_outage() {
    for (state, out600, out1200) in [
        (&["cable"][..], 200, 270),
        (&["cable", "parent"][..], 25, 35),
        (&["cable", "parent", "noecho"][..], 240, 320),
    ] {
        let a = MeshAP::watching(state);
        a.seconds(600);
        let n600 = a.count("out");
        a.seconds(600);
        let n1200 = a.count("out");
        assert!(n600 <= out600 && n1200 <= out1200, "{}", a.read("log"));
        a.never();
    }
}

// No parent in range for long, so the uplink is given minutes to associate.
// A cable that gets link then is not kept out for that long.
#[test]
fn cable_after_long_wait() {
    let a = MeshAP::watching(&[]);
    a.link("lan1", false);
    a.until("the fourth try", || a.count("joins") == 4);
    a.link("lan1", true);
    let from = a.count("clock");
    a.until("the cable back", || a.cable_alone());
    let n = a.count("clock") - from;
    assert!(n <= 65, "{}", a.read("log"));
}

// An uplink that lasts ends the row of failed tries: The next silent gateway
// is not waited for longer and longer.
#[test]
fn lasting_uplink_resets_tries() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    for attempt in 1..=3 {
        let from = a.count("clock");
        a.until("the uplink", || a.count("joins") == attempt && a.uplink_alone());
        let n = a.count("clock") - from;
        assert!(n <= 100, "{}", a.read("log"));
        a.seconds(120);
        a.remove("parent");
        a.until("the uplink given up", || a.cable_alone());
        a.write("s/parent", "");
    }
}

// The join is undone while its own Wi-Fi reload still runs: The status names
// no station yet, and one comes up a little later. The ports must wait.
#[test]
fn join_undone_during_setup() {
    for stop in [false, true] {
        for d in [0, 1, 2, 3, 5, 7] {
            let mut a = MeshAP::watching(&["gw", "icmp", "cable", "parent", "noecho"]);
            a.write("s/wifi", "6 2\n");
            a.remove("gw");
            a.until("a join", || a.has("joins"));
            a.seconds(d);
            if stop {
                a.stop();
            } else {
                a.write("s/gw", "");
            }
            a.until("the cable alone", || a.cable_alone());
            if !stop {
                a.seconds(12);
            }
            a.never();
            assert!(a.cable_alone(), "{}", a.read("log"));
        }
    }
}

// Between two reloads the status looks settled for a moment.
#[test]
fn settled_for_a_moment() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent", "noecho"]);
    a.write("s/wifi", "6 2\n");
    a.fail_command("jsonfilter", r###"case "$*" in *pending*) [ ! -f $S/cfg ] && [ ! -f $S/blip ] && { echo x > $S/blip; echo false; exit 0; };; esac"###);
    a.remove("gw");
    a.until("a join", || a.has("joins"));
    a.seconds(1);
    a.write("s/gw", "");
    a.until("the cable alone", || a.cable_alone());
    a.seconds(12);
    assert!(a.has("blip"), "{}", a.read("log"));
    a.never();
}

// Out of the config, but the status still names the station. It has lost its
// parent and may associate again.
#[test]
fn station_named_not_associated() {
    let a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.fail_command("jsonfilter", r###"case "$*" in *bridge-members*|*pending*) ;; *) [ -f $S/br.mesh0 ] && echo mesh0; exit 0;; esac"###);
    a.fail_command("wifi", "exit 0");
    a.remove("parent");
    a.remove("cfg");
    a.seconds(10);
    a.write("s/parent", "");
    a.seconds(3);
    a.never();
    a.remove("br.mesh0");
    a.until("the cable alone", || a.cable_alone());
}

// The other ways back to the cable, with a Wi-Fi reload that takes time.
#[test]
fn slow_reload() {
    for state in [&["cable", "parent"][..], &["cable"][..], &["cable", "parent", "noecho"][..]] {
        let a = MeshAP::watching(state);
        a.write("s/wifi", "6 4\n");
        for attempt in 1..=2 {
            a.until("a join", || a.count("joins") == attempt);
            a.until("the cable alone", || a.cable_alone());
        }
        a.seconds(12);
        a.never();
    }
}

// A reload that got lost is asked for again, and the log says why the cable
// is still out.
#[test]
fn reload_lost() {
    let a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("the uplink", || a.uplink_alone());
    a.write("s/wifi", "6 2\n");
    a.fail_command("ip", r###"[ "$*" = "link set mesh0 down" ] && exit 0"###);
    a.fail_command("wifi", r###"[ "$1" != done ] && [ ! -f $S/lost ] && { echo x > $S/lost; exit 0; }"###);
    a.write("s/gw", "");
    a.until("the lost reload", || a.has("lost"));
    a.until("the cable alone", || a.cable_alone());
    assert!(a.read("log").contains("is not down yet"), "{}", a.read("log"));
    a.never();
}

// netifd does not answer when the watcher starts next to an uplink and a
// cable in the bridge: The bridge itself names the ports.
#[test]
fn status_silent_at_start() {
    let a = MeshAP::watching(&["noubus", "cfg", "br.mesh0", "cable", "parent"]);
    a.seconds(30);
    a.never();
    a.remove("noubus");
    a.until("the cable alone", || a.cable_alone());
    a.never();
}

// Neither netifd nor the bridge names a port: No join, as nothing is held.
#[test]
fn bridge_unknown() {
    let a = MeshAP::watching(&["parent", "noubus"]);
    a.fail_command("brif", "exit 0");
    a.seconds(60);
    assert!(!a.has("joins"), "{}", a.read("log"));
}

// Two ports, and the first does not leave the bridge.
#[test]
fn detach_error_first_of_two() {
    let a = MeshAP::watching(&["gw", "icmp", "cable", "parent"]);
    a.mkdir("net/lan2");
    a.link("lan2", false);
    a.write("s/br.lan2", "in\n");
    a.fail_command(
        "ip",
        r###"if [ "$*" = "link set lan1 nomaster" ]; then echo x >> $S/error; exit 1; fi"###,
    );
    a.remove("gw");
    a.until("failed detach", || a.has("error"));
    a.seconds(10);
    assert!(!a.has("joins") && a.has("br.lan2"), "{}", a.read("log"));
    a.never();
}

// Stopped while netifd does not answer: The station it had last is set down,
// and the ports wait, in the list, until it is known to be gone.
#[test]
fn stopped_status_silent() {
    let mut a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(5);
    a.write("s/noubus", "");
    a.fail_command("ip", r###"[ "$*" = "link set mesh0 down" ] && echo x >> $S/down"###);
    a.stop();
    a.wait();
    assert!(a.has("down") && !a.has("br.lan1") && a.held_file(), "{}", a.read("log"));
    a.remove("noubus");
    a.release();
    a.until("the cable alone", || a.cable_alone() && !a.held_file());
    a.never();
}

// A new watcher finds a list and no uplink in the config, and a station that
// is still up and that the status does not name.
#[test]
fn start_next_to_stray() {
    let a = MeshAP::watching(&["held", "br.mesh0", "cable", "parent"]);
    a.seconds(12);
    assert!(!a.has("br.lan1"), "{}", a.read("log"));
    a.remove("br.mesh0");
    a.until("the cable alone", || a.cable_alone());
    a.never();
}

// One probe that fails does not cost a mesh that works.
#[test]
fn probe_fails_once() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.fail_command("helper", r###"[ -f $S/glitch ] && { mv $S/glitch $S/glitched; exit 2; }"###);
    a.until("the uplink", || a.uplink_alone());
    a.seconds(10);
    a.write("s/glitch", "");
    a.until("the failure", || a.has("glitched"));
    a.seconds(60);
    assert!(a.uplink_alone() && a.count("joins") == 1, "{}", a.read("log"));
}

// The join takes the default route with it for a while.
#[test]
fn route_lost_while_meshing() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.until("a join", || a.has("joins"));
    a.write("s/noroute", "");
    a.seconds(100);
    assert!(a.uplink_alone() && a.count("joins") == 1, "{}", a.read("log"));
}

// Killed, and nothing starts the watcher again: "mesh.sh release" puts the
// cable back. Next to a watcher that runs it does nothing.
#[test]
fn release() {
    let mut a = MeshAP::watching(&["cable", "parent", "noecho", "gw", "icmp"]);
    a.fail_command("helper", "exit 1");
    a.remove("gw");
    a.until("the uplink", || a.uplink_alone());
    a.write("s/gw", "");
    a.release_wait();
    assert!(a.uplink_alone(), "{}", a.read("log"));
    a.kill();
    a.wait();
    assert!(a.held_file(), "{}", a.read("log"));
    a.release_wait();
    assert!(a.cable_alone() && !a.held_file(), "{}", a.read("log"));
    a.never();
}

// uci cannot write: The uplink stays, the log says so once, and the Wi-Fi is
// not reloaded over and over.
#[test]
fn config_full() {
    let a = MeshAP::watching(&["gw", "icmp", "parent"]);
    a.until("the uplink", || a.uplink_alone());
    a.write("s/full", "");
    let reloads = a.count("reloads");
    a.fail_command("ip", r###"[ "$*" = "link set mesh0 down" ] && echo x >> $S/downs"###);
    a.write("s/cable", "");
    a.seconds(200);
    let n = a.count("downs");
    assert!((2..=5).contains(&n), "{}", a.read("log"));
    let got = a.read("log").matches("could not be removed from the config").count();
    assert!(got == 1 && !a.read("log").contains("uplink removed"), "{}", a.read("log"));
    assert!(a.count("reloads") == reloads && a.uplink_alone(), "{}", a.read("log"));
    a.remove("full");
    let from = a.count("clock");
    a.until("the cable alone", || a.cable_alone());
    let n = a.count("clock") - from;
    assert!(n <= 80, "{}", a.read("log"));
    a.never();
}
