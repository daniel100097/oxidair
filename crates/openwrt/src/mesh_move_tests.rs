// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

// A network reload moves a held port to another bridge while the station
// stays up. Let nomaster detach it from whichever bridge owns it.
#[test]
fn port_reassigned_while_held() {
    let a = MeshAP::watching(&["parent"]);
    a.until("the cable held", || a.uplink_alone());
    a.fail_command("jsonfilter", r###"case "$*" in *bridge-members*) echo phy0-ap0; exit 0;; esac"###);
    a.write("s/br.lan1", "elsewhere\n");
    a.seconds(8);
    let got = a.read("br.lan1");
    assert!(got == "elsewhere\n", "{}", a.read("log"));
    a.write("mesh.conf", "");
    a.until("the uplink down and the held list cleared", || {
        !a.has("br.mesh0") && !a.has("cfg") && !a.held_file()
    });
    let got = a.read("br.lan1");
    assert!(got == "elsewhere\n", "{}", a.read("log"));
}
