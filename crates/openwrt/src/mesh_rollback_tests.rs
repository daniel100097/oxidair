// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

// A rollback removes the station from UCI. netifd can put the cable back
// before the station has left, even though the watcher still holds the port.
#[test]
fn reload_after_rollback() {
    let a = MeshAP::watching(&["cable", "parent", "noecho"]);
    a.until("guarded uplink", || a.uplink_alone() && a.has("guard"));
    a.remove("cfg");
    a.write("s/br.lan1", "in\n");
    a.seconds(5);
    assert!(a.has("guard") && a.has("br.mesh0"), "station should still be guarded");
    a.write("s/gw", "");
    a.remove("br.mesh0");
    a.until("cable restored", || a.cable_alone() && !a.has("guard"));
    a.guarded();
}
