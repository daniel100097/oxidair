// SPDX-License-Identifier: GPL-2.0-or-later

use crate::sim::{sim_on, Sim};
use base::clock;

// netifd can report the WLAN from before the reload for a while. The apply is
// confirmed only when the new one is there.
#[test]
fn health_waits_for_the_new_wlan() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("O1", 0)]);
    s.idle(60);
    s.s().wlans = vec![sim_on("O2", 0)];
    s.write_cfg(&s.s().config());
    s.s().late = Some([51, 54, 58]);
    let before = clock::now();
    s.sync();
    let (rolled_back, air) = (s.d.core.x.s.rolled_back, s.s().on_air());
    assert!(
        !rolled_back && s.s().rolled_back == 0 && air.iter().any(|a| a == "O2"),
        "after {}: rolled back {rolled_back}, on the air {air:?}",
        clock::since(before)
    );
}
