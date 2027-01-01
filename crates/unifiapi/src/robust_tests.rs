// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::ignore;
use base::robust::{each, Counting, Target};

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn robust_replies() {
    let seeds = [
        r#"{"meta":{"rc":"ok"},"data":[{"version":"10.6.109","uptime":5}]}"#,
        r#"{"data":[{"subsystem":"wlan","status":"ok","num_ap":1},{"subsystem":"wan","status":"error"}]}"#,
        r#"{"data":[{"mac":"02:00:00:00:00:01","model":"U7PG2","type":"uap","name":"a","state":1,"adopted":true,"ip":"192.0.2.2","version":"6.8.2"}]}"#,
    ];
    Target::new("unifiapi::rows", each(seeds)).run(|p| {
        ignore((rows::<System>(&p[0]), rows::<Status>(&p[0]), rows::<Device>(&p[0])));
    });
}
