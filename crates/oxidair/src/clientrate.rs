// SPDX-License-Identifier: GPL-2.0-or-later

use crate::daemon::Core;
use crate::traffic::Traffic;
use base::{Dur, Time};
use openwrt::{ClientRate, Snapshot, Station};
use std::collections::BTreeMap;

impl Traffic {
    /// Ends the limits of clients that have left and hands the others to
    /// `shape_reconcile`. s is a fresh and complete reading.
    pub(crate) fn sync_client_rates(&mut self, c: &mut Core, s: &Snapshot, now: Time) {
        let mut connected: BTreeMap<String, Dur> = BTreeMap::new();
        if !c.x.s.client_rates.is_empty() {
            for v in s.radios.iter().flat_map(|r| &r.vaps).filter(|v| v.mode == "Master") {
                for st in &v.stations {
                    let up = Dur::secs(st.connected);
                    // Moving to another band can leave the old entry for a while.
                    let shortest = connected.entry(st.mac.to_lowercase()).or_insert(up);
                    *shortest = up.min(*shortest);
                }
            }
        }
        if c.x.s.keep_client_rates(&connected, now) {
            c.save();
        }
        self.client_rates =
            c.x.s
                .client_rates
                .iter()
                .map(|(m, r)| (m.clone(), ClientRate { down_kbps: r.down_kbps, up_kbps: r.up_kbps }))
                .collect();
    }
}

/// Picks the limits of single clients among the stations of a BSS. A zero
/// rate matters only when it overrides a WLAN limit.
pub(crate) fn own_rates(
    rates: &BTreeMap<String, ClientRate>,
    stations: &[Station],
    wlan: bool,
) -> BTreeMap<String, ClientRate> {
    stations
        .iter()
        .filter_map(|st| {
            let m = st.mac.to_lowercase();
            let r = rates.get(&m).filter(|r| wlan || r.down_kbps > 0 || r.up_kbps > 0)?;
            Some((m, *r))
        })
        .collect()
}
