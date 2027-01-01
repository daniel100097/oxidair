// SPDX-License-Identifier: GPL-2.0-or-later

//! Settings that are no UCI of the wireless plan: logins and band steering.

use crate::active::{read_file, text};
use crate::daemon::Daemon;
use base::{log, quote, text::list};
use openwrt::{info_from_cfg, Client};
use std::collections::BTreeMap;
use std::path::Path;
use translate::{band_steering, parse_cfg, users};

impl Daemon {
    /// Gives the AP the controller's device logins (Device Authentication) as
    /// extra admin accounts.
    pub(crate) fn sync_users(&self, ap: &Client) {
        let Ok(cfg) = read_file(&self.core.cfg_path()) else { return };
        let (users, notes) = users(&parse_cfg(&text(cfg)));
        for n in notes {
            log!("  users note: {n}");
        }
        if !self.core.apply {
            log!("USERS (log-only): would keep device logins {}", list(users.iter().map(|u| &u.name)));
            return;
        }
        let (changed, done) = ap.sync_users(&users);
        if let Err(e) = done {
            log!("USERS FAILED: {e}");
            return;
        }
        for c in changed {
            log!("USERS: {c}");
        }
    }

    /// Maps the controller's band steering onto usteer.
    pub(crate) fn sync_steering(&self, ap: &Client, path: &Path) {
        let Ok(b) = read_file(path) else { return };
        let raw = text(b);
        let st = band_steering(&parse_cfg(&raw));
        let info = info_from_cfg(&raw);
        let ssid_of: BTreeMap<&str, &str> = info
            .dev_name
            .iter()
            .map(|(k, d)| (d.as_str(), k.split_once('|').map_or(k.as_str(), |(ssid, _)| ssid)))
            .collect();
        let mut ssids: Vec<String> = Vec::new();
        for d in &st.devnames {
            if let Some(s) = ssid_of.get(d.as_str()).filter(|s| !s.is_empty()) {
                if !ssids.iter().any(|old| old == s) {
                    ssids.push(s.to_string());
                }
            }
        }
        if !self.core.apply {
            log!("BANDSTEERING (log-only): mode {} on {}", quote(&st.mode), list(&ssids));
            return;
        }
        if let Err(e) = ap.set_band_steering(&st.mode, &ssids) {
            log!("BANDSTEERING FAILED: {e}");
            return;
        }
        if !st.mode.is_empty() {
            log!("BANDSTEERING: {} on {} (usteer, local mode)", st.mode, list(&ssids));
        }
    }
}
