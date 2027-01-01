// SPDX-License-Identifier: GPL-2.0-or-later

//! Links that netifd has missed.
//!
//! When many links change at once, as at the start of an AP with VLANs, the
//! kernel drops link events, and netifd may not notice it. It then takes a
//! bridge that is up for one without a link, never asks for an address there,
//! and the AP is unreachable until it is restarted. Fixed in netifd 8a268294
//! (October 2026), which OpenWrt 25.12.7, 24.10.8 and 23.05.6 do not have.
//!
//! The kernel reports a link again when its alias is written. That changes
//! nothing on the link itself: nothing is switched off and nobody is
//! disconnected.

use crate::client::Client;
use base::{clock, log, Dur, Error, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

const NET: &str = "/sys/class/net";

/// The time between two looks: short for the first three minutes, when the
/// links come up, then long.
fn pause(looks: u32) -> Dur {
    Dur::secs(if looks < 18 { 10 } else { 60 })
}

/// Looks after the links as long as the daemon runs. In a thread of its own
/// and from the first moment: without an address the daemon ends early.
pub fn watch_links(ap: Arc<Client>) -> Result<()> {
    std::thread::Builder::new().name("links".into()).spawn::<_, ()>(move || watch(&ap))?;
    Ok(())
}

fn watch(ap: &Client) -> ! {
    let mut known = BTreeSet::new();
    let mut looks = 0_u32;
    loop {
        // netifd does not answer while it starts, the next look finds it
        if let Ok(missed) = ap.repeat_missed_links(Path::new(NET)) {
            for name in missed.difference(&known) {
                log!("NETWORK: OpenWrt had missed that {name} has a link. The kernel reports it again");
            }
            known = missed;
        }
        clock::sleep(pause(looks));
        looks = looks.saturating_add(1);
    }
}

impl Client {
    /// Has the kernel report the links again that are up, but not for netifd.
    /// Returns their names.
    fn repeat_missed_links(&self, net: &Path) -> Result<BTreeSet<String>> {
        let b = self.run("ubus call network.device status").map_err(Error::from)?;
        let mut missed = without_link(&serde_json::from_slice(&b)?);
        missed.retain(|name| repeat(&net.join(name)));
        Ok(missed)
    }
}

/// The devices that are up and have no link, as netifd sees them.
fn without_link(status: &Value) -> BTreeSet<String> {
    let is = |d: &Value, key: &str, want: bool| d.get(key).and_then(Value::as_bool) == Some(want);
    let devices = status.as_object().into_iter().flatten();
    devices
        .filter(|(name, d)| !name.contains('/') && is(d, "up", true) && is(d, "carrier", false))
        .map(|(name, _)| name.clone())
        .collect()
}

/// Whether the kernel sees a link there, and reports it again. The alias stays
/// what it is.
fn repeat(dev: &Path) -> bool {
    // a device that is down gives an error
    if !std::fs::read(dev.join("carrier")).is_ok_and(|b| b.starts_with(b"1")) {
        return false;
    }
    let alias = dev.join("ifalias");
    let old = std::fs::read(&alias).unwrap_or_default();
    // the kernel ignores the line end, and an empty text would not be written
    let text: &[u8] = if old.is_empty() { b"\n" } else { &old };
    std::fs::write(&alias, text).is_ok()
}

#[cfg(test)]
#[path = "linkwatch_tests.rs"]
mod tests;
