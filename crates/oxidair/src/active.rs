// SPDX-License-Identifier: GPL-2.0-or-later

use crate::daemon::Core;
use crate::rollback::ApplyState;
use base::{ignore, log, Error, Result};
use device::RollbackReason;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use translate::Guest;

// The controller can replace system_cfg.txt even while the rollback timer
// still owns the preceding trial. Both snapshots must survive that change.
pub(crate) const CONFIRMED_FILE: &str = device::CONFIRMED_SETTINGS;
pub(crate) const TRIAL_FILE: &str = "system_cfg.trial";

pub(crate) fn snapshot_path(path: &Path, name: &str) -> PathBuf {
    path.with_file_name(name)
}

pub(crate) fn active_path(path: &Path) -> PathBuf {
    let p = snapshot_path(path, CONFIRMED_FILE);
    match fs::metadata(&p) {
        Err(e) if e.kind() == ErrorKind::NotFound => path.into(),
        _ => p,
    }
}

/// A file, with its path in the error.
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| {
        let op = if e.kind() == ErrorKind::IsADirectory { "read" } else { "open" };
        Error::io(op, path, &e)
    })
}

/// The settings in a file, "" when it cannot be read.
pub(crate) fn read_text(path: &Path) -> String {
    text(read_file(path).unwrap_or_default())
}

/// SSIDs can hold any bytes. As in the reports, what is no UTF-8 becomes U+FFFD.
pub(crate) fn text(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// unifi-openwrt wrote settings through files with names of their own. A power
/// cut could leave one, which nobody removed.
pub(crate) fn remove_leftovers(state_dir: &Path) {
    for f in fs::read_dir(state_dir).into_iter().flatten().flatten() {
        if f.file_name().to_string_lossy().starts_with(".settings-") {
            ignore(fs::remove_file(f.path()));
        }
    }
}

pub(crate) fn save_settings(path: &Path, name: &str) -> Result<()> {
    let data = read_file(path)?;
    let target = snapshot_path(path, name);
    if fs::read(&target).is_ok_and(|old| old == data) {
        return Ok(());
    }
    device::write_file_atomic(&target, &data, 0o600)
}

fn rename(from: &Path, to: &Path) -> Result<()> {
    fs::rename(from, to).map_err(|e| Error::io("rename", format!("{} {}", from.display(), to.display()), &e))
}

/// Promote exactly the bytes tried on the AP. A no-op plan has no trial.
pub(crate) fn confirm_settings(c: &mut Core, tried: bool) -> bool {
    let path = c.cfg_path();
    let trial = snapshot_path(&path, TRIAL_FILE);
    let saved = if tried {
        let target = snapshot_path(&path, CONFIRMED_FILE);
        read_file(&trial).and_then(|data| match fs::read(&target) {
            Ok(old) if old == data => Ok(()),
            _ => rename(&trial, &target),
        })
    } else {
        save_settings(&path, CONFIRMED_FILE)
    };
    if let Err(e) = saved {
        log!("saving confirmed settings: {e}");
        c.save_rollback(ApplyState::RetryOnStart, RollbackReason::Interrupted);
        return false;
    }
    ignore(fs::remove_file(&trial));
    let s = &mut c.x.s;
    if s.rolled_back || s.traffic_policy.is_some() {
        s.traffic_policy = None;
        return c.save_rollback(ApplyState::Confirmed, RollbackReason::None);
    }
    true
}

/// While either configuration may be on the air, include guests from both.
/// Keep a portal if either requires one. Use the confirmed portal when both
/// require it, and only allow exceptions that both policies allow.
pub(crate) fn guest_union(a: Guest, b: Guest) -> Guest {
    use crate::guest::union;
    if a.devnames.is_empty() {
        return b;
    }
    if b.devnames.is_empty() {
        return a;
    }
    let (mut a, b) = if !a.portal && b.portal { (b, a) } else { (a, b) };
    a.devnames = union(&a.devnames, &b.devnames);
    a.restricted = union(&a.restricted, &b.restricted);
    a.vlans = union(&a.vlans, &b.vlans);
    a.hosts = union(&a.hosts, &b.hosts);
    a.pre_allow.retain(|v| b.pre_allow.contains(v));
    a.pre_names.retain(|v| b.pre_names.contains(v));
    a
}

#[cfg(test)]
#[path = "active_tests.rs"]
mod tests;
