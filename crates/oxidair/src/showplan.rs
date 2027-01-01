// SPDX-License-Identifier: GPL-2.0-or-later

//! Print the daemon's plan against its most recently saved controller
//! settings. No inform, no apply and no change to the state directory.

use crate::daemon::{Core, Daemon};
use crate::doctor::read_ap_config;
use crate::ft::load_roaming_peers;
use crate::mesh::mesh_parent_element;
use crate::options::Options;
use crate::scan::Scanner;
use crate::settings::read_settings;
use base::{bail, err, quote, Error, Result, Time};
use device::{Session, State};
use openwrt::Client;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use translate::{Cfg, Plan};

pub(crate) fn show_plan(w: &mut dyn Write, ap: &Arc<Client>, dir: &Path) -> u8 {
    match report(w, ap, dir) {
        Ok(()) => 0,
        Err(e) => {
            base::ignore(writeln!(w, "No plan: {e}"));
            1
        }
    }
}

/// The plan for the settings that the controller sent last.
pub(crate) struct Look {
    pub(crate) plan: Plan,
    /// The settings.
    pub(crate) cfg: Cfg,
    state: Result<Option<State>>,
    saved: i64,
    probe: String,
}

pub(crate) fn look(ap: &Arc<Client>, dir: &Path) -> Result<Look> {
    let path = dir.join("system_cfg.txt");
    let file = path.display();
    let fi = match path.metadata() {
        Ok(fi) => fi,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("The controller has sent no settings yet ({file} is not there). Adopt the AP first")
        }
        Err(e) => bail!("The saved settings cannot be read ({})", Error::io("stat", &path, &e)),
    };
    // A plan for a file without its end would switch off every WLAN after it.
    let bytes = read_settings(&path).map_err(|e| err!("The saved settings cannot be read ({e})"))?;
    let cfg = translate::parse_cfg(&String::from_utf8_lossy(&bytes));
    if cfg.is_empty() {
        bail!("{file} is empty. The daemon writes it when the controller next sends its settings");
    }
    let n = bytes.len();
    drop(bytes);
    let state = State::load(dir.join("state.json"));
    if let Ok(Some(st)) = &state {
        if st.system_cfg_n > 0 && usize::try_from(st.system_cfg_n) != Ok(n) {
            bail!(
                "{file} has {n} bytes and the controller sent {}, so it is not complete. Try \
                 again in some seconds, in case the daemon was just writing it",
                st.system_cfg_n
            );
        }
    }
    let mut d = planning_daemon(ap, dir)?;
    let probe = ap.features().probe_error;
    let plan = d.plan(ap, false).map_err(|e| ap_error(&e))?;
    if plan.no_radios {
        bail!("The AP reported no radios");
    }
    Ok(Look { plan, cfg, state, saved: fi.mtime(), probe })
}

fn report(w: &mut dyn Write, ap: &Arc<Client>, dir: &Path) -> Result<()> {
    let Look { plan: r, state, saved, probe, .. } = look(ap, dir)?;
    let saved = Time::unix(saved).local("%Y-%m-%d %H:%M:%S");
    writeln!(w, "Settings the controller sent, saved {saved}:")?;
    let note = match state {
        Err(_) => {
            "state.json cannot be read, so it is not known whether these settings are \
             complete and from the present adoption."
        }
        Ok(st) if !st.as_ref().is_some_and(|s| s.adopted) => {
            "The AP is not adopted now. These are the settings from before."
        }
        Ok(Some(st)) if st.system_cfg_n == 0 => {
            "The state records no settings from the controller since the AP was adopted. \
             These can be from an earlier adoption."
        }
        _ => "",
    };
    if !note.is_empty() {
        writeln!(w, "{note}")?;
    }
    if !probe.is_empty() {
        writeln!(
            w,
            "Not everything on the AP could be read, so the plan can differ from the daemon's ({probe})."
        )?;
    }
    writeln!(w, "PLAN (not applied): {} change(s)", r.ops.len())?;
    for op in r.ops {
        writeln!(w, "  {op}")?;
    }
    for note in r.notes {
        writeln!(w, "  note: {note}")?;
    }
    if !r.schedules.is_empty() {
        writeln!(w, "  note: {} WLAN interface(s) on a schedule of the AP", r.schedules.len())?;
    }
    writeln!(
        w,
        "Not in the plan: Guest rules, rate limits, band steering, scan hints \
         (scan_neighbors), device logins, SNMP and the mesh uplink."
    )?;
    writeln!(w, "The plan names your SSIDs and addresses. Passphrases and keys are hidden.")?;
    Ok(())
}

fn ap_error(e: &Error) -> Error {
    err!("The AP cannot be read ({e})")
}

fn planning_daemon(ap: &Arc<Client>, dir: &Path) -> Result<Daemon> {
    let cfg = read_ap_config(ap).map_err(|e| err!("The config /etc/config/oxidair cannot be read ({e})"))?;
    let model = models::lookup(&cfg.model).ok_or_else(|| {
        err!("The option model has {}, which is no UniFi model the daemon knows", quote(&cfg.model))
    })?;
    let su = ap.setup().map_err(|e| ap_error(&e))?;
    let mut snap = ap.collect().map_err(|e| ap_error(&e))?;
    let opts = Options { force_11k: cfg.force_11k, mesh_uplink: cfg.mesh_up, ..Default::default() };
    let x = Session::new(State::default(), inform::Device::default(), dir.into());
    let mut core = Core::new(opts, false, x, dir);
    core.ap_host.clone_from(&snap.ip);
    if cfg.mesh_down {
        let mac = base::net::parse_mac(&snap.mac)
            .ok_or_else(|| err!("Cannot read the AP MAC address for mesh children"))?;
        core.mesh_element = mesh_parent_element(&base::net::mac_string(&mac), &model);
    }
    core.uplink.port.clone_from(&cfg.uplink_port);
    snap.uplink_name = cfg.uplink_port;
    snap.rear_uplink = model.rear_uplink_port();
    core.uplink.follow(&snap);
    // Only the capability matters. Do not actually start a relay or probe
    // veth by creating an interface.
    core.ft_relay = cfg.ft_relay && su.veth;
    let scans = Scanner::new(load_roaming_peers(dir), false, cfg.force_11k);
    let mut d = Daemon::new(core, ap.clone(), None, scans);
    d.acs.load(&dir.join("auto_channel.json"));
    Ok(d)
}

#[cfg(test)]
#[path = "showplan_tests.rs"]
mod tests;
