// SPDX-License-Identifier: GPL-2.0-or-later

//! -status: The state of this router as JSON, for the page in LuCI
//! (`packaging/files/www`). It uses the checks of -doctor and the plan of
//! -plan, and like them it only reads. Keys and passphrases are never in it.
//! Names of networks are in it as they are: The reader has to treat them as text.

use crate::doctor::{bare_url, daemons, read_ap_config, ApConfig, Check, Doctor, AP_STATE_DIR};
use crate::flag::Given;
use crate::options::Options;
use crate::showplan::{look, Look};
use crate::status_words::{self as words, Feature, LeftOut};
use base::{clock, ignore, Dur};
use device::{RollbackReason, State};
use openwrt::{Client, Setup, Snapshot, Target};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use translate::{guest_policy, Features};

const RUN_DIR: &str = "/var/run/oxidair";
/// When UniFi answered last: the uptime then, and the seconds until the next report.
const CONTACT_FILE: &str = "/var/run/oxidair/contact";

/// Programs that only the page asks for. It only reads.
pub(crate) const TOOLS_SCRIPT: &str =
    "for c in usteerd tc; do command -v $c >/dev/null 2>&1 && echo $c; done; true";

#[derive(Serialize)]
struct Status {
    version: &'static str,
    /// The option `enabled`.
    enabled: bool,
    running: bool,
    /// The option `apply` is off.
    look_only: bool,
    controller: Controller,
    /// "yes", "waiting" (a key, no answer under it yet), "no" or "unreadable"
    adoption: &'static str,
    settings: Settings,
    /// None = the option has no model that the program knows.
    model: Option<Model>,
    models: Vec<Model>,
    /// Not with -quick
    #[serde(skip_serializing_if = "Option::is_none")]
    look: Option<Router>,
}

#[derive(Serialize)]
struct Controller {
    url: String,
    /// The last report was answered, and the next one is not overdue.
    connected: bool,
    /// Seconds since the last answer, None = none since the start.
    contact: Option<i64>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
struct Settings {
    /// "none", "look_only", "confirmed", "progress" or "back" (taken back)
    state: &'static str,
    why: &'static str,
    /// Unix time, 0 = not known
    at: i64,
    /// It tries them again by itself.
    again: bool,
}

#[derive(Serialize)]
struct Model {
    code: &'static str,
    name: &'static str,
    gen: i64,
    bands: Vec<Band>,
}

#[derive(Serialize)]
struct Band {
    band: &'static str,
    streams: i64,
}

/// What takes a look at the AP.
#[derive(Default, Serialize)]
struct Router {
    /// The router could not be read, and why.
    problem: String,
    name: String,
    release: String,
    gen: i64,
    radios: Vec<Radio>,
    /// wifi-devices that are switched off in OpenWrt
    off_radios: Vec<String>,
    /// What follows from the model that UniFi sees.
    follows: Vec<String>,
    /// Models like this router, the closest first.
    suggested: Vec<&'static str>,
    wlans: Vec<Wlan>,
    /// Why there is no list of networks.
    no_wlans: String,
    /// Changes that the settings of UniFi would make now.
    changes: usize,
    notes: Vec<String>,
    features: Vec<Feature>,
    checks: Vec<Check>,
}

#[derive(Serialize)]
struct Radio {
    name: String,
    band: &'static str,
    streams: i64,
    chip: String,
}

/// A WLAN of UniFi on all its radios.
#[derive(Serialize)]
struct Wlan {
    ssid: String,
    vlan: String,
    guest: bool,
    portal: bool,
    radios: Vec<OnRadio>,
    left_out: Vec<LeftOut>,
}

#[derive(Serialize)]
struct OnRadio {
    band: &'static str,
    /// "on" (the air), "off" (in UniFi), "left_out", "schedule", "look_only",
    /// "back" (the settings were taken back) or "waiting"
    state: &'static str,
}

/// What is known about the router, for the sentences.
pub(crate) struct Facts<'a> {
    pub(crate) cfg: &'a ApConfig,
    pub(crate) running: bool,
    pub(crate) model: models::Model,
    pub(crate) setup: &'a Setup,
    pub(crate) snap: &'a Snapshot,
    pub(crate) features: &'a Features,
    pub(crate) bridge: bool,
    pub(crate) tools: BTreeSet<String>,
    /// ieee_mode of each radio in UniFi's settings, empty without them
    pub(crate) modes: Vec<String>,
}

pub(crate) fn command(given: &Given, o: &Options) -> u8 {
    let known = given.names.iter().all(|k| matches!(*k, "status" | "quick" | "ap"));
    if !o.status_on || !known || !given.args.is_empty() || !matches!(o.ap_addr.as_str(), "" | "local") {
        ignore(writeln!(io::stderr(), "-status runs on the AP itself and takes -quick and nothing else"));
        return 2;
    }
    base::log::quiet();
    print(o.quick)
}

fn print(quick: bool) -> u8 {
    // A look at the router can take a slow one some seconds. Never two at a time.
    let own = fs::File::open("/proc/self/exe");
    let text =
        if !quick && own.as_ref().is_ok_and(|f| matches!(f.try_lock(), Err(fs::TryLockError::WouldBlock))) {
            r#"{"busy":true}"#.into()
        } else {
            let target = Target { addr: "local".into(), timeout: Dur::secs(20), ..Target::default() };
            let ap = Arc::new(Client::new(target).once());
            let mut sink = io::sink();
            let mut doctor = Doctor::new(&ap, Path::new(AP_STATE_DIR), false, &mut sink);
            match serde_json::to_string(&status(&mut doctor, &ap, contact(), quick)) {
                Ok(text) => text,
                Err(_) => return 1,
            }
        };
    ignore(writeln!(io::stdout(), "{text}"));
    0
}

/// Seconds since the start of the router. The clock can jump after a start.
fn uptime() -> Option<i64> {
    let text = fs::read_to_string("/proc/uptime").ok()?;
    text.split(['.', ' ']).next()?.parse().ok()
}

/// The daemon notes that UniFi has answered. The file is in memory, not on flash.
pub(crate) fn note_contact(next: Dur) {
    let Some(now) = uptime() else { return };
    ignore(fs::DirBuilder::new().recursive(true).mode(0o700).create(RUN_DIR));
    let next = next.0.checked_div(clock::SECOND.0).unwrap_or_default();
    let text = format!("{now} {next}\n");
    ignore(device::write_file_atomic(Path::new(CONTACT_FILE), text.as_bytes(), 0o600));
}

/// An answer to an earlier run can be from another address.
pub(crate) fn forget_contact() {
    ignore(fs::remove_file(CONTACT_FILE));
}

/// Seconds since the last answer, and those from there to the next report.
fn contact() -> Option<(i64, i64)> {
    parse_contact(&fs::read_to_string(CONTACT_FILE).ok()?, uptime()?)
}

fn parse_contact(text: &str, now: i64) -> Option<(i64, i64)> {
    let (at, next) = text.trim().split_once(' ')?;
    let since = now.checked_sub(at.parse().ok()?)?;
    Some((since, next.parse().ok()?)).filter(|(since, _)| *since >= 0)
}

/// A report that takes long, or one that is lost, is no lost connection.
const OVERDUE: i64 = 45;

fn status(d: &mut Doctor<'_>, ap: &Arc<Client>, contact: Option<(i64, i64)>, quick: bool) -> Status {
    let cfg = read_ap_config(ap).unwrap_or_default();
    let running = daemons(d.proc, d.own_pid).is_ok_and(|p| !p.is_empty());
    let (state, unreadable) = match State::load(d.state_dir.join("state.json")) {
        Ok(state) => (state.unwrap_or_default(), false),
        Err(_) => (State::default(), true),
    };
    let settings = settings(&state, cfg.apply);
    let url = if state.inform_url.is_empty() { &cfg.inform_url } else { &state.inform_url };
    let contact = contact.filter(|_| running);
    let adoption = match &state {
        _ if unreadable => "unreadable",
        s if s.adopted && s.confirmed => "yes",
        s if s.adopted => "waiting",
        _ => "no",
    };
    let model = models::lookup(&cfg.model);
    Status {
        version: env!("CARGO_PKG_VERSION"),
        enabled: cfg.enabled,
        running,
        look_only: !cfg.apply,
        controller: Controller {
            url: bare_url(url).map_or_else(String::new, |u| u.to_string()),
            connected: contact.is_some_and(|(since, next)| since <= next.saturating_add(OVERDUE)),
            contact: contact.map(|(since, _)| since),
        },
        adoption,
        look: (!quick).then(|| router(d, ap, (&cfg, running), model, state.adopted, &settings)),
        settings,
        model: model.as_ref().map(Model::new),
        models: models::all().iter().map(Model::new).collect(),
    }
}

fn settings(s: &State, apply: bool) -> Settings {
    let state = |state| Settings { state, ..Settings::default() };
    if !s.adopted || s.system_cfg_n <= 0 {
        return state("none");
    }
    if !apply {
        return state("look_only");
    }
    if !s.rolled_back {
        return state("confirmed");
    }
    let progress = s.retry_on_start && s.rollback_reason == RollbackReason::Interrupted;
    Settings {
        state: if progress { "progress" } else { "back" },
        why: if progress { "" } else { words::rollback(s.rollback_reason) },
        at: s.rollback_at,
        again: s.retry_on_start || s.retry_after > 0,
    }
}

impl Model {
    fn new(m: &models::Model) -> Model {
        let bands = m.radios.iter().map(|r| Band { band: words::band(r.band), streams: r.nss }).collect();
        Model { code: m.code, name: m.display, gen: m.gen, bands }
    }
}

fn router(
    d: &mut Doctor<'_>,
    ap: &Arc<Client>,
    (cfg, running): (&ApConfig, bool),
    model: Option<models::Model>,
    adopted: bool,
    settings: &Settings,
) -> Router {
    d.run();
    let mut r = Router { checks: std::mem::take(&mut d.checks), ..Router::default() };
    let (setup, snap) = match (ap.setup(), ap.collect()) {
        (Ok(setup), Ok(snap)) => (setup, snap),
        _ if d.applying => {
            r.problem = "New settings are being applied. Look again in a few minutes.".into();
            return r;
        }
        _ => {
            r.problem = "The router could not be read. See the check below.".into();
            return r;
        }
    };
    let kind = snap.describe();
    r.name.clone_from(&snap.model);
    r.release.clone_from(&snap.release);
    r.gen = if snap.radios.is_empty() { 0 } else { kind.gen };
    r.off_radios.clone_from(&snap.off_radios);
    for radio in &snap.radios {
        let name = if radio.section.is_empty() { &radio.phy } else { &radio.section };
        r.radios.push(Radio {
            name: name.clone(),
            band: words::band(&radio.band),
            streams: radio.nss,
            chip: radio.hw_name.clone(),
        });
    }
    if !snap.radios.is_empty() {
        r.suggested = models::suggest(&kind).iter().take(5).map(|m| m.code).collect();
    }
    let Some(model) = model else { return r };
    let features = ap.features();
    let tools = ap.run(TOOLS_SCRIPT).unwrap_or_default();
    let mut facts = Facts {
        cfg,
        running,
        model,
        setup: &setup,
        snap: &snap,
        features: &features,
        bridge: ap.guest_bridge(),
        tools: String::from_utf8_lossy(&tools).split_whitespace().map(Into::into).collect(),
        modes: Vec::new(),
    };
    if adopted {
        match look(ap, d.state_dir) {
            Ok(l) => {
                let modes =
                    l.cfg.iter().filter(|(k, _)| k.starts_with("radio.") && k.ends_with(".ieee_mode"));
                facts.modes = modes.map(|(_, v)| v.clone()).collect();
                r.wlans = wlans(&l, &facts, settings);
                r.changes = l.plan.ops.len();
                r.notes = l.plan.notes;
            }
            Err(e) => r.no_wlans = e.to_string(),
        }
    }
    r.follows = words::follows(&facts, &kind);
    r.features = words::features(&facts);
    r
}

fn wlans(l: &Look, facts: &Facts<'_>, settings: &Settings) -> Vec<Wlan> {
    let radio = |device: &str| facts.snap.radios.iter().find(|r| !device.is_empty() && r.section == device);
    let on_air = |device: &str, ssid: &str| {
        radio(device).is_some_and(|r| {
            r.vaps.iter().any(|v| {
                v.ssid == ssid && v.mode == "Master" && matches!(v.bss_status.as_str(), "" | "ENABLED")
            })
        })
    };
    let portal = guest_policy(&l.cfg).portal;
    let mut out: Vec<Wlan> = Vec::new();
    for w in &l.plan.wlans {
        let state = if !w.on {
            "off"
        } else if !w.off.is_empty() {
            "left_out"
        } else if on_air(&w.device, &w.ssid) {
            "on"
        } else if w.scheduled {
            "schedule"
        } else if !facts.cfg.apply {
            "look_only"
        } else if settings.state == "back" {
            "back"
        } else {
            "waiting"
        };
        let vlan = w.network.strip_prefix("uow").unwrap_or(&w.network);
        let i = out.iter().position(|o| o.ssid == w.ssid && o.vlan == vlan && o.guest == w.guest);
        let i = i.unwrap_or_else(|| {
            out.push(Wlan {
                ssid: w.ssid.clone(),
                vlan: vlan.into(),
                guest: w.guest,
                portal: w.guest && portal,
                radios: Vec::new(),
                left_out: Vec::new(),
            });
            out.len().saturating_sub(1)
        });
        let Some(wlan) = out.get_mut(i) else { continue };
        wlan.radios.push(OnRadio { band: radio(&w.device).map_or("", |r| words::band(&r.band)), state });
        if w.on {
            for left in words::left_out(w, facts.setup) {
                if !wlan.left_out.iter().any(|l| l.what == left.what && l.why == left.why) {
                    wlan.left_out.push(left);
                }
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "status_tests.rs"]
mod tests;
