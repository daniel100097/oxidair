// SPDX-License-Identifier: GPL-2.0-or-later

//! What the daemon keeps while it runs. Each part has an owner, and only the
//! main loop changes it.

use crate::acs::Acs;
use crate::active::{active_path, read_text};
use crate::discovery::Discoverer;
use crate::enterprise::PlanWait;
use crate::ft::Ft;
use crate::guest::GuestRuntime;
use crate::leaves::ClientWatch;
use crate::led::Led;
use crate::options::Options;
use crate::portal::PortalService;
use crate::radar::RadarWatch;
use crate::replan::Replan;
use crate::report::ApReports;
use crate::rssi::SignalRules;
use crate::scan::Scanner;
use crate::traffic::Traffic;
use base::{log, Time};
use device::Session;
use openwrt::{Client, Snapshot};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use unifiapi::Health;

/// The daemon: what its parts have in common, and the parts.
pub(crate) struct Daemon {
    pub core: Core,
    pub guests: GuestRuntime,
    pub scans: Arc<Scanner>,
    /// None = not the daemon on the AP.
    pub radar: Option<RadarWatch>,
    pub clients: Option<ClientWatch>,
    pub discovery: Option<Arc<Discoverer>>,
    pub reports: ApReports,
    pub traffic: Traffic,
    pub signal: SignalRules,
    pub acs: Acs,
    /// None = no relay on this AP.
    pub ft: Option<Ft>,
    pub led: Led,
    /// When a failed removal of the SNMP settings is tried again.
    pub snmp_retry_at: Time,
}

/// What more than one part needs. The parts get it as `&mut Core`.
pub(crate) struct Core {
    pub opts: Options,
    /// Settings are applied: -apply, and there is a real AP.
    pub apply: bool,
    /// The state of the device and its adoption.
    pub x: Session,
    pub state_dir: PathBuf,
    pub uplink: Uplink,
    /// The AP address (from -ap), which a static IP must keep.
    pub ap_host: String,
    /// -mesh-downlink, the vendor element for the VAP. Empty = off.
    pub mesh_element: String,
    /// This binary's path when the daemon runs on the AP (-ap local), for the
    /// watcher's "oxidair wire-probe"; empty otherwise.
    pub mesh_helper: String,
    /// This AP relays 802.11r (see ft.rs), for the plan.
    pub ft_relay: bool,
    /// Health checks of the console, None = off (-health-every 0).
    pub console: Option<Console>,
    pub wait: PlanWait,
    pub replan: Replan,
    /// hostapd's MAC lists were brought in line with UCI since the daemon
    /// started (see `Daemon::sync_acls`).
    pub acls_synced: bool,
    /// For the other threads, see `publish`.
    pub live: Arc<Mutex<Live>>,
}

/// What other threads need of the state as it is now.
#[derive(Clone, Default)]
pub(crate) struct Live {
    pub inform_url: String,
    pub hash_id: String,
    pub version: String,
    /// The AP's own address, for the daemon on the AP.
    pub ap_ip: String,
}

/// The port to the network and the others, for the plan.
#[derive(Default)]
pub(crate) struct Uplink {
    /// -uplink-port, also used by translate's vlan.rs for tagged VLAN bridges.
    pub port: String,
    /// The port found on the AP when -uplink-port is empty.
    pub detected: String,
    /// UniFi port_idx -> OpenWrt netdev name for downlink Ethernet ports.
    pub switch_ports: BTreeMap<i64, String>,
}

pub(crate) struct Console {
    pub api: unifiapi::Client,
    /// What was fine at the start.
    pub base: Health,
}

impl Core {
    pub(crate) fn new(opts: Options, apply: bool, x: Session, state_dir: &Path) -> Core {
        Core {
            opts,
            apply,
            x,
            state_dir: state_dir.into(),
            uplink: Uplink::default(),
            ap_host: String::new(),
            mesh_element: String::new(),
            mesh_helper: String::new(),
            ft_relay: false,
            console: None,
            wait: PlanWait::default(),
            replan: Replan::default(),
            acls_synced: false,
            live: Arc::default(),
        }
    }

    /// The controller's settings as it sent them last.
    pub(crate) fn cfg_path(&self) -> PathBuf {
        self.state_dir.join("system_cfg.txt")
    }

    pub(crate) fn state_path(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    /// The settings that are on the air.
    pub(crate) fn active_settings(&self) -> String {
        read_text(&active_path(&self.cfg_path()))
    }

    /// Saves the state, or logs why it could not.
    pub(crate) fn save(&self) {
        if let Err(e) = self.x.s.save(self.state_path()) {
            log!("saving state: {e}");
        }
    }

    /// Tells the other threads after a change of the state.
    /// The address of the AP that the daemon runs on, as just read. It changes
    /// with a lease, and with the network that the controller chooses for the AP.
    pub(crate) fn follow_address(&mut self, s: &Snapshot) {
        if self.opts.ap_addr == "local" && !s.ip.is_empty() && self.ap_host != s.ip {
            self.ap_host.clone_from(&s.ip);
            self.x.dev.ip.clone_from(&s.ip);
        }
    }

    pub(crate) fn publish(&self) {
        let s = &self.x.s;
        let live = Live {
            inform_url: s.inform_url.clone(),
            hash_id: s.hash_id.clone(),
            version: s.version.clone(),
            ap_ip: if self.opts.ap_addr == "local" { self.ap_host.clone() } else { String::new() },
        };
        *self.live.lock().unwrap_or_else(PoisonError::into_inner) = live;
    }
}

impl Uplink {
    /// An -uplink-port that names a jack of a swconfig switch fixes the port
    /// numbers only. A jack is not a network device, so the translator must
    /// not build VLAN devices on it. Checked on every reading, because a
    /// reading can fall back to the Linux interfaces.
    pub(crate) fn drop_jack_uplink(&mut self, s: &Snapshot) {
        if !self.port.is_empty() && s.switch_jack(&self.port) {
            log!("-uplink-port {} is a jack of a swconfig switch, not a network device: used for the port numbers only", self.port);
            self.port.clear();
        }
    }

    /// Takes over the ports of a reading.
    pub(crate) fn follow(&mut self, s: &Snapshot) {
        self.drop_jack_uplink(s);
        let up = s.uplink_port_name();
        if !up.is_empty() {
            self.detected = up.into();
            self.switch_ports = s.downlink_ports();
        }
    }
}

impl Live {
    pub(crate) fn get(live: &Mutex<Live>) -> Live {
        live.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Daemon {
    /// A daemon at rest. `start.rs` (or a test) fills in the rest. `ap` is for
    /// the guests. Without an AP it is one that fails every command.
    pub(crate) fn new(core: Core, ap: Arc<Client>, portal: Option<PortalService>, scans: Scanner) -> Daemon {
        Daemon {
            guests: GuestRuntime::new(ap, portal),
            core,
            scans: Arc::new(scans),
            radar: None,
            clients: None,
            discovery: None,
            reports: ApReports::default(),
            traffic: Traffic::default(),
            signal: SignalRules::default(),
            acs: Acs::default(),
            ft: None,
            led: Led::default(),
            snmp_retry_at: Time::ZERO,
        }
    }

    /// For tests: a daemon that applies to `ap`, adopted, without a
    /// controller. Its files are in `state_dir`.
    #[cfg(test)]
    pub(crate) fn test(ap: &Arc<Client>, state_dir: &Path) -> Daemon {
        let state = device::State { adopted: true, cfg_version: "0".into(), ..device::State::default() };
        let session = Session::new(state, inform::Device::default(), state_dir.into());
        let core = Core::new(Options::default(), true, session, state_dir);
        Daemon::new(core, ap.clone(), None, Scanner::default())
    }
}
