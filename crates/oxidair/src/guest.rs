// SPDX-License-Identifier: GPL-2.0-or-later

//! The rules for the guest WLANs: which interfaces they name, when they are
//! loaded, and what happens to the guests around it.

use crate::active::{active_path, guest_union, snapshot_path, TRIAL_FILE};
use crate::daemon::Core;
use crate::guest_dns::GuestDns;
use crate::portal::{GuestAp, PortalRequest, PortalService};
use crate::vlan_guard::RetryDelay;
use base::clock::{self, HOUR, MINUTE, SECOND};
use base::text::list;
use base::{bail, log, quote, Dur, Error, Result, Time};
use crossbeam_channel::Receiver;
use device::Outcome;
use openwrt::{GuestTable, NFTWatch, WifiState};
use openwrt::{
    ERR_GUEST_GATEWAY, ERR_GUEST_NOT_SERVED, ERR_GUEST_OPEN, ERR_GUEST_OTHER_SSID, ERR_GUEST_RULES,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use translate::{guest_policy, parse_cfg, sort_ops, vaps, Cfg, Guest, Op, Plan, VAP};

/// How often `tick` looks at the names of the guest interfaces.
pub(crate) const GUEST_EVERY: Dur = Dur(10 * SECOND.0);
/// The same while netifd has not caught up with UCI, for `GUEST_WATCH` at most.
pub(crate) const GUEST_SOON: Dur = Dur(2 * SECOND.0);
pub(crate) const GUEST_WATCH: Dur = Dur(5 * MINUTE.0);
/// The wait after a failure.
pub(crate) const GUEST_RETRY: Dur = Dur(30 * SECOND.0);
/// How long after a reload names in the rules are kept.
pub(crate) const GUEST_SETTLE: Dur = Dur(30 * SECOND.0);
/// An apply can be rolled back so long.
pub(crate) const GUEST_UNDO: Dur = Dur(6 * MINUTE.0);
/// How long after a clearing, or the apply around it, a guest WLAN can still
/// get its interface name and have its guests disconnected.
pub(crate) const GUEST_REJOIN: Dur = Dur(2 * MINUTE.0);
/// See `calm`.
pub(crate) const GUEST_CALM: Dur = Dur(5 * SECOND.0);
/// The flash can be full, see `save_boot`.
pub(crate) const GUEST_BOOT_RETRY: Dur = HOUR;

/// No interface. While guest WLANs are kept off it is in the rules that are
/// tried, so that there is something to load.
const GUEST_PROBE: &str = "uow-guest-wait";

/// The waits between two looks for a gateway that was not found: Doubled each
/// time, as an AP without a default route on br-lan never finds one.
pub(crate) const GUEST_GATEWAY_RETRY: Dur = Dur(30 * SECOND.0);
const GUEST_GATEWAY_MAX: Dur = Dur(10 * MINUTE.0);

pub(crate) struct GuestRuntime {
    pub(crate) nft: Option<NFTWatch>,
    /// The rules changed without the daemon.
    pub(crate) nft_wake: Receiver<()>,
    pub(crate) managed_vlans: bool,
    /// second possible configuration while the timer is armed
    other_guests: Option<Cfg>,

    pub(crate) bridge_retry: RetryDelay,
    pub(crate) vlan_pending: bool,

    pub(crate) dns: GuestDns,
    pub(crate) ap: Arc<dyn GuestAp>,
    pub(crate) portal: Option<PortalService>,
    /// the interfaces whose guests can log in
    pub(crate) ifaces: Vec<String>,

    /// the interfaces in the rules
    pub(crate) guests: Vec<String>,
    /// some of guests are from the rules of an earlier run
    pub(crate) inherited: bool,
    /// the settings of the rules
    pub(crate) policy: Guest,
    /// the AP has the rules of policy
    pub(crate) loaded: bool,
    /// of the radios (translate::vaps, openwrt::WifiState)
    sections: BTreeMap<String, String>,
    phys: BTreeMap<String, String>,
    /// the bindings were cleared, and the rules do not let guests in again yet
    cleared: bool,
    /// from `before` to `applied`
    applying: bool,

    /// the guest WLAN of each interface at the last reading
    on_air: BTreeMap<String, VAP>,
    /// guest WLANs that are on and had no interface name then
    starting: Vec<VAP>,
    /// the guest interfaces then
    live: Vec<String>,
    /// guest WLANs to disconnect once
    rejoin: Vec<GuestOwed>,
    /// the last sync failed
    pub(crate) failing: bool,
    /// for changed names, or to sync again
    pub(crate) next_look: Time,
    /// guest WLANs, see `wifi`
    known: Vec<VAP>,
    /// see `reloading` and `calm`
    settle_by: Time,
    /// since when netifd has the same names as UCI, zero = it does not
    settled_at: Time,
    /// see `reloading`
    undo_by: Time,
    /// since when netifd lags behind UCI, zero = it does not
    pub(crate) unsettled: Time,
    /// guest WLANs are kept off until the rules load
    pub(crate) waiting: bool,
    /// see `due`
    next_due: Time,
    /// their sections, for the log
    kept_off: Vec<String>,
    /// what the rules for the next start of the AP name (interfaces, VLANs),
    /// None = the AP does not have them
    pub(crate) boot: Option<(Vec<String>, Vec<String>)>,
    /// after a failure to save them
    next_boot: Time,

    /// the AP has nothing on a guest VLAN, see `sync_vlans`
    no_vlans: bool,
    /// for the next look at the guest VLANs
    next_vlans: Time,
    /// since when one of them waits, zero = none does
    vlans_wait: Time,
    /// what the log said last, by VLAN
    vlans_said: BTreeMap<String, String>,
    /// the VLANs whose guests were let in since the start
    vlans_open: BTreeSet<String>,
    /// when the rules were last found missing
    rules_gone: Time,

    /// the interface of the wireless uplink at the last reading
    station: String,
    /// zero = the guests' gateway is known
    pub(crate) gateway_retry: Time,
    /// until the next look for it
    gateway_wait: Dur,
    /// guests with a grant after the last refresh
    pub(crate) granted: BTreeSet<String>,
    /// the last refresh of the grants failed
    pub(crate) refresh_failed: bool,
    /// last failure logged by `sync`
    problem: String,
}

/// The guests of a WLAN are to be disconnected, until then. `done` are the
/// interfaces where that is over.
struct GuestOwed {
    vap: VAP,
    until: Time,
    done: Vec<String>,
}

/// What a sync leaves for the portal.
#[derive(Default)]
struct PortalWant {
    /// The rules are in place.
    loaded: bool,
    enabled: bool,
    redirect: String,
    login: String,
}

fn read(path: &Path) -> Result<String> {
    let b = std::fs::read(path).map_err(|e| Error::io("open", path, &e))?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

impl GuestRuntime {
    pub(crate) fn new(ap: Arc<dyn GuestAp>, mut portal: Option<PortalService>) -> GuestRuntime {
        if let Some(p) = &mut portal {
            let ap = Arc::clone(&ap);
            p.ssid = Some(Arc::new(move |mac: &str| ap.station_ssid(mac)));
        }
        GuestRuntime {
            nft: None,
            nft_wake: crossbeam_channel::never(),
            managed_vlans: false,
            other_guests: None,
            bridge_retry: RetryDelay::default(),
            vlan_pending: false,
            dns: GuestDns::default(),
            ap,
            portal,
            ifaces: Vec::new(),
            guests: Vec::new(),
            inherited: false,
            policy: Guest::default(),
            loaded: false,
            sections: BTreeMap::new(),
            phys: BTreeMap::new(),
            cleared: false,
            applying: false,
            on_air: BTreeMap::new(),
            starting: Vec::new(),
            live: Vec::new(),
            rejoin: Vec::new(),
            failing: false,
            next_look: Time::ZERO,
            known: Vec::new(),
            settle_by: Time::ZERO,
            settled_at: Time::ZERO,
            undo_by: Time::ZERO,
            unsettled: Time::ZERO,
            waiting: false,
            next_due: Time::ZERO,
            kept_off: Vec::new(),
            boot: None,
            next_boot: Time::ZERO,
            no_vlans: false,
            next_vlans: Time::ZERO,
            vlans_wait: Time::ZERO,
            vlans_said: BTreeMap::new(),
            vlans_open: BTreeSet::new(),
            rules_gone: Time::ZERO,
            station: String::new(),
            gateway_retry: Time::ZERO,
            gateway_wait: Dur::ZERO,
            granted: BTreeSet::new(),
            refresh_failed: false,
            problem: String::new(),
        }
    }

    /// Logins that wait for the main loop, None without a portal.
    pub(crate) fn requests(&self) -> Option<&Receiver<PortalRequest>> {
        self.portal.as_ref()?.requests.as_ref()
    }

    /// Reads the controller's settings. The guest WLANs that it has just
    /// taken away keep the last settings while they are on the air. The policy
    /// is as far as it is known when a file cannot be read.
    pub(crate) fn config(&mut self, c: &Core) -> (Guest, Result<Cfg>) {
        let mut path = c.cfg_path();
        let mut other = None;
        if c.apply {
            let active = active_path(&path);
            if self.applying {
                other = (active != path).then_some(active);
            } else if c.x.waiting_rollback {
                other = Some(snapshot_path(&path, TRIAL_FILE));
                path = active;
            } else if c.wait.waiting_for_radios && !c.x.s.rolled_back && active != path {
                // A new restriction can take effect while the radio read is owed.
                other = Some(std::mem::replace(&mut path, active));
            } else {
                path = active;
            }
        }
        let cfg = match read(&path) {
            Ok(text) => parse_cfg(&text),
            Err(e) => return (Guest::default(), Err(e)),
        };
        let mut g = guest_policy(&cfg);
        self.other_guests = None;
        if let Some(other) = other {
            match read(&other) {
                Ok(text) => {
                    let cfg = parse_cfg(&text);
                    let also = guest_policy(&cfg);
                    g = if self.applying { guest_union(also, g) } else { guest_union(g, also) };
                    self.other_guests = Some(cfg);
                }
                Err(e) if e.not_exist() => {}
                Err(e) => return (g, Err(e)),
            }
        }
        if g.devnames.is_empty() && !self.policy.devnames.is_empty() {
            g = self.policy.clone();
        }
        (g, Ok(cfg))
    }

    /// Reads which wifi-device each reported radio name stands for. This
    /// includes radios the controller has temporarily switched off.
    fn read_radios(&mut self) -> Result<()> {
        let snap = self.ap.collect()?;
        if snap.radios.is_empty() && snap.off_radios.is_empty() {
            bail!("The AP reported no radios");
        }
        let sections = snap.radio_sections();
        if sections.is_empty() && !snap.radios.is_empty() {
            bail!("The wifi-devices of the radios are not known");
        }
        let mut phys = BTreeMap::new();
        for x in &snap.radios {
            if !x.section.is_empty() {
                let phy =
                    if x.phy.is_empty() { self.phys.get(&x.section).cloned() } else { Some(x.phy.clone()) };
                phys.insert(x.section.clone(), phy.unwrap_or_default());
            }
        }
        self.sections = sections;
        self.phys = phys;
        Ok(())
    }

    /// The Wi-Fi restarts now. netifd still reports the old names for a
    /// while, so `names` gives up none until all have been as UCI has them for a
    /// moment (`calm`).
    pub(crate) fn reloading(&mut self) {
        let now = clock::now();
        self.settle_by = now + GUEST_SETTLE;
        self.undo_by = now + GUEST_UNDO;
        self.unsettled = Time::ZERO;
        self.settled_at = Time::ZERO;
    }

    /// Reads the interfaces and lists the guest WLANs: The controller's, and
    /// those it had before until neither UCI nor the air has them. A rollback can
    /// bring these back. Without any of them it reads nothing.
    fn wifi(&mut self, c: &Core, cfg: &Cfg) -> Result<(Option<WifiState>, Vec<VAP>)> {
        let rolled_back = c.x.s.rolled_back && !self.applying;
        // A restart after a rollback skips the rejected apply. Recover the
        // previous names from the installed rules before matching WLANs.
        if c.apply && !self.loaded && rolled_back {
            if let Some(t) = self.ap.guest_table()? {
                self.guests = union(&self.guests, &t.ifnames);
                self.inherited |= !t.ifnames.is_empty();
            }
        }
        let mut known = self.known.clone();
        for v in vaps(cfg, &self.sections) {
            // also when it is an ordinary WLAN now
            known.retain(|k| k.ssid != v.ssid || k.device != v.device);
            if v.guest {
                known.push(v);
            }
        }
        if let Some(other) = &self.other_guests {
            for v in vaps(other, &self.sections) {
                if v.guest && !known.contains(&v) {
                    known.push(v);
                }
            }
        }
        if known.is_empty() && self.guests.is_empty() {
            return Ok((None, Vec::new()));
        }
        let st = self.ap.wifi_state()?;
        if self.inherited && rolled_back {
            if st.no_radios() {
                bail!("waiting for the previous WLAN names");
            }
            known.extend(st.wlans(&self.guests));
            self.inherited = false;
        }
        let over = clock::now().after(self.undo_by);
        known.retain(|k| !over || st.has(k));
        self.known.clone_from(&known);
        Ok((Some(st), known))
    }

    /// Returns the interfaces for the guest rules, and whether one of them is on
    /// the air and has no rules yet.
    fn names(&mut self, c: &Core, cfg: &Cfg) -> Result<(Vec<String>, bool)> {
        let (st, vaps) = self.wifi(c, cfg)?;
        let (mut live, mut foreseen, mut settled) = (Vec::new(), Vec::new(), true);
        self.on_air = BTreeMap::new();
        self.starting = Vec::new();
        let now = clock::now();
        if let Some(st) = &st {
            (self.on_air, self.starting) = st.guest_bss(&vaps);
            let names = st.guest_ifnames(&vaps, &self.phys);
            (live, foreseen, settled) = (names.live, names.foreseen, names.settled);
            if st.station() != self.station {
                // The wireless uplink came or went, so the gateway of br-lan is on
                // another port soon. The rules name that port
                self.station = st.station().into();
                self.gateway_retry = now;
                self.gateway_wait = GUEST_SOON;
            }
        }
        let mut ifs = union(&live, &foreseen);
        // The names change without an apply too: By a schedule or by hand
        let moved = live != self.live;
        self.live.clone_from(&live);
        if (moved || !settled && self.unsettled.is_zero()) && !now.before(self.settle_by) {
            self.settle_by = now + GUEST_SETTLE;
        }
        if settled {
            self.unsettled = Time::ZERO;
            if moved || self.settled_at.is_zero() {
                self.settled_at = now;
            }
        } else {
            self.settled_at = Time::ZERO;
            if self.unsettled.is_zero() {
                self.unsettled = now;
            }
        }
        if self.loaded && st.as_ref().is_some_and(WifiState::no_radios) {
            ifs.clone_from(&self.guests); // netifd restarts and says nothing about the names
        } else if !self.calm() || c.wait.waiting_for_radios {
            // While a plan is owed, the WLANs on the air can still be those of
            // the settings before, also when the radios are back.
            ifs = union(&ifs, &self.guests);
        } else {
            if let Some(st) = &st {
                ifs = union(&ifs, &st.retained_guest_ifnames(&self.guests));
            }
            self.inherited = false;
        }
        if self.waiting {
            ifs = union(&ifs, &[GUEST_PROBE.to_string()]);
        }
        Ok((ifs, !subset(&live, &self.guests)))
    }

    /// The wait until the next look at the names.
    fn every(&self) -> Dur {
        if self.moving() || !self.calm() || !self.rejoin.is_empty() && !self.cleared {
            GUEST_SOON
        } else {
            GUEST_EVERY
        }
    }

    /// netifd lags behind UCI, and not for so long that it stays that way.
    fn moving(&self) -> bool {
        !self.unsettled.is_zero() && clock::since(self.unsettled) < GUEST_WATCH
    }

    /// Installs the rules. On an error `set_guest` has tried to cut `ifs` off.
    /// When that failed too, the AP has what it had before.
    fn load(&mut self, c: &Core, ifs: &[String], mut g: Guest) -> Result<()> {
        if ifs.is_empty() {
            self.dns = GuestDns::default();
            self.watch_nft(c, &[]); // The table is being retired.
        } else {
            self.resolve_guest(&mut g);
        }
        let (cleared, done) = self.ap.set_guest(ifs, &g);
        self.cleared |= cleared;
        let is = |mark| matches!(&done, Err(e) if e.is(mark));
        self.loaded = done.is_ok() || is(ERR_GUEST_GATEWAY);
        if self.loaded || !ifs.is_empty() && !is(ERR_GUEST_OPEN) {
            self.policy = g;
            self.in_rules(c, ifs);
        }
        // Without the gateway no guest gets a lease yet
        if !self.loaded || is(ERR_GUEST_GATEWAY) {
            self.cleared |= !self.rejoin.is_empty();
        } else if self.cleared {
            self.cleared = false;
            self.owe();
        }
        done
    }

    /// Notes the guest WLANs whose guests lost their bindings. They keep using
    /// their lease and would have no access until they renew it.
    fn owe(&mut self) {
        let until = clock::now() + GUEST_REJOIN;
        let old = std::mem::take(&mut self.rejoin).into_iter().map(|o| o.vap);
        for vap in old.chain(self.on_air.values().cloned()).chain(self.starting.iter().cloned()) {
            if !self.rejoin.iter().any(|o| o.vap == vap) {
                self.rejoin.push(GuestOwed { vap, until, done: Vec::new() });
            }
        }
    }

    /// Ends what `before` began, also when nothing was applied or it was
    /// rolled back. The time to disconnect guests starts now: A radar check can
    /// have taken longer.
    pub(crate) fn applied(&mut self) {
        if self.applying {
            self.applying = false;
            let until = clock::now() + GUEST_REJOIN;
            for o in &mut self.rejoin {
                o.until = until;
            }
        }
    }

    /// netifd has reported the same guest interfaces, as UCI has them, for
    /// `GUEST_CALM`, or there was no such time until `settle_by`. The kernel can
    /// rename an interface later than netifd reports it, and with some drivers the
    /// stations stay associated meanwhile.
    fn calm(&self) -> bool {
        let now = clock::now();
        !self.settled_at.is_zero() && now.since(self.settled_at) >= GUEST_CALM || !now.before(self.settle_by)
    }

    /// Makes the guests rejoin once after their DHCP bindings were cleared,
    /// when no apply is under way and the names have settled: A station that
    /// rejoins before a rename can get its lease where no rule sees it. Until
    /// `GUEST_REJOIN` a WLAN waits for its interface name, and for hostapd to have
    /// it.
    fn disconnect(&mut self) {
        if self.rejoin.is_empty() || self.applying || self.cleared || !self.loaded || !self.calm() {
            return;
        }
        let (mut n, mut notes) = (0, Vec::new());
        for mut o in std::mem::take(&mut self.rejoin) {
            let late = !clock::now().before(o.until);
            let (mut wait, mut off) = (false, true);
            for (iface, _) in self.on_air.iter().filter(|(_, on)| **on == o.vap) {
                off = false;
                if o.done.contains(iface) {
                    continue;
                }
                let (k, done) = self.ap.kick_guests(iface, &o.vap.ssid, "");
                n = k.saturating_add(n);
                if let Err(e) = done {
                    if !late && (e.is(ERR_GUEST_NOT_SERVED) || e.is(ERR_GUEST_OTHER_SSID)) {
                        wait = true;
                        continue;
                    }
                    notes.push(format!("{iface}: {e}"));
                }
                o.done.push(iface.clone());
            }
            let starting = off && self.starting.contains(&o.vap);
            if wait || starting && !late {
                self.rejoin.push(o);
            } else if starting {
                notes.push(format!("{}: no interface name in time", quote(&o.vap.ssid)));
            } else if off {
                notes.push(format!("{}: off or gone", quote(&o.vap.ssid)));
            }
        }
        notes.sort();
        let why = notes.join(", ");
        let kicked = format!("{n} guests disconnected to ask for a lease again");
        match (n, why.as_str()) {
            (0, "") => {}
            (0, _) => log!("GUEST: The DHCP bindings were cleared, nobody was disconnected ({why})"),
            (_, "") => log!("GUEST: The DHCP bindings were cleared, {kicked}"),
            _ => log!("GUEST: The DHCP bindings were cleared, {kicked} ({why})"),
        }
    }

    /// Notes the interfaces that the rules name now.
    fn in_rules(&mut self, c: &Core, ifs: &[String]) {
        if ifs != self.guests {
            log!("GUEST: The rules name {} now, before {}", list(ifs), list(&self.guests));
        }
        self.guests = ifs.to_vec();
        self.watch_nft(c, ifs);
    }

    pub(crate) fn watch_nft(&mut self, c: &Core, ifs: &[String]) {
        if let Some(nft) = &self.nft {
            let portal = self.policy.portal && !self.policy.vlans.is_empty();
            let other = self.managed_vlans || c.opts.mesh_uplink || !c.mesh_element.is_empty();
            self.nft_wake = nft.update(ifs, portal, other);
        }
    }

    /// Follows every sync_ap. When that found no radios, rules that are loaded
    /// stay as they are, with their bindings and grants, until the next plan. After
    /// a start there are none yet: They are tried again every `GUEST_RETRY`, as the
    /// next plan can take longer.
    pub(crate) fn synced(&mut self, c: &mut Core) {
        if !c.wait.waiting_for_radios {
            self.sync(c);
        } else if c.apply && !self.loaded {
            self.keeps(c);
            self.failing = true;
            self.next_look = clock::now() + GUEST_RETRY;
        }
        self.watch_nft(c, &self.guests.clone());
    }

    /// While a plan is owed, rules that this run has not loaded stay. Their
    /// guest WLANs can be on the air, though the controller has none of them any
    /// more. Their names count as known from then on. Without a table, or with the
    /// one from the start of the AP, there is nothing to lose.
    fn keeps(&mut self, c: &Core) -> bool {
        if !c.wait.waiting_for_radios || self.loaded {
            return false;
        }
        match self.ap.guest_table() {
            Err(_) => true,
            Ok(None) => false,
            Ok(Some(t)) => {
                self.guests = union(&self.guests, &t.ifnames);
                self.inherited |= !t.ifnames.is_empty();
                !t.closed
            }
        }
    }

    /// Finds the WLANs behind the names of an earlier run while they are still
    /// there. A rollback can bring them back.
    fn learn(&mut self) {
        if !self.inherited {
            return;
        }
        if let Ok(st) = self.ap.wifi_state() {
            self.known.extend(st.wlans(&self.guests));
            self.inherited = false;
        }
    }

    /// Loads the rules ahead of an apply of `p`: For the guest interfaces
    /// there are and for the names that guest WLANs get by it. When these can
    /// neither get their rules nor be cut off, `p` keeps those guest WLANs off that
    /// it would bring on the air, until the rules load, and this returns true.
    /// No guest is disconnected until `applied`.
    pub(crate) fn before(&mut self, c: &mut Core, p: &mut Plan) -> bool {
        self.applying = true;
        self.reloading();
        self.learn();
        let (g, cfg) = self.config(c);
        if cfg.is_ok() && g.devnames.is_empty() {
            return false;
        }
        let read = cfg.and_then(|cfg| {
            self.read_radios()?;
            self.wifi(c, &cfg)
        });
        let (st, vaps) = match read {
            Ok((Some(st), vaps)) => (st, vaps),
            Ok((None, _)) => return false,
            Err(e) => {
                self.unreadable(c, false, &g, &e);
                p.no_radios = true; // retry the plan when the interfaces can be read
                return false;
            }
        };
        (self.on_air, self.starting) = st.guest_bss(&vaps);
        let names = st.guest_ifnames(&vaps, &self.phys);
        let mut ifs = st.guest_ifnames_after(&p.ops, &vaps, &self.phys);
        for more in [&names.foreseen, &names.live, &self.guests] {
            ifs = union(&ifs, more);
        }
        if ifs.is_empty() || self.current(&g) && ifs == self.guests {
            return false;
        }
        let done = self.load(c, &ifs, g);
        if self.loaded {
            self.kept_off.clear();
            return false;
        }
        let Err(e) = done else { return false };
        self.failed(false, format!("GUEST FAILED: {e}"));
        if !e.is(ERR_GUEST_OPEN) || !self.ap.guest_bridge() {
            return false;
        }
        let secs = st.uncovered(&p.ops, &vaps, &self.phys, &self.guests);
        for sec in &secs {
            p.required_aps.remove(sec);
            let key = format!("wireless.{sec}.disabled");
            p.ops.retain(|op| op.key != key);
            if !st.off(sec) {
                p.ops.push(Op::set(key, "1", ""));
            }
            p.schedules.retain(|s| s.section != *sec);
        }
        let kept = !secs.is_empty();
        if kept {
            sort_ops(&mut p.ops);
            self.waiting = true;
            self.next_due = Time::ZERO;
            if secs != self.kept_off {
                log!("GUEST: {} stay off: Their rules cannot be loaded, and they could not be cut off either. They are switched on when the rules load", list(&secs));
            }
        }
        self.kept_off = secs;
        kept
    }

    /// The rules load again, so the guest WLANs that were kept off can go on.
    /// When that apply fails, the next one is due after `GUEST_UNDO`.
    pub(crate) fn due(&mut self, c: &mut Core) -> bool {
        let x = &mut c.x;
        if self.vlan_pending && self.check_bridge(true) {
            self.vlan_pending = false;
            // Existing bridges still need local protection during a refusal.
            // Only a settled plan can add the WLANs that were deferred.
            if !x.s.rolled_back && !x.waiting_rollback {
                return true;
            }
        }
        let now = clock::now();
        if x.s.awaiting_replacement()
            || x.waiting_rollback
            || !self.waiting
            || !self.loaded
            || now.before(self.next_due)
        {
            return false;
        }
        self.next_due = now + GUEST_UNDO;
        // Keep one delayed retry if the first apply after the guest rules
        // recovered rolled back. A controller outage has its own retry.
        if x.s.rolled_back {
            if !x.s.adopted || !x.recover_after.is_zero() || x.s.retry_after != 0 {
                return false;
            }
            x.retrying = true;
            self.waiting = false;
        }
        true
    }

    /// The rules on the AP are those of `g`.
    fn current(&self, g: &Guest) -> bool {
        if !self.loaded {
            return false;
        }
        if g.portal_host != self.dns.name {
            return *g == self.policy;
        }
        let g = Guest { portal_ips: self.dns.ips.clone(), pre_ips: self.dns.pre.clone(), ..g.clone() };
        g == self.policy
    }

    /// An error hides the settings or the interfaces. Rules of the same
    /// settings stay. Otherwise the guest interfaces known from before are cut
    /// off until a retry works.
    fn unreadable(&mut self, c: &Core, retry: bool, g: &Guest, e: &Error) {
        self.failed(retry, format!("guest: {e}"));
        if !c.apply {
            return;
        }
        self.failing = true;
        self.next_look = clock::now() + GUEST_RETRY;
        if self.keeps(c) || self.guests.is_empty() {
            return;
        }
        let held = (c.x.s.rolled_back || c.x.waiting_rollback) && !self.applying;
        if !held && self.current(g) {
            return;
        }
        // Preserve the previous run's policy and leases only while the table
        // still covers every name, even if the saved policy matches.
        if held && (self.current(g) || self.inherited && foreign(&self.guests, g)) {
            if let Ok(Some(t)) = self.ap.guest_table() {
                if !t.closed && subset(&self.guests, &t.ifnames) {
                    return;
                }
            }
        }
        self.loaded = false;
        if let Err(e) = self.ap.close_guest(&self.guests) {
            self.failed(retry, format!("GUEST FAILED: Cutting the guests off: {e}"));
        }
    }

    /// Gives the loaded rules the present names of the guest interfaces.
    /// The other rules and the DHCP bindings stay as they are. Rules that failed
    /// to load are loaded.
    fn track(&mut self, c: &Core) -> bool {
        let (g, cfg) = self.config(c);
        let Ok(cfg) = cfg else { return false };
        if !c.apply {
            return false;
        }
        let Ok((ifs, fresh)) = self.names(c, &cfg) else { return false }; // the names in force stay
        let changed = self.rename(c, &ifs, g, fresh);
        self.disconnect();
        changed
    }

    fn rename(&mut self, c: &Core, ifs: &[String], g: Guest, fresh: bool) -> bool {
        if ifs == self.guests && (self.loaded || ifs.is_empty()) || foreign(ifs, &g) {
            return false;
        }
        if self.loaded && !self.guests.is_empty() {
            match self.ap.set_guest_ifs(ifs, fresh) {
                Ok(()) => {
                    self.in_rules(c, ifs);
                    if !fresh {
                        return true;
                    }
                    // the learned sets are empty: load adds the known servers again
                    self.cleared = true;
                }
                Err(e) => self.failed(true, format!("GUEST FAILED: {e}")),
            }
        }
        if ifs.is_empty() {
            return true; // sync removes the table. A rollback may need it until then
        }
        if let (Err(e), false) = (self.load(c, ifs, g), self.loaded) {
            self.failed(true, format!("GUEST FAILED: {e}"));
        }
        true
    }

    /// Waits for `d` while the Wi-Fi restarts and tracks the names.
    pub(crate) fn follow(&mut self, c: &Core, mut d: Dur) {
        let end = clock::now() + d;
        while d > Dur::ZERO && clock::now().before(end) {
            clock::sleep(d.min(SECOND));
            self.track(c);
            d -= SECOND;
        }
    }

    /// Adds the names from before an apply, ahead of its rollback.
    pub(crate) fn restore(&mut self, c: &Core, names: &[String]) {
        self.reloading();
        self.rename(c, &union(&self.guests, names), self.policy.clone(), false);
    }

    /// Runs from `tick`. It tries a failed sync again and follows names that
    /// change without the daemon (a WLAN schedule, a Wi-Fi restart by hand).
    fn look(&mut self, c: &mut Core) {
        if !c.apply || clock::now().before(self.next_look) {
            return;
        }
        if self.failing || self.dns_changed() || self.track(c) {
            self.sync_guests(c, true); // a new interface may need the gateway or a VLAN
            self.refresh_grants(c, false);
        }
        if !self.failing {
            self.next_look = clock::now() + self.every();
        }
        self.save_boot();
    }

    /// Keeps the rules for the next start of the AP at the names that the
    /// guest interfaces have, once these have settled, or when they do not.
    pub(crate) fn save_boot(&mut self) {
        let saved =
            matches!(&self.boot, Some((ifs, vlans)) if *ifs == self.guests && *vlans == self.policy.vlans);
        if saved || !self.loaded || !self.calm() || self.moving() || clock::now().before(self.next_boot) {
            return;
        }
        if let Err(e) = self.ap.save_guest_boot(&self.guests, &self.policy) {
            log!("GUEST: The rules for the next start of the AP are not saved: {e}");
            self.next_boot = clock::now() + GUEST_BOOT_RETRY;
            return;
        }
        self.boot = Some((self.guests.clone(), self.policy.vlans.clone()));
    }

    /// Brings the AP's side of the portal in line on the guest VLANs: Its
    /// protection, its address and whether guests are let in. It follows each load of
    /// the rules, and runs from `tick`, as a lease can end and a network reload can
    /// take the address away. One VLAN that waits says nothing about other guests.
    /// It returns false when there was nothing to look at.
    pub(crate) fn sync_vlans(&mut self, c: &Core) -> bool {
        if !c.apply {
            return false;
        }
        let none = self.guests.is_empty();
        self.next_vlans = clock::now() + GUEST_EVERY;
        if !self.vlan_pending {
            self.check_bridge(false);
        }
        if !self.loaded {
            return false;
        }
        let no_vlans = none || self.policy.vlans.is_empty();
        let (state, done) = if no_vlans && self.no_vlans {
            if none {
                return false;
            }
            match self.ap.guest_table() {
                Err(_) => return true,
                Ok(Some(t)) if !t.closed => return true,
                Ok(_) => (Vec::new(), Err(Error::mark(ERR_GUEST_RULES))),
            }
        } else {
            // without the guest WLANs that were there
            let mut g = if none { Guest::default() } else { self.policy.clone() };
            let controller = inform::inform_ip(&c.x.s.inform_url).unwrap_or_default();
            g.hosts.extend(g.portal_ips.iter().chain(&g.pre_ips).map(ToString::to_string));
            let (state, done) = self.ap.guest_vlans(&g, &controller);
            self.no_vlans = done.is_ok() && no_vlans;
            (state, done)
        };
        let mut said = BTreeMap::new();
        let mut waits = false;
        if let Err(e) = done {
            waits = true;
            let mut text = format!("GUEST FAILED: {e}");
            if e.is(ERR_GUEST_RULES) {
                text.push_str(&self.rules_missing());
            }
            said.insert(String::new(), text);
        }
        let mut open = BTreeSet::new();
        for s in &state {
            if self.vlans_open.contains(&s.id) || s.problem.is_empty() {
                open.insert(s.id.clone());
            }
            let text = if s.problem.is_empty() {
                if !self.vlans_open.contains(&s.id) && self.vlans_said.contains_key(&s.id) {
                    self.rejoin_vlan(&s.id);
                }
                let addr = s.addr.as_ref().map_or_else(|| "invalid Prefix".into(), ToString::to_string);
                format!(
                    "GUEST: Guests on VLAN {} can use the portal, the AP has the address {addr} there",
                    s.id
                )
            } else {
                waits = true;
                format!("GUEST: Guests on VLAN {} are cut off: {}", s.id, s.problem)
            };
            said.insert(s.id.clone(), text);
        }
        for (id, text) in &said {
            if self.vlans_said.get(id) != Some(text) {
                log!("{text}");
            }
        }
        self.vlans_said = said;
        self.vlans_open = open;
        let now = clock::now();
        if !waits {
            self.vlans_wait = Time::ZERO;
        } else if self.vlans_wait.is_zero() {
            self.vlans_wait = now;
        }
        let soon = waits && now.since(self.vlans_wait) < GUEST_WATCH;
        self.next_vlans = now + if soon { GUEST_SOON } else { GUEST_EVERY };
        true
    }

    /// `look` loads the rules again, which can take a while. Rules that are there
    /// have the bindings of the guests on br-lan: One reading can have failed.
    /// Returns what the log is to say about it.
    fn rules_missing(&mut self) -> String {
        let now = clock::now();
        self.loaded = false;
        self.failing = true;
        self.next_look = now;
        if now.since(self.rules_gone) < GUEST_RETRY {
            self.next_look = now + GUEST_RETRY;
        }
        self.rules_gone = now;
        if let Ok(None) = self.ap.guest_table() {
            if let Err(e) = self.ap.close_guest(&self.guests) {
                return format!("; cutting the guests off: {e}");
            }
        }
        String::new()
    }

    /// Disconnects the stations of a VLAN whose guests are let in for the
    /// first time after a wait, for example at the start of the AP. They got no
    /// address meanwhile, and some clients take minutes to ask again. Nobody has a
    /// login there yet.
    fn rejoin_vlan(&self, id: &str) {
        let n: usize = self.on_air.iter().map(|(iface, v)| self.ap.kick_guests(iface, &v.ssid, id).0).sum();
        if n > 0 {
            log!("GUEST: {n} guests on VLAN {id} disconnected to ask for an address again");
        }
    }

    /// Runs every two seconds between informs.
    pub(crate) fn tick(&mut self, c: &mut Core) {
        self.refresh_grants(c, false);
        if !self.gateway_retry.is_zero() && !clock::now().before(self.gateway_retry) {
            // Only look at first. Loading the rules again would interrupt the
            // guests of other bridges for nothing.
            if self.ap.guest_gateway(&self.guests).is_ok() {
                self.sync_guests(c, true);
            }
            if !self.gateway_retry.is_zero() {
                self.gateway_wait = (self.gateway_wait * 2).min(GUEST_GATEWAY_MAX);
                self.gateway_retry = clock::now() + self.gateway_wait;
            }
            // The look can take three seconds, and a grant lasts six
            self.refresh_grants(c, false);
        }
        if !clock::now().before(self.next_vlans) && self.sync_vlans(c) {
            self.refresh_grants(c, false); // for the same reason
        }
        self.look(c);
    }

    /// Logs a failure of `sync`. A retry logs the same one only once.
    fn failed(&mut self, retry: bool, msg: String) {
        if !retry || msg != self.problem {
            log!("{msg}");
        }
        self.problem = msg;
    }

    /// The guest policy sometimes needs restoring without a UCI change.
    /// A fresh full configuration can confirm the cached bytes after removal.
    pub(crate) fn after_reply(&mut self, c: &mut Core, o: &Outcome) {
        // A handler captures its token and queue. Retire both before the
        // inform loop can accept a request validated under the old token.
        if let Some(p) = self.portal.as_mut().filter(|p| !o.reset && p.token != c.x.s.guest_token) {
            let active = p.running();
            if active {
                p.stop();
            }
            p.token.clone_from(&c.x.s.guest_token);
            if active && !p.token.is_empty() {
                p.configure(true);
            }
        }
        if o.reset {
            if !self.ifaces.is_empty() {
                self.clear_grants();
            }
            self.ifaces.clear();
            self.gateway_retry = Time::ZERO;
            if let Some(p) = &mut self.portal {
                p.stop();
            }
        } else if o.guest_config_confirmed {
            self.sync(c);
        } else if let Some(p) = &mut self.portal {
            // Retry the listener alone after a bind failure.
            if !p.retry_at.is_zero() && !clock::now().before(p.retry_at) {
                p.configure(c.apply && c.x.s.adopted && c.x.s.system_cfg_n > 0);
            }
        }
    }

    /// The remote AP lost its runtime rules. In log-only mode there were no rules
    /// from this daemon to restore.
    pub(crate) fn after_reboot(&mut self, c: &mut Core) {
        if c.apply {
            self.loaded = false;
            self.sync(c);
        }
    }

    /// Installs guest restrictions and replays unexpired grants only in
    /// apply mode. A failed policy update closes the redirect listener.
    pub(crate) fn sync(&mut self, c: &mut Core) {
        self.sync_guests(c, false);
    }

    pub(crate) fn sync_guests(&mut self, c: &mut Core, retry: bool) {
        let ifaces = std::mem::take(&mut self.ifaces);
        let Some(want) = self.sync_rules(c, retry) else {
            self.ifaces = ifaces;
            return;
        };
        if let Some(p) = &mut self.portal {
            if p.login_url != want.login {
                p.stop(); // the callback handler captures the login URL
                p.login_url = want.login;
            }
            p.portal_url = want.redirect;
            p.configure(want.enabled);
        }
        if want.loaded {
            self.sync_vlans(c); // last: It can take seconds, and other guests have their access back by now
        }
    }

    /// At the start of the daemon. The rules of the run before send a guest on a
    /// VLAN to the redirector already, and the first plan can take a while. The
    /// callback waits for the rules of this run.
    pub(crate) fn redirect_first(&mut self, c: &Core, t: &GuestTable) {
        let Some(p) = self.portal.as_mut().filter(|p| !p.token.is_empty()) else { return };
        let Ok(cfg) = read(&active_path(&c.cfg_path())) else { return };
        let g = guest_policy(&parse_cfg(&cfg));
        if t.closed || t.ifnames.is_empty() || !portal_on(c, &g) || g.vlans.is_empty() {
            return;
        }
        p.portal_url = g.portal_url;
        if let Err(e) = p.redirect() {
            log!("PORTAL: {e}"); // configure tries again
        }
    }

    /// Returns None when the portal stays as it is.
    fn sync_rules(&mut self, c: &mut Core, retry: bool) -> Option<PortalWant> {
        let off = || Some(PortalWant::default());
        let (g, cfg) = self.config(c);
        if matches!(&cfg, Err(e) if e.not_exist()) {
            return off(); // no settings yet
        }
        let names = cfg.and_then(|cfg| {
            if !g.devnames.is_empty() {
                self.read_radios()?;
            }
            self.names(c, &cfg)
        });
        let ifs = match names {
            Ok((ifs, _)) => ifs,
            Err(e) => {
                // The rules in place still serve the guests of other bridges
                let unchanged = retry && self.current(&g);
                self.unreadable(c, retry, &g, &e);
                return if unchanged { None } else { off() };
            }
        };
        if !c.apply {
            log!("GUEST (log-only): guest interfaces {}", list(&ifs));
            return off();
        }
        self.failing = true;
        self.next_look = clock::now() + GUEST_RETRY;
        if c.wait.waiting_for_radios && !self.loaded {
            c.wait.enterprise_next = Time::ZERO; // the plan first
        }
        if self.keeps(c) || foreign(&ifs, &g) {
            return off();
        }
        let done = self.load(c, &ifs, g.clone());
        self.disconnect();
        let mut waiting = false;
        match &done {
            Ok(()) => self.gateway_retry = Time::ZERO,
            Err(e) if e.is(ERR_GUEST_GATEWAY) => {
                waiting = true;
                if !retry || self.gateway_wait == Dur::ZERO {
                    self.gateway_wait = GUEST_GATEWAY_RETRY;
                }
                self.gateway_retry = clock::now() + self.gateway_wait;
                self.failed(retry, format!("GUEST: Guests on the shared LAN are cut off: {ERR_GUEST_GATEWAY}. Looking for it again in 30 s, then less often"));
            }
            Err(e) => {
                self.failed(retry, format!("GUEST FAILED: {e}"));
                return off();
            }
        }
        self.failing = false;
        self.next_look = clock::now() + self.every();
        let mut want = PortalWant { loaded: true, ..PortalWant::default() };
        if portal_on(c, &g) && !ifs.is_empty() {
            if let Some(p) = &mut self.portal {
                p.token.clone_from(&c.x.s.guest_token);
                want.enabled = !p.token.is_empty();
                want.login.clone_from(&g.portal_url);
                if !g.vlans.is_empty() {
                    want.redirect.clone_from(&g.portal_url);
                }
            }
            self.ifaces.clone_from(&ifs);
            self.refresh_grants(c, false);
        }
        if !ifs.is_empty() && !waiting {
            log!(
                "GUEST: restrictions on {} (blocked {}; guest DNS in the network of the AP -> forwarder on the AP)",
                list(&ifs),
                list(&g.restricted)
            );
        }
        Some(want)
    }
}

fn portal_on(c: &Core, g: &Guest) -> bool {
    c.apply && c.x.s.adopted && c.x.s.system_cfg_n > 0 && g.portal
}

/// The rules for `ifs` are from an earlier run, and there are no guest
/// settings now (see `config`). New rules would not block the LAN, so the old ones
/// stay while `ifs` are left.
fn foreign(ifs: &[String], g: &Guest) -> bool {
    !ifs.is_empty() && g.devnames.is_empty()
}

fn subset(a: &[String], b: &[String]) -> bool {
    a.iter().all(|s| b.contains(s))
}

/// Merges name lists, sorted and without doubles.
pub(crate) fn union(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = [a, b].concat();
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
#[path = "guest_rejoin_tests.rs"]
mod rejoin_tests;
#[cfg(test)]
#[path = "guest_sim_tests.rs"]
mod sim_tests;
#[cfg(test)]
#[path = "guest_tests.rs"]
pub(crate) mod tests;
