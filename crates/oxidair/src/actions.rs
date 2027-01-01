// SPDX-License-Identifier: GPL-2.0-or-later

//! What the controller asks of the AP besides its settings.

use crate::daemon::Daemon;
use crate::guest_binding::ERR_NO_GUEST;
use base::clock::SECOND;
use base::{clock, log, text::list, Dur, Time};
use device::Action;
use openwrt::{Client, ClockGuard, ClockRepair};
use std::sync::Arc;

impl Daemon {
    /// Carries out a controller action on the real AP.
    pub(crate) fn run_action(&mut self, ap: &Arc<Client>, action: &Action) {
        match action {
            Action::MeshHalt(seconds) => {
                if self.core.apply && self.core.opts.mesh_uplink {
                    if let Err(e) = ap.pause_mesh(*seconds) {
                        log!("mesh-halt: {e}");
                    }
                }
            }
            Action::GuestAuth(mac) => self.guest_auth(mac),
            Action::GuestUnauth(mac) => self.guests.revoke(&mut self.core, mac),
            Action::Unblock(mac) => {
                log!("UNBLOCK: {mac}");
                if let Err(e) = ap.unblock(std::slice::from_ref(mac)) {
                    log!("unblock: {e}");
                }
            }
            Action::Kick(mac) => {
                log!("KICK: disconnecting {mac} (Reconnect from the controller)");
                if let Err(e) = ap.kick(mac) {
                    log!("kick: {e}");
                }
            }
            Action::Scan | Action::SpectrumScan => {
                log!("SCAN: {action} requested by the controller (radios leave their channel for a few seconds)");
                self.scans.start(ap, true, *action == Action::SpectrumScan);
            }
            Action::Led(_) | Action::Locate(false) => self.led_update(ap),
            Action::Locate(true) => {
                self.led_update(ap);
                if !self.core.opts.locate_beep_on {
                    return;
                }
                match ap.beep() {
                    Err(e) => log!("locate beep: {e}"),
                    Ok(true) => log!("locate: beeping"),
                    Ok(false) => {}
                }
            }
            Action::Block => {
                let blocked = &self.core.x.s.blocked;
                log!("BLOCK: {} client(s) blocked: {}", blocked.len(), list(blocked));
                if let Err(e) = ap.enforce_blocked(blocked) {
                    log!("block: {e}");
                }
            }
            Action::Reboot => {
                log!("RESTART: rebooting the AP (requested by the controller)");
                if let Err(e) = ap.reboot() {
                    log!("reboot: {e}");
                    return;
                }
                if let Some(p) = &mut self.guests.portal {
                    p.stop();
                }
                if self.wait_for_ap(ap) {
                    self.guests.after_reboot(&mut self.core);
                }
            }
        }
    }

    fn guest_auth(&mut self, mac: &str) {
        if !self.core.apply {
            return;
        }
        let end = self.core.x.s.guests.get(mac).copied().unwrap_or(0);
        if let Err(e) = self.guests.bind(&mut self.core, mac, end) {
            log!("authorize guest: {e}");
            // A failed read or nft run does not end a login that is bound
            let gone = e.is(ERR_NO_GUEST);
            let s = &mut self.core.x.s;
            if gone || s.guest_bindings.get(mac).is_none_or(String::is_empty) {
                s.guests.remove(mac);
                s.guest_bindings.remove(mac);
            }
            self.guests.refresh_grants(&mut self.core, gone);
        }
        self.guests.save_bindings(&self.core);
    }

    /// Pauses informing while the AP reboots (a real AP goes quiet too), then
    /// re-applies the LED state.
    fn wait_for_ap(&mut self, ap: &Client) -> bool {
        clock::sleep(Dur::secs(20));
        let deadline = clock::now() + Dur::secs(5 * 60);
        while clock::now().before(deadline) {
            if let Ok(s) = ap.collect() {
                log!("AP back after reboot (uptime {}s)", s.uptime);
                self.core.x.boot = clock::now() - Dur::secs(s.uptime);
                self.led_update(ap);
                return true;
            }
            clock::sleep(Dur::secs(5));
        }
        log!("AP not back 5 min after reboot; resuming informs anyway");
        false
    }
}

/// Compares the AP's clock with the controller's (from the reply just
/// received) and repairs it when they are too far apart: see openwrt's
/// `ClockGuard`.
pub(crate) fn check_clock(ap: &Client, g: &mut ClockGuard, server: Time) {
    let got = clock::now();
    let Ok(ap_time) = ap.clock() else { return };
    let server = server + clock::since(got);
    let offset = ap_time.since(server).round(SECOND);
    match g.next(offset, got) {
        Some(ClockRepair::Restart) => {
            log!("CLOCK: the AP's clock differs from the controller's by {offset}: restarting the time service");
            if let Err(e) = ap.restart_time_service() {
                log!("CLOCK: restarting the time service: {e}");
            }
        }
        Some(ClockRepair::Set) => {
            log!("CLOCK: still {offset} off after restarting the time service (no NTP server reachable?): setting the controller's time");
            if let Err(e) = ap.set_clock(server) {
                log!("CLOCK: setting the time: {e}");
            }
        }
        None => {}
    }
}
