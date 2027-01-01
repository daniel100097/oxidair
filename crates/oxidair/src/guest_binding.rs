// SPDX-License-Identifier: GPL-2.0-or-later

//! Binds a login to the association, the interface and the address of the guest.

use crate::daemon::Core;
use crate::guest::GuestRuntime;
use crate::portal::{PortalRequest, PORTAL_GUESTS};
use base::clock::{self, SECOND};
use base::{bail, log, Error, Result, Time};
use openwrt::GuestGrant;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// The guest has no usable association now. Other errors of `bind` say nothing
/// about the guest.
pub(crate) const ERR_NO_GUEST: &str = "No matching guest association";

/// A login that is new or extended.
struct Login<'a> {
    mac: &'a str,
    end: i64,
    /// The address that the browser asked from.
    peer: Option<Ipv4Addr>,
    /// The MAC that the connection came from, if known.
    sender: Option<&'a str>,
}

/// Whether a binding (`GuestStation::id`) ends in this address.
fn bound_to(binding: &str, ip: Ipv4Addr) -> bool {
    binding.rsplit_once('/').is_some_and(|(_, at)| at == ip.to_string())
}

impl GuestRuntime {
    /// Only the inform loop touches the session or replaces the firewall set.
    /// Duplicate callbacks never extend a lease or rebind a previous login. One
    /// for a login whose grant could not be renewed has to come again.
    pub(crate) fn authorize(&mut self, c: &mut Core, req: PortalRequest) {
        let s = &mut c.x.s;
        let mac = &req.guest.mac;
        let bound = s.guest_bindings.get(mac).map_or("", String::as_str);
        let here = bound_to(bound, req.peer);
        if req.sender.as_ref() == Some(mac) && !bound.is_empty() && !here {
            // A login stays with its address (keeps), and this guest has
            // another one now
            s.guests.remove(mac);
            s.guest_bindings.remove(mac);
        }
        let known = s.guests.get(mac).is_some_and(|end| *end >= req.guest.expire);
        if !c.apply || self.ifaces.is_empty() || known && !(self.granted.contains(mac) && here) {
            return req.answer(false);
        }
        // Out of the runtime while it calls back into it
        let Some(mut portal) = self.portal.take() else { return req.answer(false) };
        portal.authorize(c, req, |c, req| {
            let sender = req.sender.as_deref();
            self.bind_login(
                c,
                Some(&Login { mac: &req.guest.mac, end: req.guest.expire, peer: Some(req.peer), sender }),
            )
        });
        self.portal = Some(portal);
    }

    #[expect(clippy::unused_self, reason = "the bindings are its own, only the file is the session's")]
    pub(crate) fn save_bindings(&self, c: &Core) {
        if let Err(e) = c.x.s.save(c.state_path()) {
            log!("saving guest bindings: {e}");
        }
    }

    pub(crate) fn clear_grants(&self) {
        if let Err(e) = self.ap.set_guest_grants(&BTreeMap::new()) {
            log!("clearing guest grants: {e}");
        }
    }

    /// A failed refresh keeps the stored guests: Their firewall grants lapse
    /// within seconds and the next refresh that works restores them. With `force`
    /// (a guest was removed) a failure closes all grants at once.
    pub(crate) fn refresh_grants(&mut self, c: &mut Core, force: bool) {
        if !c.apply || self.ifaces.is_empty() || !force && c.x.s.guests.is_empty() {
            return;
        }
        let failed = self.bind_login(c, None).err();
        if let Some(e) = &failed {
            if !self.refresh_failed {
                log!("refreshing guest grants: {e} (trying again every 2 s)");
            }
            self.granted.clear();
            if force {
                self.clear_grants();
            }
        }
        self.refresh_failed = failed.is_some();
    }

    /// Only an explicit controller authorization or a verified browser callback
    /// can introduce a new binding. A refresh only retains exact matches.
    pub(crate) fn bind(&mut self, c: &mut Core, mac: &str, end: i64) -> Result<()> {
        self.bind_login(c, Some(&Login { mac, end, peer: None, sender: None }))
    }

    fn bind_login(&mut self, c: &mut Core, new: Option<&Login<'_>>) -> Result<()> {
        if !c.apply || !c.x.s.adopted || self.ifaces.is_empty() {
            bail!("guest policy inactive");
        }
        let (live, up) = self.ap.guest_stations()?;
        let now = clock::now();
        let too_short = |end: i64| Time::unix(end).since(now) < SECOND;
        let s = &mut c.x.s;
        let mut grants: BTreeMap<String, GuestGrant> = BTreeMap::new();
        // Guests of an interface that is down for now, for example while its
        // radio restarts, and guests on br-lan that the AP has no neighbour entry
        // for. The kernel drops these when the AP loses its address for a moment, as
        // it does when it changes from the cable to a wireless uplink. They get no
        // grant and keep their login.
        let mut down: BTreeSet<String> = BTreeSet::new();
        for (m, &expiry) in &s.guests {
            if too_short(expiry) {
                continue;
            }
            let binding = s.guest_bindings.get(m).map_or("", String::as_str);
            if let Some(st) = live.get(m) {
                if let Some(same) = st.keeps(binding).filter(|_| self.ifaces.contains(&st.iface)) {
                    if st.missing {
                        down.insert(m.clone());
                    } else {
                        grants.insert(m.clone(), GuestGrant { station: same, end: Time::unix(expiry) });
                    }
                }
            } else {
                let iface = binding.split_once('/').map_or(binding, |(iface, _)| iface);
                if self.ifaces.iter().any(|i| i == iface) && !up.iter().any(|i| i == iface) {
                    down.insert(m.clone());
                }
            }
        }
        if let Some(new) = new {
            let own = new.sender == Some(new.mac);
            let Some(st) = live.get(new.mac) else {
                if down.contains(new.mac) {
                    bail!("The guest's interface is down");
                }
                return Err(Error::mark(ERR_NO_GUEST));
            };
            if down.contains(new.mac) && !(new.peer.is_some() && own) {
                // Only the guest's own connection says its address now. The login stays
                bail!("The guest's address is not known now");
            }
            let mut st = st.clone();
            if new.peer.is_some() && (st.vlan || own && st.ip.is_none()) {
                st.ip = new.peer; // the cookie is for the sender of the connection
            } else if let Some(same) = s.guest_bindings.get(new.mac).and_then(|b| st.keeps(b)) {
                st = same; // the controller extends the login
            }
            if st.ip.is_none() || !self.ifaces.contains(&st.iface) || new.peer.is_some() && st.ip != new.peer
            {
                return Err(Error::mark(ERR_NO_GUEST));
            }
            if too_short(new.end) {
                bail!("Guest grant expired or too short");
            }
            if grants.len().saturating_add(down.len()) >= PORTAL_GUESTS && !grants.contains_key(new.mac) {
                bail!("guest limit reached");
            }
            grants.insert(new.mac.into(), GuestGrant { station: st, end: Time::unix(new.end) });
        }
        self.ap.set_guest_grants(&grants)?;
        let mut expired = Vec::new();
        let gone: Vec<String> =
            s.guests.keys().filter(|m| !grants.contains_key(*m) && !down.contains(*m)).cloned().collect();
        for m in &gone {
            let end = s.guests.remove(m).unwrap_or_default();
            let binding = s.guest_bindings.remove(m).unwrap_or_default();
            let there =
                |st: &openwrt::GuestStation| self.ifaces.contains(&st.iface) && st.keeps(&binding).is_some();
            if too_short(end) && live.get(m).is_some_and(there) {
                expired.push(m);
            }
        }
        if let Some(new) = new {
            if let Some(g) = grants.get(new.mac) {
                s.guest_bindings.insert(new.mac.into(), g.station.id());
            }
        } else if !gone.is_empty() {
            self.save_bindings(c);
        }
        self.granted = grants.into_keys().collect();
        for m in expired {
            self.kick_guest(m);
        }
        Ok(())
    }

    /// Runs after the session has removed the login. Checks the current
    /// association before disconnecting a client that may have left the guest WLAN.
    pub(crate) fn revoke(&mut self, c: &mut Core, mac: &str) {
        if !c.apply || self.ifaces.is_empty() {
            return;
        }
        self.refresh_grants(c, true);
        if let Ok((live, _)) = self.ap.guest_stations() {
            if live.get(mac).is_some_and(|st| self.ifaces.contains(&st.iface)) {
                self.kick_guest(mac);
            }
        }
    }

    fn kick_guest(&self, mac: &str) {
        if let Err(e) = self.ap.kick(mac) {
            log!("PORTAL: disconnecting guest: {e}");
        }
    }
}

#[cfg(test)]
#[path = "guest_binding_tests.rs"]
mod tests;
