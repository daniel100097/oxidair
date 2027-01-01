// SPDX-License-Identifier: GPL-2.0-or-later

use crate::session::{Outcome, Reply};
use crate::{parse_macs, Session, State};
use base::clock::{MINUTE, SECOND};
use base::json::{Field, FromJson};
use base::{quote, Dur, Result, Time};
use serde::Serialize;
use std::collections::BTreeMap;

/// The speed limit the controller gave one client: by its own speed limit
/// profile, or by its voucher. In kbps, 0 = none. It takes the place of the
/// limit of the WLAN.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ClientRate {
    #[serde(rename = "down")]
    pub down_kbps: i64,
    #[serde(rename = "up")]
    pub up_kbps: i64,
    /// when the client last had it (unix s)
    pub seen: i64,

    /// the same in this process, which a clock change cannot move
    #[serde(skip)]
    seen_here: Time,
    /// fixed reference for the age of this connection
    #[serde(skip)]
    assigned: Time,
}

/// Compares what is saved.
impl PartialEq for ClientRate {
    fn eq(&self, o: &Self) -> bool {
        (self.down_kbps, self.up_kbps, self.seen) == (o.down_kbps, o.up_kbps, o.seen)
    }
}

impl ClientRate {
    pub fn new(down_kbps: i64, up_kbps: i64, seen: i64) -> ClientRate {
        ClientRate { down_kbps, up_kbps, seen, ..Default::default() }
    }

    /// Marks the limit as in use now.
    fn at(mut self, now: Time) -> ClientRate {
        if self.assigned.is_zero() {
            self.assigned = now;
        }
        (self.seen, self.seen_here) = (now.as_unix(), now);
        self
    }
}

impl FromJson for ClientRate {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        for f in f.object()? {
            match f.name.to_ascii_lowercase().as_str() {
                "down" => f.set(&mut self.down_kbps)?,
                "up" => f.set(&mut self.up_kbps)?,
                "seen" => f.set(&mut self.seen)?,
                _ => {}
            }
        }
        Ok(())
    }
}

const MAX_CLIENT_RATES: usize = 1024;
/// How long a limit outlives the connection it was sent for. The controller
/// sends it again for a new connection, and nothing if the client has none by
/// then.
pub const CLIENT_RATE_GRACE: Dur = Dur(2 * MINUTE.0);

impl Session {
    /// Handles cmd rate-update: ul_max and dl_max in kbps, zero or less for no
    /// limit. ul_min and dl_min are shares for a full channel, which a class
    /// of its own per client needs no number for.
    pub(crate) fn rate_update(&mut self, r: &Reply, fields: &[Field<'_>], now: Time, o: &mut Outcome) {
        let macs = parse_macs(&r.mac);
        let ([mac], Ok((Some(down), Some(up)))) = (macs.as_slice(), limits(fields)) else {
            o.event(format!("cmd rate-update for {}: not understood, ignored", quote(&r.mac)));
            return;
        };
        let rates = &mut self.s.client_rates;
        if !rates.contains_key(mac) && rates.len() >= MAX_CLIENT_RATES {
            o.event("cmd rate-update: too many clients with a limit, ignored");
            return;
        }
        // more than any of these radios carries is no limit
        let kbps = |n: i64| if (1..=10_000_000).contains(&n) { n } else { 0 };
        let rate = ClientRate::new(kbps(down), kbps(up), 0).at(now);
        rates.insert(mac.clone(), rate);
        // The next reading of the AP, which the inform starts with, applies it.
        (o.changed, o.immediate) = (true, true);
        o.event(format!(
            "cmd rate-update {mac}: {} kbps down, {} up (0 = no limit)",
            rate.down_kbps, rate.up_kbps
        ));
    }
}

/// dl_max and ul_max, if sent.
fn limits(fields: &[Field<'_>]) -> Result<(Option<i64>, Option<i64>)> {
    let (mut down, mut up) = (None, None);
    for f in fields {
        let to = match f.name.to_ascii_lowercase().as_str() {
            "dl_max" => &mut down,
            "ul_max" => &mut up,
            _ => continue,
        };
        *to = None; // null is not sent
        f.set(to)?;
    }
    Ok((down, up))
}

impl State {
    /// Drops the limits of connections that are over. `connected` has the
    /// clients of the AP and how long each has been connected. Returns whether
    /// the state has to be saved.
    pub fn keep_client_rates(&mut self, connected: &BTreeMap<String, Dur>, now: Time) -> bool {
        let before = self.client_rates.len();
        self.client_rates.retain(|mac, r| {
            if r.seen_here.is_zero() {
                // after a restart
                r.seen_here = now - now.since(Time::unix(r.seen)).max(Dur::ZERO);
                r.assigned = r.seen_here;
            }
            // Compare with the command, not the last reading. A reconnect
            // just after a reading would otherwise always fit the tolerance.
            if connected.get(mac).is_some_and(|up| *up + SECOND * 5 >= now.since(r.assigned)) {
                *r = r.at(now); // the connection it was sent for
                return true;
            }
            now.since(r.seen_here) <= CLIENT_RATE_GRACE
        });
        self.client_rates.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{actions, TempDir};
    use crate::Ledger;
    use base::clock::{self, HOUR};
    use base::json;

    const MAC: &str = "02:00:00:00:00:a1";

    #[test]
    fn rate_update() {
        let mut x = Session::default();
        x.s.adopted = true;
        let send = |x: &mut Session, js: &str| {
            let fields = json::object(js, "device.Reply").unwrap();
            let mut o = Outcome::default();
            x.cmd(&Reply::parse(&fields).unwrap(), &fields, js, Time::unix(1_800_000_000), &mut o);
            o
        };
        let o = send(
            &mut x,
            r#"{"_type":"cmd","cmd":"rate-update","mac":"02:00:00:00:00:A1","dl_max":4096,"ul_max":2048,"dl_min":64,"ul_min":64}"#,
        );
        let r = x.s.client_rates[MAC];
        assert_eq!((r.down_kbps, r.up_kbps, o.changed, o.immediate), (4096, 2048, true, true));
        assert_eq!(actions(&o), [""; 0]);
        // "No limit" is kept as well: It takes the place of the WLAN's limit.
        send(&mut x, &format!(r#"{{"cmd":"rate-update","mac":"{MAC}","dl_max":-1,"ul_max":99999999999}}"#));
        let r = x.s.client_rates[MAC];
        assert_eq!((r.down_kbps, r.up_kbps), (0, 0));
        for bad in [
            r#""mac":"x","dl_max":1,"ul_max":1"#.to_string(),
            format!(r#""mac":"{MAC}","dl_max":"1; reboot","ul_max":1"#),
            format!(r#""mac":"{MAC}","dl_max":7"#),
            format!(r#""mac":"{MAC}","dl_max":7,"ul_max":null"#),
            format!(r#""mac":"{MAC}","dl_max":7,"ul_max":1.5"#),
            format!(r#""mac":"{MAC}""#),
        ] {
            let o = send(&mut x, &format!(r#"{{"cmd":"rate-update",{bad}}}"#));
            assert!(!o.changed && o.events.join(" ").contains("ignored"), "{bad}: {o:?}");
            assert_eq!(x.s.client_rates[MAC].down_kbps, 0, "{bad}");
        }
        x.setdefault(&mut Outcome::default());
        assert!(x.s.client_rates.is_empty(), "limits outlived the removal from the controller");
    }

    #[test]
    fn rates_are_bounded() {
        let mut x = Session::default();
        let send = |x: &mut Session, i: usize| {
            let mac = format!("02:00:00:00:{:02x}:{:02x}", i / 256, i % 256);
            let js = format!(r#"{{"_type":"cmd","cmd":"rate-update","mac":"{mac}","dl_max":1,"ul_max":1}}"#);
            x.handle(js.as_bytes(), clock::now()).unwrap()
        };
        for i in 0..MAX_CLIENT_RATES {
            assert!(send(&mut x, i).changed);
        }
        assert!(!send(&mut x, MAX_CLIENT_RATES).changed && send(&mut x, 0).changed);
        assert_eq!(x.s.client_rates.len(), MAX_CLIENT_RATES);
    }

    #[test]
    fn limits_follow_the_connection() {
        let start = Time::unix(1_800_000_000);
        let state =
            |r: ClientRate| State { client_rates: [(MAC.to_string(), r)].into(), ..Default::default() };
        let fresh = || state(ClientRate::new(1000, 0, 0).at(start));
        let has = |s: &State| s.client_rates.contains_key(MAC);
        let on = |up: Dur| BTreeMap::from([(MAC.to_string(), up)]);

        // For as long as the connection holds.
        let mut s = fresh();
        for i in 1..360 {
            let d = SECOND * 10 * i;
            assert!(!s.keep_client_rates(&on(MINUTE + d), start + d) && has(&s), "lost after {d}");
        }
        // A new connection keeps it until the controller had time to send it
        // again, so that nobody gets rid of a limit by reconnecting.
        s = fresh();
        s.keep_client_rates(&on(SECOND * 3), start + SECOND * 20);
        s.keep_client_rates(&on(SECOND * 93), start + SECOND * 110);
        assert!(has(&s), "reconnecting removed the limit at once");
        let changed = s.keep_client_rates(&on(SECOND * 133), start + SECOND * 150);
        assert!(changed && !has(&s), "a limit nobody renewed stays");
        // A quick reconnect can be less than five seconds after the last
        // reading, even if the command is much older. No renewal arrived.
        s = fresh();
        let last = start + HOUR;
        s.keep_client_rates(&on(HOUR * 2), last);
        s.keep_client_rates(&on(SECOND * 4), last + SECOND * 6);
        assert!(has(&s), "lost the grace period on a quick reconnect");
        let changed = s.keep_client_rates(&on(MINUTE * 2), last + SECOND * 122);
        assert!(changed && !has(&s), "quick reconnect renewed an old profile");
        // Gone.
        s = fresh();
        let none = BTreeMap::new();
        assert!(!s.keep_client_rates(&none, start + MINUTE) && has(&s));
        assert!(s.keep_client_rates(&none, start + MINUTE * 3) && !has(&s));
        // Two hours without the daemon, with and without a new connection.
        let dir = TempDir::new();
        let path = dir.join("state.json");
        fresh().save(&path).unwrap();
        for up in [HOUR * 3, HOUR] {
            let mut s = State::load(&path).unwrap().unwrap();
            s.keep_client_rates(&on(up), start + HOUR * 2);
            assert_eq!(has(&s), up > HOUR * 2, "after a restart, connected for {up}");
        }
        // The clock is corrected while the client stays connected.
        let now = clock::now();
        let mut r = ClientRate::new(1000, 0, 0).at(now);
        r.seen -= 86400;
        s = state(r);
        let changed = s.keep_client_rates(&on(MINUTE), now + SECOND * 10);
        assert!(!changed && has(&s), "a clock change removed the limit");
    }

    #[test]
    fn rate_update_fields() {
        let mut x = Session { unhandled: Some(Ledger::open("")), ..Default::default() };
        for js in [
            r#"{"_type":"cmd","cmd":"rate-update","mac":"02:00:00:00:00:a1","dl_max":4096,"ul_max":2048,"dl_min":64,"ul_min":64,"extra":1}"#,
            r#"{"_type":"cmd","cmd":"scan","dl_max":1}"#,
        ] {
            x.handle(js.as_bytes(), clock::now()).unwrap();
        }
        let got = x.unhandled.unwrap().entries();
        let got: Vec<_> = got.iter().map(|u| (u.name.as_str(), u.count)).collect();
        assert_eq!(got, [("cmd.dl_max", 1), ("cmd.extra", 1)]);
    }
}
