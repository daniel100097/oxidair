// SPDX-License-Identifier: GPL-2.0-or-later

//! The ledger of what the controller sent and nothing here acted on: reply
//! types, commands, reply fields, mgmt_cfg keys and system_cfg sections. It
//! is a debugging aid: the file shows where this daemon still has gaps on a
//! given controller version, without a packet capture. Values are kept short
//! and anything named like a secret is never written.

use crate::session::{Outcome, Reply};
use crate::{mask_hex, write_file_atomic, Session};
use base::clock::{self, HOUR};
use base::json::{self, Field};
use base::{ignore, Dur, Result, Time};
use serde::Serialize;
use serde_json::{Number, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// One thing the controller sent that was not acted on.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Unhandled {
    /// reply, cmd, field, mgmt_cfg, system_cfg
    pub kind: String,
    pub name: String,
    pub count: i64,
    #[serde(rename = "first_seen")]
    pub first: String,
    #[serde(rename = "last_seen")]
    pub last: String,
    /// first one seen, secrets removed
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sample: String,
}

/// Entries. The one seen longest ago goes first.
const LEDGER_MAX: usize = 100;
/// Bytes of a sample, and of a name.
const LEDGER_SAMPLE: usize = 300;
/// Repeat counts reach the file this often.
const LEDGER_EVERY: Dur = HOUR;

/// Collects Unhandled entries and keeps them in a file (mode 600).
#[derive(Debug, Default)]
pub struct Ledger {
    path: PathBuf,
    /// by kind and name, the order of the file
    m: BTreeMap<(String, String), Unhandled>,
    dirty: bool,
    written: Time,
}

impl Ledger {
    /// Reads the ledger at path, or starts an empty one. "" keeps no file.
    pub fn open(path: impl Into<PathBuf>) -> Ledger {
        let path = path.into();
        let mut m = BTreeMap::new();
        for u in std::fs::read(&path).map_or(Vec::new(), |b| parse(&b).unwrap_or_default()) {
            if !u.kind.is_empty() && m.len() < LEDGER_MAX {
                m.insert((u.kind.clone(), u.name.clone()), u);
            }
        }
        Ledger { path, m, ..Default::default() }
    }

    /// Records one sighting and returns whether it is the first of its kind
    /// and name. A new entry is written at once, a repeat only now and then
    /// (the file may sit on flash).
    pub fn note(&mut self, kind: &str, name: &str, sample: &str, now: Time) -> bool {
        let name = short(name); // a name comes from the controller too, and the file is on flash
        let ts = now.utc("%Y-%m-%dT%H:%M:%SZ");
        let key = (kind.to_string(), name.clone());
        let first = !self.m.contains_key(&key);
        if first && self.m.len() >= LEDGER_MAX {
            self.evict();
        }
        let u = self.m.entry(key).or_insert_with(|| Unhandled {
            kind: kind.into(),
            name,
            first: ts.clone(),
            sample: short(sample),
            ..Default::default()
        });
        u.count = u.count.saturating_add(1);
        u.last = ts;
        self.dirty = true;
        if first || now.since(self.written) >= LEDGER_EVERY {
            self.write(now);
        }
        first
    }

    /// A copy of the ledger, sorted by kind and name.
    pub fn entries(&self) -> Vec<Unhandled> {
        self.m.values().cloned().collect()
    }

    /// Writes pending repeat counts (call before exit).
    pub fn flush(&mut self) {
        if self.dirty {
            self.write(clock::now());
        }
    }

    fn evict(&mut self) {
        if let Some(oldest) = self.m.iter().min_by(|a, b| a.1.last.cmp(&b.1.last)).map(|(k, _)| k.clone()) {
            self.m.remove(&oldest);
        }
    }

    /// Stores the ledger through a temporary file.
    fn write(&mut self, now: Time) {
        (self.written, self.dirty) = (now, false);
        if self.path.as_os_str().is_empty() {
            return;
        }
        let list: Vec<&Unhandled> = self.m.values().collect();
        let Ok(js) = serde_json::to_string(&list) else { return };
        ignore(write_file_atomic(&self.path, (json::indent(&js) + "\n").as_bytes(), 0o600));
    }
}

fn parse(b: &[u8]) -> Result<Vec<Unhandled>> {
    json::list(&json::repair(b), "[]*device.Unhandled")?.iter().map(entry).collect()
}

fn entry(f: &Field<'_>) -> Result<Unhandled> {
    let mut u = Unhandled::default();
    for f in f.object()? {
        match f.name.to_ascii_lowercase().as_str() {
            "kind" => f.set(&mut u.kind)?,
            "name" => f.set(&mut u.name)?,
            "count" => f.set(&mut u.count)?,
            "first_seen" => f.set(&mut u.first)?,
            "last_seen" => f.set(&mut u.last)?,
            "sample" => f.set(&mut u.sample)?,
            _ => {}
        }
    }
    Ok(u)
}

/// At most LEDGER_SAMPLE bytes. A character cut in half becomes one U+FFFD
/// for each byte left of it.
fn short(sample: &str) -> String {
    match sample.as_bytes().split_at_checked(LEDGER_SAMPLE) {
        Some((head, rest)) if !rest.is_empty() => json::repair_text(head).into_owned() + "...",
        _ => sample.into(),
    }
}

/// Field and key names whose values are never recorded. Broad on purpose: a
/// hidden harmless value costs a second look, a recorded passphrase cannot be
/// taken back.
fn secret_name(name: &str) -> bool {
    let name = name.to_lowercase();
    ["psk", "pass", "secret", "token", "private", "key", "auth", "cert", "hash"]
        .iter()
        .any(|s| name.contains(s))
}

/// The sample kept for a named value.
pub(crate) fn redact_value(name: &str, v: &str) -> String {
    if secret_name(name) {
        "<hidden>".into()
    } else {
        mask_hex(v)
    }
}

/// A reply as a sample: no configuration bodies (they carry the Wi-Fi
/// passphrase and the device key), no secret-named fields, at any depth.
pub(crate) fn redact_reply(js: &str) -> String {
    redacted("", js).unwrap_or_default()
}

fn redacted(name: &str, js: &str) -> Option<String> {
    let mut v = serde_json::from_str(js).ok()?;
    redact_any(name, &mut v);
    Some(mask_hex(&json::marshal(&v)))
}

/// serde_json reads nothing nested deeper than 128, which bounds this too.
fn redact_any(name: &str, v: &mut Value) {
    match v {
        Value::Object(m) => m.iter_mut().for_each(|(k, e)| redact_any(k, e)),
        Value::Array(a) => a.iter_mut().for_each(|e| redact_any(name, e)),
        _ if name.ends_with("_cfg") || secret_name(name) => *v = "<hidden>".into(),
        // Every number is a float in this file
        Value::Number(n) => {
            if let Some(f) = n.as_f64().and_then(Number::from_f64) {
                *n = f;
            }
        }
        _ => {}
    }
}

/// The reply fields this daemon reads.
const REPLY_FIELDS: [&str; 31] = [
    "_type",
    "interval",
    "immediate",
    "cmd",
    "key",
    "uri",
    "version",
    "url",
    "cfgversion",
    "mgmt_cfg",
    "system_cfg",
    "blocked_sta",
    "mac",
    "minutes",
    "end",
    "server_time_in_utc",
    // sent with every cmd, and the fields of the commands refused on purpose
    "device_id",
    "time",
    "datetime",
    "_id",
    "token",
    "pinned_pubkey",
    "upload_url",
    "uuid",
    "ttl",
    "stun",
    "turn",
    "username",
    "password",
    "sdpanswer",
    "shellcmd",
];

/// The mgmt_cfg keys this daemon reads.
pub(crate) const MGMT_KEYS: [&str; 6] =
    ["cfgversion", "authkey", "use_aes_gcm", "inform_url", "led_enabled", "capability"];

impl Session {
    /// Records the reply fields nothing reads.
    pub(crate) fn note_unread(&mut self, fields: &[Field<'_>], r: &Reply, now: Time, o: &mut Outcome) {
        if self.unhandled.is_none() {
            return;
        }
        let known: &[&str] = match (r.kind.as_str(), r.cmd.as_str()) {
            ("cmd", "mesh-halt") => &["timeout"],
            ("cmd", "rate-update") => &["dl_max", "ul_max", "dl_min", "ul_min"],
            _ => &[],
        };
        let unread = fields
            .iter()
            .filter(|f| !REPLY_FIELDS.contains(&f.name.as_str()) && !known.contains(&f.name.as_str()));
        // Of a field that comes twice the last one counts
        let unread: BTreeMap<&str, &str> = unread.map(|f| (f.name.as_str(), f.raw)).collect();
        for (k, raw) in unread {
            let hidden = k.ends_with("_cfg") || secret_name(k);
            let sample = if hidden { None } else { redacted(k, raw) };
            self.note("field", &format!("{}.{k}", r.kind), sample.as_deref().unwrap_or("<hidden>"), now, o);
        }
    }

    /// Records one unhandled thing and logs the first sighting.
    pub(crate) fn note(&mut self, kind: &str, name: &str, sample: &str, now: Time, o: &mut Outcome) {
        if self.unhandled.as_mut().is_some_and(|l| l.note(kind, name, sample, now)) {
            o.event(format!("unhandled {kind} {name} (first time; listed in unhandled.json)"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{new_session, TempDir};
    use base::clock::SECOND;
    use std::os::unix::fs::PermissionsExt;

    // What the controller sends and nothing acts on lands in the ledger, once
    // per kind and name, with a count and without secrets.
    #[test]
    fn unhandled_ledger() {
        let dir = TempDir::new();
        let path = dir.join("unhandled.json");
        let mut x = new_session(&dir);
        x.unhandled = Some(Ledger::open(&path));
        x.known_section = Some(|s| s == "radio");
        for _ in 0..2 {
            for js in [
                r#"{"_type":"mesh-halt","reason":"x","x_passphrase":"hunter2hunter2"}"#,
                r#"{"_type":"cmd","cmd":"dance","token":"0123456789abcdef0123456789abcdef"}"#,
                r#"{"_type":"noop","interval":5,"server_time_in_utc":"1700000000000","hello":1}"#,
                r#"{"_type":"setparam","mgmt_cfg":"cfgversion=abc\ncapability=notif,notif-assoc-stat\nstun_url=stun://192.0.2.1/\nx_ssh_password=hunter2hunter2\n","system_cfg":"radio.1.channel=6\nteleport.1.x=hunter2hunter2\n"}"#,
            ] {
                x.handle(js.as_bytes(), Time::unix(1_700_000_000)).unwrap();
            }
        }
        let list = x.unhandled.unwrap().entries();
        let got: BTreeMap<String, &Unhandled> =
            list.iter().map(|u| (format!("{} {}", u.kind, u.name), u)).collect();
        for want in [
            "reply mesh-halt",
            "cmd dance",
            "field noop.hello",
            "field mesh-halt.reason",
            "mgmt_cfg stun_url",
            "mgmt_cfg x_ssh_password",
            "system_cfg teleport",
        ] {
            assert_eq!(got.get(want).map(|u| u.count), Some(2), "{want}: {got:?}");
        }
        for not in
            ["system_cfg radio", "mgmt_cfg cfgversion", "mgmt_cfg capability", "field setparam.mgmt_cfg"]
        {
            assert!(!got.contains_key(not), "{not} is handled and must not be listed");
        }
        assert_eq!(got["mgmt_cfg stun_url"].sample, "stun://192.0.2.1/");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        for secret in ["hunter2", "0123456789abcdef"] {
            assert!(!text.contains(secret), "the ledger file holds a secret ({secret}):\n{text}");
        }
        // a second daemon start reads the file back
        assert_eq!(Ledger::open(&path).entries().len(), got.len());
    }

    // The ledger stays bounded.
    #[test]
    fn a_bounded_ledger() {
        let mut l = Ledger::open("");
        let now = Time::unix(1_700_000_000);
        for i in 0..LEDGER_MAX + 20 {
            l.note("cmd", &"x".repeat(i + 1), &"s".repeat(1000), now + SECOND * i64::try_from(i).unwrap());
        }
        let e = l.entries();
        assert_eq!(e.len(), LEDGER_MAX);
        assert_eq!(e[0].sample.len(), LEDGER_SAMPLE + 3);
        assert_eq!(e[0].name.len(), 21, "the oldest entries go first");
        l.note("field", &"n".repeat(1 << 20), "", now + HOUR);
        assert!(l.entries().iter().all(|u| u.name.len() <= LEDGER_SAMPLE + 3), "a name without a limit");
        // A session without a ledger records nothing.
        let mut x = Session::default();
        let mut o = Outcome::default();
        x.note("cmd", "x", "", now, &mut o);
        assert_eq!(o.events, [""; 0]);
    }

    #[test]
    fn redacted_values() {
        let js = r#"{"b":[1,2.50,12345678901234567890,null],"x_PSK":{"n":1,"list":["a"]},"api_key":[1,{"a":null}],"system_cfg":null,"m":"ABCDEFabcdef0123456789abcdef0123456789"}"#;
        assert_eq!(
            redact_reply(js),
            r#"{"api_key":["\u003chidden\u003e",{"a":null}],"b":[1,2.5,12345678901234567000,null],"m":"<masked>456789","system_cfg":"\u003chidden\u003e","x_PSK":{"list":["a"],"n":1}}"#
        );
        assert_eq!(short(&("s".repeat(299) + "é")), "s".repeat(299) + "\u{fffd}...");
        assert_eq!(short(&"s".repeat(300)), "s".repeat(300));
    }
}
