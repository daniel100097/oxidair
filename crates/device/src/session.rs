// SPDX-License-Identifier: GPL-2.0-or-later

use crate::event::Event;
use crate::unhandled::{redact_reply, redact_value, Ledger, MGMT_KEYS};
use crate::{new_guest_token, ClientRate};
use base::clock;
use base::json::{self, Field};
use base::{err, ignore, log, quote, text, Dur, Error, Result, Time};
use inform::DEFAULT_KEY_HEX;
use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Why the last settings were rolled back. Only fixed descriptions may go
/// into the state and the diagnostic report. Command output and endpoint
/// errors can include private settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(into = "u8")]
pub enum RollbackReason {
    #[default]
    None,
    Interrupted,
    Apply,
    WiFi,
    Controller,
    Console,
    Confirm,
    Wired,
    /// Written by a newer version, and kept.
    Other(u8),
}

impl From<u8> for RollbackReason {
    fn from(n: u8) -> Self {
        match n {
            0 => Self::None,
            1 => Self::Interrupted,
            2 => Self::Apply,
            3 => Self::WiFi,
            4 => Self::Controller,
            5 => Self::Console,
            6 => Self::Confirm,
            7 => Self::Wired,
            n => Self::Other(n),
        }
    }
}
impl From<RollbackReason> for u8 {
    fn from(r: RollbackReason) -> u8 {
        match r {
            RollbackReason::None => 0,
            RollbackReason::Interrupted => 1,
            RollbackReason::Apply => 2,
            RollbackReason::WiFi => 3,
            RollbackReason::Controller => 4,
            RollbackReason::Console => 5,
            RollbackReason::Confirm => 6,
            RollbackReason::Wired => 7,
            RollbackReason::Other(n) => n,
        }
    }
}
impl fmt::Display for RollbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Interrupted => "confirmation interrupted",
            Self::Apply => "applying the changes failed",
            Self::WiFi => "Wi-Fi did not come up",
            Self::Controller => "controller unreachable",
            Self::Console => "console health check failed",
            Self::Confirm => "confirmation failed",
            Self::Wired => "wired AP did not answer",
            Self::None | Self::Other(_) => "reason unavailable",
        })
    }
}

/// State is persisted (mode 600) so a restart keeps the adopted key.
/// unifi-openwrt reads and writes the same file, so a router can change between
/// the two: The order of the fields, their names and which are left out when
/// empty have to stay. A new field also has to go into `State::parse`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct State {
    /// The last confirmed WLAN limits and broadcast filters, as JSON text.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "raw")]
    pub traffic_policy: Option<String>,
    /// MAC -> speed limit of that client alone
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub client_rates: BTreeMap<String, ClientRate>,

    /// current authkey (hex); secret
    pub key: String,
    /// encrypt informs with AES-GCM
    pub gcm: bool,
    /// holds a per-device key
    pub adopted: bool,
    /// the controller has answered with that key
    pub confirmed: bool,
    /// requested version
    #[serde(rename = "cfgversion")]
    pub cfg_version: String,
    /// where to inform
    pub inform_url: String,
    /// firmware version we report
    pub version: String,
    /// last mgmt_cfg (may hold authkey); secret
    pub mgmt_cfg: String,
    /// mgmt_cfg led_enabled
    pub led: bool,
    /// UniFi "Locate" active
    pub locating: bool,
    /// blocked client MACs (controller's blocked_sta)
    #[serde(rename = "blocked_sta", skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// portal-authorized guest MAC -> expiry (unix s)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub guests: BTreeMap<String, i64>,
    /// MAC -> AP boot, BSS, association time and IPv4
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub guest_bindings: BTreeMap<String, String>,
    /// portal cookie key (32 hex), sent in informs; secret
    #[serde(skip_serializing_if = "String::is_empty")]
    pub guest_token: String,
    /// device hash (16 hex), sent in informs; names us in encrypted syslog
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hash_id: String,
    /// bytes confirmed by the current controller
    #[serde(rename = "system_cfg_bytes")]
    pub system_cfg_n: i64,
    // A rejected system_cfg remains on disk so a repeated setparam cannot
    // trigger a new apply. retry_on_start permits recovery after a restart.
    #[serde(skip_serializing_if = "is_default")]
    pub rollback_reason: RollbackReason,
    #[serde(skip_serializing_if = "is_default")]
    pub rollback_at: i64,
    #[serde(skip_serializing_if = "is_default")]
    pub retry_on_start: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub rolled_back: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub retry_after: i64,
    /// Version of the rejected settings if a newer version arrived first.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rollback_version: String,
    /// The controller's IPv4 per inform host name, learned when the inform URL
    /// moved to that name; used while the AP cannot resolve it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub inform_addr: BTreeMap<String, String>,
    /// Option `inform_url` at the last start: A change of it is the user's.
    /// unifi-openwrt does not know this field.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub inform_option: String,
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}
#[expect(clippy::ref_option, reason = "serde passes the field by reference")]
fn raw<S: Serializer>(v: &Option<String>, s: S) -> Result<S::Ok, S::Error> {
    let raw = v.clone().map(RawValue::from_string).transpose().map_err(serde::ser::Error::custom)?;
    raw.serialize(s)
}

/// The most recent system_cfg accepted by the AP.
pub const CONFIRMED_SETTINGS: &str = "system_cfg.confirmed";

impl State {
    pub fn new(inform_url: &str) -> State {
        State {
            key: DEFAULT_KEY_HEX.into(),
            cfg_version: "0".into(),
            inform_url: inform_url.into(),
            version: inform::U7PG2_VERSION.into(),
            ..Default::default()
        }
    }

    /// Notes option `inform_url` at the start. As long as no controller has
    /// adopted the AP, a changed option replaces the saved address: The first
    /// one may have been a typing error. Returns whether there is something to
    /// save.
    pub fn follow_option(&mut self, url: &str) -> bool {
        if self.inform_option == url || !valid_inform_url(url) {
            return false;
        }
        if !self.adopted && !self.inform_option.is_empty() && self.inform_url != url {
            log!("the option inform_url has changed: informing to {url}");
            self.inform_url = url.into();
        }
        self.inform_option = url.into();
        true
    }

    /// Whether the saved settings still belong to a previous, rejected
    /// version. Do not retry them under the new version.
    pub fn awaiting_replacement(&self) -> bool {
        !self.rollback_version.is_empty() && self.rollback_version != self.cfg_version
    }

    /// The state in `path`, or None when there is no such file.
    pub fn load(path: impl AsRef<Path>) -> Result<Option<State>> {
        let path = path.as_ref();
        let b = match std::fs::read(path).map_err(|e| Error::io("open", path, &e)) {
            Err(e) if e.not_exist() => return Ok(None),
            b => b?,
        };
        State::parse(&b).map(Some)
    }

    fn parse(b: &[u8]) -> Result<State> {
        let doc = json::repair(b);
        let fields = json::object(&doc, "device.State")?;
        let mut s = State::default();
        for f in &fields {
            s.read(f)?;
        }
        // A state file from before "confirmed": An AP that holds a key was
        // adopted and running, so its controller has answered under that key.
        if !fields.iter().any(|f| f.name == "confirmed") && s.adopted && s.key != DEFAULT_KEY_HEX {
            s.confirmed = true;
        }
        if !s.adopted && s.system_cfg_n > 0 {
            // Earlier versions retained portal state on removal. Startup will
            // create a fresh token if the portal is configured.
            s.system_cfg_n = 0;
            s.guest_token.clear();
            s.guests.clear();
            s.guest_bindings.clear();
        }
        Ok(s)
    }

    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        match f.name.to_ascii_lowercase().as_str() {
            "traffic_policy" => self.traffic_policy = Some(f.raw.to_string()),
            "client_rates" => f.set(&mut self.client_rates)?,
            "key" => f.set(&mut self.key)?,
            "gcm" => f.set(&mut self.gcm)?,
            "adopted" => f.set(&mut self.adopted)?,
            "confirmed" => f.set(&mut self.confirmed)?,
            "cfgversion" => f.set(&mut self.cfg_version)?,
            "inform_url" => f.set(&mut self.inform_url)?,
            "version" => f.set(&mut self.version)?,
            "mgmt_cfg" => f.set(&mut self.mgmt_cfg)?,
            "led" => f.set(&mut self.led)?,
            "locating" => f.set(&mut self.locating)?,
            "blocked_sta" => f.set(&mut self.blocked)?,
            "guests" => f.set(&mut self.guests)?,
            "guest_bindings" => f.set(&mut self.guest_bindings)?,
            "guest_token" => f.set(&mut self.guest_token)?,
            "hash_id" => f.set(&mut self.hash_id)?,
            "system_cfg_bytes" => f.set(&mut self.system_cfg_n)?,
            "rollback_reason" => {
                let mut n = u8::from(self.rollback_reason);
                f.set(&mut n)?;
                self.rollback_reason = n.into();
            }
            "rollback_at" => f.set(&mut self.rollback_at)?,
            "retry_on_start" => f.set(&mut self.retry_on_start)?,
            "rolled_back" => f.set(&mut self.rolled_back)?,
            "retry_after" => f.set(&mut self.retry_after)?,
            "rollback_version" => f.set(&mut self.rollback_version)?,
            "inform_addr" => f.set(&mut self.inform_addr)?,
            "inform_option" => f.set(&mut self.inform_option)?,
            _ => {}
        }
        Ok(())
    }

    /// Writes the state, whole or not at all. Beside it stays a spare copy of
    /// the last state with the same key, for `recover`.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let text = json::indent(&serde_json::to_string(self)?);
        write_file_atomic(path, text.as_bytes(), 0o600)?;
        let spare = with_suffix(path, SPARE);
        if !self.adopted {
            // No key of an earlier adoption may come back
            ignore(std::fs::remove_file(&spare));
        } else if !State::load(&spare).is_ok_and(|s| s.is_some_and(|s| s.same_identity(self))) {
            // Another name for the same file costs no space. The next save
            // puts a new file under the first name.
            let tmp = with_suffix(&spare, ".tmp");
            ignore(std::fs::remove_file(&tmp));
            if std::fs::hard_link(path, &tmp).is_ok() {
                ignore(std::fs::rename(&tmp, &spare));
            }
        }
        Ok(())
    }

    /// What only an adoption brings back. The controller sends the rest again.
    fn same_identity(&self, o: &State) -> bool {
        let of = |s: &State| (s.adopted, s.confirmed, s.gcm);
        of(self) == of(o)
            && self.key == o.key
            && self.inform_url == o.inform_url
            && self.hash_id == o.hash_id
            && self.guest_token == o.guest_token
    }

    /// Like `load` for the start of the daemon: A damaged file must not keep the
    /// AP without one. It is put aside, and the spare copy takes its place. With
    /// neither the AP starts as a new one. A file that cannot be read at all
    /// (an error of the flash) stays an error: It may be readable next time.
    pub fn recover(path: impl AsRef<Path>) -> Result<Option<State>> {
        let path = path.as_ref();
        let b = match std::fs::read(path).map_err(|e| Error::io("open", path, &e)) {
            Err(e) if e.not_exist() => return Ok(None),
            b => b?,
        };
        let damage = match State::parse(&b) {
            Ok(s) => return Ok(Some(s)),
            Err(e) => e,
        };
        let aside = with_suffix(path, ".damaged");
        ignore(rename(path, &aside));
        let Ok(Some(mut s)) = State::load(with_suffix(path, SPARE)) else {
            log!("{} is damaged ({damage}) and there is no spare copy: starting as a new AP, adopt it again in the UniFi. The file is kept as {}", path.display(), aside.display());
            return Ok(None);
        };
        log!("{} is damaged ({damage}): using its spare copy, the controller is asked for the settings. The file is kept as {}", path.display(), aside.display());
        // A login or a revocation since the copy is not in it: Guests log in again.
        s.guests.clear();
        s.guest_bindings.clear();
        s.cfg_version = NO_VERSION.into();
        s.save(path)?;
        Ok(Some(s))
    }
}

/// What a controller reply asks a real AP to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Reboot,
    Led(bool),
    Locate(bool),
    /// Stop meshing for this many seconds (1 to 600).
    MeshHalt(i64),
    Kick(String),
    /// The list of blocked clients in the state has changed.
    Block,
    Unblock(String),
    GuestAuth(String),
    GuestUnauth(String),
    /// Neighbour scan / RF scan.
    Scan,
    SpectrumScan,
}
impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let on = |on: &bool| if *on { "on" } else { "off" };
        match self {
            Self::Reboot => f.write_str("reboot"),
            Self::Led(v) => write!(f, "led:{}", on(v)),
            Self::Locate(v) => write!(f, "locate:{}", on(v)),
            Self::MeshHalt(seconds) => write!(f, "mesh-halt:{seconds}"),
            Self::Kick(mac) => write!(f, "kick:{mac}"),
            Self::Block => f.write_str("block"),
            Self::Unblock(mac) => write!(f, "unblock:{mac}"),
            Self::GuestAuth(mac) => write!(f, "guest-auth:{mac}"),
            Self::GuestUnauth(mac) => write!(f, "guest-unauth:{mac}"),
            Self::Scan => f.write_str("scan"),
            Self::SpectrumScan => f.write_str("spectrum-scan"),
        }
    }
}

/// The state with the device description and a boot clock.
///
/// What the AP reports is an argument of `payload`: The main loop owns both the
/// AP and the session, so it reads the AP first.
#[derive(Default)]
pub struct Session {
    pub s: State,
    pub dev: inform::Device,
    pub boot: Time,
    /// where state.json and system_cfg.txt live (mode 700)
    pub state_dir: PathBuf,
    /// reported as sshd_port: where the console SSHes to adopt
    pub ssh_port: u16,
    pub(crate) led_known: bool,
    /// previous apply still owns the AP configuration
    pub waiting_rollback: bool,
    /// identical settings after a final refusal this run
    pub refusal_repeats: i64,
    /// wait out a previous daemon's rollback timer
    pub recover_after: Time,
    /// one attempt after the controller answered again
    pub retrying: bool,
    // the last setparam and how often it was repeated unchanged
    pub(crate) last_param: [u8; 32],
    pub(crate) same_params: u32,
    /// Records what the controller sent that nothing here acted on.
    pub unhandled: Option<Ledger>,
    /// Which system_cfg sections the translator handles (None = none are recorded).
    pub known_section: Option<fn(&str) -> bool>,
    /// The UNIFI_WIFI_CAP bitmap we claim (0 = not sent). Claim only what the
    /// AP really does: the controller trusts it.
    pub wifi_caps: u32,
    // Optional further capability words (0 = not sent / default).
    pub wifi_caps2: u32,
    pub fw_caps: u32,
    pub fw2_caps: u32,
    /// Hardware bits (2 = LED bar colour, 16384 = LED brightness): the
    /// controller offers LED colour/brightness only when they are set.
    pub hw_caps: u32,

    // Events waiting to be sent, and what an event inform repeats from the
    // last regular one (event.rs).
    pub(crate) events: VecDeque<Event>,
    pub(crate) events_open: bool,
    /// the last regular reply asked for an inform right away
    pub(crate) hurry: bool,
    pub(crate) last_extra: Map<String, Value>,
    pub(crate) last_extra_at: Time,
}

/// A decoded controller reply.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Reply {
    #[serde(rename = "_type")]
    pub kind: String,
    pub interval: i64,
    pub immediate: i64,
    pub cmd: String,
    pub key: String,
    pub uri: String,
    pub version: String,
    pub url: String,
    #[serde(rename = "cfgversion")]
    pub cfg_version: String,
    pub mgmt_cfg: String,
    pub system_cfg: String,
    /// None = not sent; "" = no blocked clients
    pub blocked_sta: Option<String>,
    /// cmd kick-sta / block-sta / unblock-sta / (un)authorize-guest
    pub mac: String,
    /// authorize-guest: duration, if sent
    pub minutes: i64,
    /// authorize-guest: end time (unix s), if sent
    pub end: i64,
    /// unix ms, as a string or a number
    #[serde(rename = "server_time_in_utc")]
    pub server_time: Value,
}

impl Reply {
    pub(crate) fn parse(fields: &[Field<'_>]) -> Result<Reply> {
        let mut r = Reply::default();
        for f in fields {
            match f.name.to_ascii_lowercase().as_str() {
                "_type" => f.set(&mut r.kind)?,
                "interval" => f.set(&mut r.interval)?,
                "immediate" => f.set(&mut r.immediate)?,
                "cmd" => f.set(&mut r.cmd)?,
                "key" => f.set(&mut r.key)?,
                "uri" => f.set(&mut r.uri)?,
                "version" => f.set(&mut r.version)?,
                "url" => f.set(&mut r.url)?,
                "cfgversion" => f.set(&mut r.cfg_version)?,
                "mgmt_cfg" => f.set(&mut r.mgmt_cfg)?,
                "system_cfg" => f.set(&mut r.system_cfg)?,
                "blocked_sta" if f.raw == "null" => r.blocked_sta = None,
                "blocked_sta" => f.set(&mut r.blocked_sta)?,
                "mac" => f.set(&mut r.mac)?,
                "minutes" => f.set(&mut r.minutes)?,
                "end" => f.set(&mut r.end)?,
                "server_time_in_utc" => {
                    r.server_time = serde_json::from_str(f.raw).map_err(|e| {
                        err!("json: cannot unmarshal into Go struct field Reply.{}: {e}", f.name)
                    })?;
                }
                _ => {}
            }
        }
        Ok(r)
    }
}

/// What happened and what the loop has to do next.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Outcome {
    /// human log lines (no secrets)
    pub events: Vec<String>,
    /// zero = keep the current interval
    pub interval: Dur,
    /// inform again right away
    pub immediate: bool,
    /// state changed: save it
    pub changed: bool,
    /// controller sent setdefault (device was removed)
    pub reset: bool,
    /// the reply was of no type the daemon knows
    pub unknown: bool,
    /// for a real AP
    pub actions: Vec<Action>,
    /// new settings after a rollback, even under the same version
    pub replacement: bool,
    /// stored settings differ even if cfgversion did not change
    pub system_cfg_changed: bool,
    /// this reply wrote system_cfg.txt successfully
    pub system_cfg_saved: bool,
    /// first full configuration saved since adoption
    pub guest_config_confirmed: bool,
    /// The controller's clock from the reply (zero = not sent).
    pub server_time: Time,
}
impl Outcome {
    pub(crate) fn event(&mut self, text: impl Into<String>) {
        self.events.push(text.into());
    }
}

/// Reads server_time_in_utc (unix milliseconds).
fn server_time(v: &Value) -> Time {
    let ms = match v {
        // What is no number is 0, and one out of range counts as the largest
        Value::String(s) => s.parse::<i64>().unwrap_or_else(|e| match e.kind() {
            std::num::IntErrorKind::PosOverflow => i64::MAX,
            _ => 0,
        }),
        // What does not fit is no time.
        Value::Number(n) => n.as_f64().and_then(json::int).unwrap_or(0),
        _ => 0,
    };
    if ms <= 0 {
        return Time::ZERO;
    }
    Time::unix_milli(ms)
}

impl Session {
    pub fn new(s: State, dev: inform::Device, state_dir: PathBuf) -> Session {
        Session { s, dev, state_dir, boot: clock::now(), ..Default::default() }
    }

    pub fn cipher(&self) -> inform::Cipher {
        if self.s.gcm {
            inform::Cipher::Gcm
        } else {
            inform::Cipher::Cbc
        }
    }

    /// Builds the next inform body. `extra` has the fields read from the real
    /// AP (radios, VAPs, clients, system); None = there is no AP to read.
    pub fn payload(&mut self, now: Time, extra: Option<Map<String, Value>>) -> Result<Vec<u8>> {
        self.last_extra.clear();
        for (k, v) in extra.iter().flatten().filter(|(k, _)| crate::event::EVENT_FIELDS.contains(&k.as_str()))
        {
            self.last_extra.insert(k.clone(), v.clone());
        }
        self.last_extra_at = now;
        let simulator = extra.is_none();
        let mut m = self.fields(now, extra.unwrap_or_default())?;
        if self.s.adopted && simulator {
            // Only the simulator needs sample statistics. OpenWrt supplies the
            // measured values in extra, including the active set of radios.
            m.insert(
                "sys_stats".into(),
                json!({
                    "loadavg_1": "0.05", "loadavg_5": "0.04", "loadavg_15": "0.01",
                    "mem_total": 129130496, "mem_used": 64565248, "mem_buffer": 4194304,
                }),
            );
            m.insert("radio_table_stats".into(), radio_stats(self.dev.radios.as_deref()));
        }
        Ok(json::marshal(&Value::Object(m)).into_bytes())
    }

    /// The body of a regular inform. `extra` replaces the defaults.
    pub(crate) fn fields(&self, now: Time, extra: Map<String, Value>) -> Result<Map<String, Value>> {
        let mut d = self.dev.clone();
        d.uptime = now.since(self.boot).as_secs();
        d.time = now.as_unix();
        d.inform_url.clone_from(&self.s.inform_url);
        let mut m = inform::u7pg2_fields(&d)?;
        m.extend(extra);
        let mut set = |k: &str, v: Value| {
            m.insert(k.into(), v);
        };
        set("version", json!(self.s.version));
        set("cfgversion", json!(self.s.cfg_version));
        if self.waiting_rollback || self.s.rolled_back && self.refusal_repeats < 3 {
            set("cfgversion", json!("0"));
        }
        set("x_authkey", json!(self.s.key));
        set("locating", json!(self.s.locating));
        if !self.s.hash_id.is_empty() {
            set("hash_id", json!(self.s.hash_id));
        }
        if self.s.adopted && !self.s.guest_token.is_empty() {
            set("guest_token", json!(self.s.guest_token));
            set("guest_kicks", json!(0));
        }
        // The fastest inform interval we support. 1 = "supports live updates"
        // (com.ubnt.data device: supportsLiveUpdates): the controller then asks
        // for 1 s informs while the device is watched in the panel, and the
        // panel draws its clients' live signal graph (docs/internals.md).
        set("inform_min_interval", json!(1));
        for (k, caps) in [
            ("wifi_caps", self.wifi_caps),
            ("wifi_caps2", self.wifi_caps2),
            ("fw_caps", self.fw_caps),
            ("hw_caps", self.hw_caps),
            ("fw2_caps", self.fw2_caps),
        ] {
            if caps != 0 {
                set(k, json!(caps));
            }
        }
        if self.ssh_port > 0 {
            set("sshd_port", json!(self.ssh_port));
        }
        if self.s.adopted {
            set("default", json!(false));
            set("_default_key", json!(false));
            set("state", json!(2)); // Managed in U7PG2 firmware 6.8.2
            set("x_aes_gcm", json!(self.s.gcm));
            set("bootrom_version", json!("unknown"));
        }
        Ok(m)
    }

    /// Applies a decoded reply to the session.
    pub fn handle(&mut self, js: &[u8], now: Time) -> Result<Outcome> {
        let doc = json::repair(js);
        let not_json = |e: Error| e.context("reply is not JSON");
        let fields = json::object(&doc, "device.Reply").map_err(not_json)?;
        let r = Reply::parse(&fields).map_err(not_json)?;
        if r.kind.is_empty() {
            // e.g. the AP's own inform sent back to it: It decodes under the
            // AP's key, but it is no answer of the controller
            return Err(err!("reply has no type: ignored"));
        }
        let mut o = Outcome { server_time: server_time(&r.server_time), ..Default::default() };
        if r.interval > 0 {
            // A number that does not fit wraps, mostly to less than nothing,
            // which the loop leaves alone.
            o.interval = Dur(r.interval.wrapping_mul(clock::SECOND.0));
        }
        if r.kind != "setparam" {
            self.same_params = 0; // the controller moved on
        }
        match r.kind.as_str() {
            "noop" => {
                o.immediate = r.immediate != 0;
                o.event(format!("noop interval={} immediate={}", r.interval, r.immediate));
            }
            "setparam" => self.setparam(&r, now, &mut o),
            "upgrade" => self.upgrade(&r.version, &r.url, now, &mut o),
            "reboot" => {
                self.boot = now;
                o.immediate = true;
                o.actions.push(Action::Reboot);
                o.event("reboot requested");
            }
            "setdefault" => self.setdefault(&mut o),
            "cmd" => self.cmd(&r, &fields, &doc, now, &mut o),
            kind => {
                o.unknown = true;
                o.event(format!("reply type {}: ignored", quote(kind)));
                self.note("reply", kind, &redact_reply(&doc), now, &mut o);
            }
        }
        self.note_unread(&fields, &r, now, &mut o);
        // The raw reply helps with a request the daemon does not know yet. It is
        // logged without the values of secret-looking fields: a controller sends
        // one-time tokens and passwords in some commands.
        if r.cmd.contains("guest") {
            o.event(format!("  raw reply: {}", redact_reply(&doc)));
        }
        if o.events.iter().any(|e| e.contains("ignored")) {
            o.event(format!("  raw reply: {}", redact_reply(&doc)));
        }
        Ok(o)
    }

    fn setparam(&mut self, r: &Reply, now: Time, o: &mut Outcome) {
        let (mut cv, mut authkey, mut gcm, mut inform_url) = ("", "", "", "");
        let mut keys = Vec::new();
        for line in r.mgmt_cfg.split('\n') {
            let Some((k, v)) = line.trim().split_once('=') else { continue };
            keys.push(k);
            if !MGMT_KEYS.contains(&k) {
                self.note("mgmt_cfg", k, &redact_value(k, v), now, o);
            }
            match k {
                "cfgversion" => cv = v,
                "authkey" => authkey = v,
                "use_aes_gcm" => gcm = v,
                "inform_url" => inform_url = v,
                "led_enabled" => {
                    let on = v == "true";
                    if on != self.s.led || !self.led_known {
                        (self.s.led, self.led_known) = (on, true);
                        o.changed = true;
                        o.actions.push(Action::Led(on));
                    }
                }
                _ => {}
            }
        }
        if !r.cfg_version.is_empty() {
            cv = &r.cfg_version; // full provisioning carries it top-level too
        }
        let mut ev = format!("setparam: mgmt_cfg keys={}", text::list(keys));
        if !r.mgmt_cfg.is_empty() && r.mgmt_cfg != self.s.mgmt_cfg {
            self.s.mgmt_cfg.clone_from(&r.mgmt_cfg);
            o.changed = true;
        }
        // "Override inform host" (or a migration): the controller names the
        // address to inform to and repeats the setparam until we report it.
        if !inform_url.is_empty() && inform_url != self.s.inform_url {
            if valid_inform_url(inform_url) {
                ignore(write!(ev, " inform_url {} -> {inform_url}", self.s.inform_url));
                self.set_inform_url(inform_url, "");
                o.changed = true;
            } else {
                ignore(write!(ev, " (ignored a malformed inform_url {})", quote(inform_url)));
            }
        }
        if !cv.is_empty() && cv != self.s.cfg_version {
            // The version may arrive before system_cfg. Remember which version
            // actually failed until a complete replacement is safely on disk.
            if self.s.rolled_back && self.s.rollback_version.is_empty() {
                self.s.rollback_version.clone_from(&self.s.cfg_version);
            }
            self.refusal_repeats = 0;
            ignore(write!(ev, " cfgversion {}->{cv}", self.s.cfg_version));
            self.s.cfg_version = cv.into();
            o.changed = true;
        }
        // Take a new key only while still on the factory key (unifi-emu: the
        // classic stuck-adopt bug otherwise).
        if !authkey.is_empty() && inform::parse_key(authkey).is_err() {
            ev += " (ignored an authkey that is no key)";
        } else if !authkey.is_empty() && authkey != DEFAULT_KEY_HEX {
            if self.s.key == DEFAULT_KEY_HEX {
                self.s.key = authkey.into();
                self.s.adopted = true;
                o.changed = true;
                ev += " ADOPTED: new authkey stored";
            } else if authkey != self.s.key {
                ev += " (ignored a different authkey: already hold a non-default key)";
            }
        }
        if gcm == "true" && !self.s.gcm {
            self.s.gcm = true;
            o.changed = true;
            ev += " GCM on";
        }
        let mut system_cfg = r.system_cfg.as_str();
        if !system_cfg.is_empty() && self.repeats_refused(system_cfg) {
            system_cfg = "";
            // Network may keep provisioning instead of delivering commands.
            // Acknowledge only after the retry decision, without a flash write.
            if !self.waiting_rollback
                && self.s.retry_after == 0
                && self.recover_after.is_zero()
                && !self.retrying
                && self.refusal_repeats < 3
            {
                self.refusal_repeats = self.refusal_repeats.saturating_add(1);
                if self.refusal_repeats == 3 {
                    o.event("The last settings were rolled back. Reporting the requested version so UniFi can send commands. The settings remain unapplied. See oxidair -doctor.");
                }
            }
        }
        let unsaved = !system_cfg.is_empty() && !self.save_system_cfg(system_cfg, now, &mut ev, o);
        if let Some(blocked) = &r.blocked_sta {
            ignore(write!(ev, " blocked_sta={}", blocked.split_whitespace().count()));
            self.set_blocked(parse_macs(blocked), o);
        }
        // On a full flash the same settings come with every inform
        if !unsaved || self.same_params < 3 || self.same_params % 100 == 0 {
            o.event(ev);
        }
        // A real device informs right after applying a setparam. If the
        // controller keeps sending the very same one (it wants something we do
        // not do), stop hurrying after the third and keep the normal interval.
        let mut sum = Sha256::new();
        for part in [
            &r.cfg_version,
            "\0",
            &r.mgmt_cfg,
            "\0",
            system_cfg,
            "\0",
            r.blocked_sta.as_deref().unwrap_or("-"),
        ] {
            sum.update(part);
        }
        let sum = sum.finalize().into();
        if sum == self.last_param {
            self.same_params = self.same_params.saturating_add(1);
        } else {
            (self.last_param, self.same_params) = (sum, 0);
        }
        o.immediate = self.same_params < 3;
        if self.same_params == 3 {
            o.event("the controller repeats the same setparam: informing at the normal interval");
        }
    }

    /// Whether these are the settings that were rolled back. The controller
    /// may resend them on every inform. Spare the AP a flash write (and a
    /// history copy) each time.
    fn repeats_refused(&self, system_cfg: &str) -> bool {
        self.s.rolled_back
            && !self.s.awaiting_replacement()
            && self.s.system_cfg_n > 0
            && std::fs::read(self.state_dir.join("system_cfg.txt"))
                .is_ok_and(|old| old == system_cfg.as_bytes())
    }

    /// Returns whether the settings are on flash. If not, the AP does not say
    /// that it has them: The controller would not send them again, and they
    /// would be lost also when there is room later.
    fn save_system_cfg(&mut self, system_cfg: &str, now: Time, ev: &mut String, o: &mut Outcome) -> bool {
        o.changed = true;
        let path = self.state_dir.join("system_cfg.txt");
        // A plan can stop after applying request-level settings but
        // before confirming the WLANs. Check both versions on a repeat.
        let differs = |old: Vec<u8>| old != system_cfg.as_bytes();
        let changed = std::fs::read(&path).map_or(true, differs)
            || std::fs::read(self.state_dir.join(CONFIRMED_SETTINGS))
                .map_or_else(|e| e.kind() != std::io::ErrorKind::NotFound, differs);
        let hist = self.state_dir.join("system_cfg.history");
        let save = || write_file_atomic(&path, system_cfg.as_bytes(), 0o600);
        // The old versions are worth less than the new settings
        let saved = save().or_else(|_| {
            prune_history(&hist, 0);
            save()
        });
        if let Err(e) = saved {
            ignore(write!(
                ev,
                " (saving system_cfg failed: {e}. The AP keeps its settings and asks for these again)"
            ));
            self.s.cfg_version = NO_VERSION.into();
            return false;
        }
        o.system_cfg_saved = true;
        o.system_cfg_changed = changed;
        o.replacement = self.s.rolled_back;
        (self.s.rolled_back, self.s.retry_on_start, self.s.retry_after) = (false, false, 0);
        self.forget_rollback();
        o.guest_config_confirmed = self.s.system_cfg_n == 0;
        self.s.system_cfg_n = i64::try_from(system_cfg.len()).unwrap_or(i64::MAX);
        // keep every version, to see what the controller changed
        ignore(std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&hist));
        let name = format!("{}-{}.txt", clock::now().local("%Y%m%d-%H%M%S"), safe_name(&self.s.cfg_version));
        ignore(write_file_atomic(&hist.join(name), system_cfg.as_bytes(), 0o600));
        prune_history(&hist, HISTORY_KEEP);
        let sections = sections(system_cfg);
        let names = text::list(&sections);
        ignore(write!(ev, " system_cfg {} bytes saved (not applied), sections={names}", system_cfg.len()));
        if let Some(known) = self.known_section {
            for sec in sections.iter().map(|s| s.trim()) {
                if !sec.is_empty() && !sec.starts_with('#') && !known(sec) {
                    self.note("system_cfg", sec, "", now, o);
                }
            }
        }
        true
    }

    /// For the start of the daemon: The settings on flash must be those that the
    /// state knows. From a file that is cut off or gone nothing may be planned,
    /// it would take WLANs away. The controller is asked to send them again.
    pub fn check_settings(&mut self) {
        if self.s.system_cfg_n <= 0 {
            return;
        }
        let path = self.state_dir.join("system_cfg.txt");
        let size = std::fs::metadata(&path).map(|m| m.len());
        if size.as_ref().is_ok_and(|n| i64::try_from(*n) == Ok(self.s.system_cfg_n)) {
            return;
        }
        let found = size.map_or_else(|e| Error::from(e).to_string(), |n| format!("{n} bytes"));
        log!(
            "{}: {found}, {} bytes were saved. The AP keeps its settings, the controller is asked to send them again",
            path.display(),
            self.s.system_cfg_n
        );
        ignore(rename(&path, &with_suffix(&path, ".damaged")));
        self.s.cfg_version = NO_VERSION.into();
    }

    /// For the start of the daemon: The settings come with the radios that the
    /// controller knew. It sends none by itself when the user switches one more on
    /// in OpenWrt, so it is asked to. Settings that were refused stay refused.
    pub fn check_radios(&mut self, radios: usize) {
        if self.s.system_cfg_n <= 0 || !self.s.adopted || self.s.rolled_back {
            return;
        }
        let cfg = std::fs::read(self.state_dir.join("system_cfg.txt")).unwrap_or_default();
        let known = String::from_utf8_lossy(&cfg).lines().filter(|l| is_radio(l)).count();
        if known > 0 && known < radios {
            log!(
                "The settings are for {known} of {radios} radios: the controller is asked to send them again"
            );
            self.s.cfg_version = NO_VERSION.into();
        }
    }

    fn forget_rollback(&mut self) {
        self.s.rollback_at = 0;
        self.s.rollback_reason = RollbackReason::None;
        self.s.rollback_version.clear();
        (self.refusal_repeats, self.recover_after) = (0, Time::ZERO);
    }

    /// Moves to a new inform URL. When its host is a name, the controller's
    /// address is kept for it, for an AP that cannot resolve the name
    /// (OpenWrt's dnsmasq drops answers with private addresses): the SSH peer
    /// that sent set-adopt, else the address of the current URL, where the
    /// controller has just been reached.
    pub(crate) fn set_inform_url(&mut self, u: &str, peer: &str) {
        let old = std::mem::replace(&mut self.s.inform_url, u.into());
        let host = url_host(u);
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            return;
        }
        // a peer that is the AP itself is console SSH forwarded through it
        let peer = to4(peer).map(|ip| ip.to_string()).filter(|ip| *ip != self.dev.ip);
        let addr = match peer {
            Some(ip) => ip,
            None if host != url_host(&old) => inform::inform_ip(&old).unwrap_or_default(),
            None => String::new(),
        };
        if addr.is_empty() {
            return;
        }
        inform::set_inform_addr(&host, &addr);
        self.s.inform_addr.insert(host, addr);
    }

    fn upgrade(&mut self, version: &str, url: &str, now: Time, o: &mut Outcome) {
        // Never download or apply anything. Report the target version and fake
        // a reboot so the controller does not loop on the upgrade.
        let host = url.split_once("://").map_or(url, |(_, rest)| rest);
        let host = host.split('/').next().unwrap_or_default();
        // Network sends "unknown" for a manual update by URL.
        if !version.is_empty() && version != "unknown" && version != self.s.version {
            self.s.version = version.into();
            o.changed = true;
        }
        o.event(format!(
            "UPGRADE requested to {} (from host {host}): NOT applied, nothing downloaded; reporting {} and faking a reboot",
            quote(version),
            quote(&self.s.version)
        ));
        self.boot = now;
        o.immediate = true;
    }

    fn rotate_guest_token(&mut self, o: &mut Outcome) {
        if !self.s.guest_token.is_empty() {
            self.s.guest_token = new_guest_token().unwrap_or_else(|_| {
                o.event("portal token unavailable until restart");
                String::new()
            });
        }
    }

    pub(crate) fn setdefault(&mut self, o: &mut Outcome) {
        self.s.key = DEFAULT_KEY_HEX.into();
        self.s.gcm = false;
        self.s.adopted = false;
        self.s.confirmed = false;
        self.s.cfg_version = "0".into();
        // The rejected file stays on disk. A new adoption must supply its
        // own full settings before the AP may apply that file again.
        (self.s.retry_on_start, self.s.retry_after) = (false, 0);
        self.forget_rollback();
        self.s.mgmt_cfg.clear();
        // Keep the working AP configuration, but require the next controller
        // to confirm the file before reopening its portal. Retire old grants.
        self.s.system_cfg_n = 0;
        self.s.traffic_policy = None;
        self.s.guests.clear();
        self.s.guest_bindings.clear();
        self.s.client_rates.clear();
        self.rotate_guest_token(o);
        o.changed = true;
        o.immediate = true;
        o.reset = true;
        o.event("setdefault: back to the factory key (the AP itself is not reset)");
    }

    pub(crate) fn cmd(&mut self, r: &Reply, fields: &[Field<'_>], doc: &str, now: Time, o: &mut Outcome) {
        let cmd = r.cmd.as_str();
        // The one client a command is for. Anything else is logged.
        let client = |o: &mut Outcome| {
            if let [mac] = parse_macs(&r.mac).as_slice() {
                return Some(mac.clone());
            }
            o.event(format!("cmd {cmd}: bad mac {}: ignored", quote(&r.mac)));
            None
        };
        match cmd {
            "mesh-halt" => {
                // postInform rejects non-GCM replies once GCM is on. The
                // factory key is public, even in a GCM session.
                let own_key = self.s.adopted
                    && self.s.gcm
                    && !self.s.key.is_empty()
                    && !self.s.key.eq_ignore_ascii_case(DEFAULT_KEY_HEX);
                match halt_timeout(fields) {
                    Ok(timeout @ 1..=600) if own_key => {
                        o.actions.push(Action::MeshHalt(timeout));
                        o.event(format!("cmd mesh-halt for {timeout} s"));
                    }
                    _ => o.event("cmd mesh-halt declined"),
                }
            }
            "set-adopt" | "adopt" => {
                if !r.key.is_empty() {
                    if inform::parse_key(&r.key).is_err() {
                        o.event(format!("cmd {cmd}: ignored, the key is no key"));
                        return;
                    }
                    if r.key != self.s.key {
                        self.new_key();
                    }
                    self.s.key.clone_from(&r.key);
                    self.s.adopted = true;
                }
                if !r.uri.is_empty() && valid_inform_url(&r.uri) {
                    self.set_inform_url(&r.uri, "");
                }
                o.changed = true;
                o.immediate = true;
                o.event(format!("cmd {cmd}: key stored, uri={}", quote(&r.uri)));
            }
            "reboot" | "restart" => {
                self.boot = now;
                o.immediate = true;
                o.actions.push(Action::Reboot);
                o.event(format!("cmd {cmd}: reboot requested"));
            }
            "locate" | "set-locate" | "locate-on" => self.locate(true, cmd, o),
            "unset-locate" | "locate-off" | "stop-locate" => self.locate(false, cmd, o),
            "setdefault" => self.setdefault(o),
            "upgrade" => self.upgrade(&r.version, &r.url, now, o),
            "kick-sta" | "kick" | "disassoc-sta" => {
                let Some(mac) = client(o) else { return };
                o.immediate = true;
                o.event(format!("cmd {cmd}: kick {mac}"));
                o.actions.push(Action::Kick(mac));
            }
            "authorize-guest" => {
                let Some(mac) = client(o) else { return };
                (o.changed, o.immediate) = (true, true);
                let end = if r.end != 0 && r.end <= now.as_unix() {
                    o.event("cmd authorize-guest: expired grant ignored");
                    return;
                } else if r.end != 0 {
                    r.end
                } else if r.minutes > 0 {
                    (now + Dur(r.minutes.wrapping_mul(clock::MINUTE.0))).as_unix()
                } else {
                    (now + clock::HOUR * 8).as_unix() // the controller's default (expire 480 min)
                };
                self.s.guests.insert(mac.clone(), end);
                o.event(format!("cmd authorize-guest {mac} until {}", Time::unix(end).local("%H:%M")));
                o.actions.push(Action::GuestAuth(mac));
            }
            "unauthorize-guest" => {
                let Some(mac) = client(o) else { return };
                (o.changed, o.immediate) = (true, true);
                self.s.guests.remove(&mac);
                self.s.guest_bindings.remove(&mac);
                self.rotate_guest_token(o);
                o.event(format!("cmd unauthorize-guest {mac}"));
                o.actions.push(Action::GuestUnauth(mac));
            }
            "block-sta" | "unblock-sta" => {
                let Some(mac) = client(o) else { return };
                let mut set: BTreeSet<String> = self.s.blocked.iter().cloned().collect();
                o.event(format!("cmd {cmd} {mac}"));
                if cmd == "block-sta" {
                    set.insert(mac);
                } else {
                    set.remove(&mac);
                }
                self.set_blocked(set.into_iter().collect(), o);
            }
            "rate-update" => self.rate_update(r, fields, now, o),
            "scan" | "spectrum-scan" => {
                // neighbour scan / RF scan: the daemon scans the radios and reports
                // scan_table / spectrum_table (docs/internals.md)
                o.immediate = true;
                o.actions.push(if cmd == "scan" { Action::Scan } else { Action::SpectrumScan });
                o.event(format!("cmd {cmd}"));
            }
            "get-support-file" => {
                // A bundle of logs and settings for Ubiquiti's support, uploaded to
                // the controller. Not built on purpose: nobody supports this AP
                // there, and `oxidair -dump` is the scrubbed report for this project.
                // Nothing is sent in its place: the controller leaves "generating"
                // only when a file arrives or after three minutes, and an upload it
                // rejects changes nothing (tested).
                o.event("cmd get-support-file: not supported (README: Support file)");
            }
            "build-ssh-session" | "ssh-sdp-answer" | "close-ssh-session" => {
                // The debug terminal: a root shell over a WebRTC data channel, set up
                // through STUN/TURN servers of a third party. Not built on purpose.
                // The controller's window waits for the AP's connection offer;
                // reporting the session as "down" in ssh_session_table does not end
                // that wait (tested), so nothing is reported.
                o.event(format!("cmd {cmd}: the debug terminal is not supported (README: Debug terminal)"));
            }
            // UniFi firmware runs the shell command in this request. Never here.
            "run" => o.event("cmd run: refused (the daemon does not run shell commands for the controller)"),
            _ => {
                o.event(format!("cmd {}: ignored", quote(cmd)));
                self.note("cmd", cmd, &redact_reply(doc), now, o);
            }
        }
    }

    fn locate(&mut self, on: bool, cmd: &str, o: &mut Outcome) {
        self.s.locating = on;
        (o.changed, o.immediate) = (true, true);
        o.actions.push(Action::Locate(on));
        o.event(format!("cmd {cmd}: locate {}", if on { "on" } else { "off" }));
    }

    /// Re-reads settings carried by the last saved mgmt_cfg (LED) after a restart.
    pub fn restore_from_mgmt_cfg(&mut self) {
        for line in self.s.mgmt_cfg.split('\n') {
            if let Some(v) = line.trim().strip_prefix("led_enabled=") {
                (self.s.led, self.led_known) = (v == "true", true);
            }
        }
    }

    /// Records the blocked-client list; a change asks the AP to enforce it.
    fn set_blocked(&mut self, mut list: Vec<String>, o: &mut Outcome) {
        list.sort();
        if list == self.s.blocked {
            return;
        }
        let gone = self.s.blocked.iter().filter(|m| list.binary_search(m).is_err());
        o.actions.extend(gone.cloned().map(Action::Unblock));
        o.changed = true;
        o.actions.push(Action::Block);
        o.event(format!("blocked clients now {}", list.len()));
        self.s.blocked = list;
    }

    /// The AP is about to hold another key. That key has not been answered
    /// under yet, and GCM is something its controller switches on anew: Kept
    /// on, a first answer in CBC would be ignored for good.
    pub(crate) fn new_key(&mut self) {
        self.s.confirmed = false;
        self.s.gcm = false;
    }
}

/// Whether `u` can be an inform URL: http or https with a host. Anything else,
/// once stored, would fail every inform from then on.
pub fn valid_inform_url(u: &str) -> bool {
    let valid = |u: base::Url| matches!(u.scheme.as_str(), "http" | "https") && !u.hostname().is_empty();
    base::Url::parse(u).is_ok_and(valid) && !u.contains([' ', '\t', '\r', '\n'])
}

fn url_host(u: &str) -> String {
    base::Url::parse(u).map_or_else(|_| String::new(), |u| u.hostname().to_string())
}

fn halt_timeout(fields: &[Field<'_>]) -> Result<i64> {
    let mut timeout = 0;
    for f in fields.iter().filter(|f| f.is("timeout")) {
        f.set(&mut timeout)?;
    }
    Ok(timeout)
}

fn radio_stats(radios: Option<&[inform::Radio]>) -> Value {
    let row = |r: &inform::Radio| {
        json!({"name": r.name, "radio": r.radio, "channel": r.channel,
            "tx_power": r.max_txpower, "num_sta": 0, "cu_total": 0, "cu_self_rx": 0, "cu_self_tx": 0})
    };
    match radios {
        Some([]) => Value::Null,
        Some(radios) => radios.iter().map(row).collect(),
        None => inform::default_u7pg2_radios().iter().map(row).collect(),
    }
}

/// The top-level keys of system_cfg (e.g. "aaa", "radio", "wireless"), never
/// their values: system_cfg carries the Wi-Fi passphrase.
fn sections(cfg: &str) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    let key = |line: &'_ str| -> usize { line.find(['.', '=']).unwrap_or(0) };
    cfg.split('\n')
        .filter(|line| line.contains('='))
        .filter_map(|line| line.get(..key(line)))
        .filter(|top| seen.insert(*top))
        .collect()
}

/// An IPv4 address, also one written as IPv6.
fn to4(ip: &str) -> Option<Ipv4Addr> {
    match ip.parse().ok()? {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped(),
    }
}

/// Hides 32-hex keys in a string (for logging raw replies).
pub fn mask_hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = String::new(); // hex digits so far, less than a key
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
            if run.len() == 32 {
                out.push_str("<masked>");
                run.clear();
            }
        } else {
            out.push_str(&run);
            run.clear();
            out.push(c);
        }
    }
    out + &run
}

/// Six pairs of hex digits with colons.
pub(crate) fn is_mac(s: &str) -> bool {
    let pair = |p: &str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
    s.split(':').count() == 6 && s.split(':').all(pair)
}

/// Reads a whitespace-separated MAC list (the blocked_sta wire format is
/// newline-joined), lower-cased, sorted, without duplicates or malformed entries.
pub fn parse_macs(s: &str) -> Vec<String> {
    let set: BTreeSet<String> =
        s.split_whitespace().filter(|m| is_mac(m)).map(str::to_ascii_lowercase).collect();
    set.into_iter().collect()
}

/// How many system_cfg versions are kept (on an AP the state directory is on
/// flash: it must not grow).
pub const HISTORY_KEEP: usize = 20;
/// The cfgversion of an AP without settings. The controller sends them all.
const NO_VERSION: &str = "0";
/// The ending of the spare copy of the state, see `State::save`.
const SPARE: &str = ".spare";

/// `s` as a part of a file name: letters and digits only, at most 32 of them.
/// The version text comes from the controller's reply.
fn safe_name(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).take(32).collect()
}

/// Keeps the newest n files in dir (names sort by time).
fn prune_history(dir: &Path, n: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let entries: Vec<_> = entries.flatten().collect();
    if entries.len() <= n {
        return;
    }
    let files = entries.iter().filter(|e| !e.file_type().is_ok_and(|t| t.is_dir()));
    let mut names: Vec<_> = files.map(std::fs::DirEntry::file_name).collect();
    names.sort();
    for name in names.iter().take(names.len().saturating_sub(n)) {
        ignore(std::fs::remove_file(dir.join(name)));
    }
}

/// The line of system_cfg that names a radio: `radio.1.phyname=wifi0`.
fn is_radio(line: &str) -> bool {
    line.strip_prefix("radio.")
        .and_then(|l| l.split_once('.'))
        .and_then(|(_, l)| l.strip_prefix("phyname="))
        .is_some_and(|name| !name.trim().is_empty())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    p.into()
}

/// The mode is for a new file only. Not for a file that the daemon reads
/// again, see `write_file_atomic`.
pub fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let open = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(path);
    let mut f = open.map_err(|e| Error::io("open", path, &e))?;
    f.write_all(data).map_err(|e| Error::io("write", path, &e))
}

fn rename(from: &Path, to: &Path) -> Result<()> {
    std::fs::rename(from, to)
        .map_err(|e| Error::io("rename", format!("{} {}", from.display(), to.display()), &e))
}

/// Writes data next to path and renames it into place, so a reader or a power
/// cut never sees half a file. Some file systems of routers write the new name
/// before the data, hence the first sync. Others (F2FS) have the new name only
/// in memory for up to a minute. Without the second sync a power cut in that
/// minute would bring the old file back: an AP without the key of its adoption.
/// On a full flash the old file stays.
pub fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = with_suffix(path, ".tmp");
    let sync = |p: &Path| {
        let synced = std::fs::File::open(p).and_then(|f| f.sync_all());
        synced.map_err(|e| Error::io("fsync", p, &e))
    };
    let written = write_file(&tmp, data, mode).and_then(|()| sync(&tmp)).and_then(|()| rename(&tmp, path));
    written.inspect_err(|_| ignore(std::fs::remove_file(&tmp)))?;
    // The file is there whatever comes of this
    ignore(path.parent().map(sync));
    Ok(())
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
