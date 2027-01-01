// SPDX-License-Identifier: GPL-2.0-or-later

//! The program: sub-commands, what only prints, and the start and the end of
//! the daemon. The order of the steps is part of what works on routers.

use crate::daemon::{Console, Core, Daemon, Live, Uplink};
use crate::devicelogin::device_login;
use crate::discovery::{lan_addr, Announcements, Discoverer};
use crate::flag::Given;
use crate::ft::{load_roaming_peers, relay_possible, start_ft};
use crate::leaves::ClientWatch;
use crate::mesh::mesh_parent_element;
use crate::options::Options;
use crate::portal::PortalService;
use crate::radar::RadarWatch;
use crate::rollback::arm_recovery;
use crate::run::{fmt_health, guest_tick, parse_wlan_ids, Loop};
use crate::scan::Scanner;
use crate::syslog::{syslog_forwarder, SyslogDevice};
use crate::{doctor, meshparent, signals, wireprobe_linux};
use base::exec::Failed;
use base::net::{if_index, parse_mac, split_host_port};
use base::text::list;
use base::{bail, clock, err, ignore, log, quote, Dur, Error, Result, Url};
use crossbeam_channel::{bounded, never, Receiver};
use device::{AdoptRequest, Ledger, Session, SshAdopt, SshServer, State};
use models::Model;
use openwrt::{Client, NFTWatch, RadioCaps, Snapshot, Target};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

/// A line on stdout. `println!` would end the program with a panic when the
/// reader has gone (`oxidair -models | head -1`).
macro_rules! say {
    ($($t:tt)*) => { ignore(writeln!(std::io::stdout(), $($t)*)) };
}

const HOSTAPD_DIR: &str = "/var/run/hostapd";

/// The release build ends at a panic without a word. This line in the router's
/// log is what a report can show, so it has the place and nothing else.
fn name_panics() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(at) = info.location() {
            log!("panicked at {}:{}", at.file(), at.line());
        }
    }));
}

pub fn main() -> ExitCode {
    name_panics();
    ignore(signals::hang_up_reaches_commands());
    // `args` would end the program for an argument that is not UTF-8.
    let mut args = std::env::args_os().map(|a| a.to_string_lossy().into_owned());
    let program = args.next().unwrap_or_default();
    let args: Vec<String> = args.collect();
    match args.split_first() {
        Some((c, [])) if c == "restore-pending" => {
            return if openwrt::restore_at_boot().is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE };
        }
        Some((c, rest)) if c == "wire-probe" => {
            return ExitCode::from(u8::try_from(wireprobe_linux::wire_probe(rest)).unwrap_or(2));
        }
        Some((c, rest)) if c == "mesh-parent" => return ExitCode::from(meshparent::mesh_parent(rest)),
        _ => {}
    }
    let (o, given) = match Options::parse(&program, &args) {
        Ok(parsed) => parsed,
        Err(stop) => {
            ignore(std::io::stderr().write_all(stop.text.as_bytes()));
            return ExitCode::from(stop.code);
        }
    };
    match oxidair(o, &given) {
        Ok(code) => code,
        Err(e) => {
            log!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[expect(clippy::exit, reason = "a return would wait for a scan that runs, and everything is shut down")]
fn oxidair(o: Options, given: &Given) -> Result<ExitCode> {
    let overrides = parse_wlan_ids(&o.wlan_ids)?;
    if o.list_models {
        for m in models::all() {
            say!("{m}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    if o.doctor_on || o.plan_on || o.anon || o.status_on || o.quick {
        return Ok(ExitCode::from(doctor::diagnose(given, &o)));
    }
    if !o.dump.is_empty() {
        return dump(&o).map(|()| ExitCode::SUCCESS);
    }
    let Some(model) = models::lookup(&o.model_code) else {
        bail!("unknown UniFi model {} (see -models)", quote(&o.model_code));
    };
    let Some(mac) = parse_mac(&o.mac_str).filter(|[first, ..]| first & 1 == 0) else {
        bail!("bad MAC {}", quote(&o.mac_str));
    };
    let mac_text = base::net::mac_string(&mac);
    let mut ap = None;
    let mut snap = None;
    if o.ap_addr.is_empty() {
        let [first, ..] = mac;
        if first & 2 == 0 {
            bail!("refusing MAC {mac_text}: without -ap only a locally administered MAC is allowed");
        }
    } else {
        let cl = Arc::new(Client::new(target(&o, &o.ap_addr)));
        if o.apply && !o.suggest && o.ap_addr == "local" {
            guest_rules_first(&cl, Path::new(&o.state_dir));
            openwrt::watch_links(Arc::clone(&cl))?;
        }
        let s = cl
            .collect_for_inform(None)
            .or_else(|_| cl.collect_for_inform(None))
            .map_err(|e| e.context("reading the AP"))?;
        if o.suggest {
            suggest(&s);
            return Ok(ExitCode::SUCCESS);
        }
        check_ap(&s, &mac_text)?;
        ap = Some(cl);
        snap = Some(s);
    }
    let (mut d, mut l, rest) = start(o, given, &model, mac, ap.as_ref(), snap)?;
    l.overrides = overrides;
    d.run(ap.as_ref(), &mut l);
    d.shutdown(ap.as_deref(), rest);
    std::process::exit(0)
}

fn target(o: &Options, addr: &str) -> Target {
    Target {
        addr: addr.into(),
        user: o.ap_user.clone(),
        key_file: o.ap_key.clone(),
        known_hosts: o.ap_known_hosts.clone(),
        timeout: Dur::ZERO,
    }
}

/// The first reading and the plan take a while. An AP without guest rules gets
/// those that were saved for its start, as oxidair-early does at boot.
fn guest_rules_first(ap: &Client, state_dir: &Path) {
    if !std::fs::metadata(state_dir.join("system_cfg.txt")).is_ok_and(|m| m.len() > 0) {
        return;
    }
    match ap.load_guest_boot() {
        Ok(true) => log!("GUEST: The AP had no guest rules. Guests are cut off until they are loaded"),
        Ok(false) => {}
        Err(e) => log!("GUEST: The saved rules did not load: {e}"),
    }
}

/// -dump
fn dump(o: &Options) -> Result<()> {
    // without -ap: on the AP itself
    let addr = if o.ap_addr.is_empty() { "local" } else { &o.ap_addr };
    let b = Client::new(target(o, addr)).dump().map_err(|e| e.context("reading the AP"))?;
    let mut out = std::io::stdout();
    if o.dump == "-" {
        ignore(out.write_all(&b).and_then(|()| out.flush()));
        return Ok(());
    }
    device::write_file(Path::new(&o.dump), &b, 0o600)?;
    match openwrt::parse(&b, clock::now()) {
        Err(e) => say!("wrote {} (the daemon cannot read this AP: {e})", o.dump),
        Ok(s) => say!(
            "wrote {}: {}, {}, {} radios, {} ports",
            o.dump,
            quote(&s.model),
            s.release,
            s.radios.len(),
            s.ports.len()
        ),
    }
    say!("MAC and IP addresses, SSIDs and names are replaced, passwords are left out. Read the file before you share it.");
    Ok(())
}

/// -suggest
fn suggest(s: &Snapshot) {
    let d = s.describe();
    say!(
        "this AP: {}, bands {}, {} streams, Wi-Fi {}\nclosest UniFi models:",
        quote(&s.model),
        list(&d.bands),
        d.nss,
        d.gen
    );
    for m in models::suggest(&d).iter().take(5) {
        say!("   {m}");
    }
}

fn check_ap(s: &Snapshot, mac: &str) -> Result<()> {
    if !s.mac.eq_ignore_ascii_case(mac) {
        bail!("refusing: -mac {mac} is not the AP's MAC ({}, {})", s.mac, quote(&s.model));
    }
    log!("AP: {} {}, {}, ip {}, {} radios", quote(&s.model), s.release, s.mac, s.ip, s.radios.len());
    for r in &s.off_radios {
        log!("radio {r} is switched off in OpenWrt: left alone and not shown in the UniFi (to hand it over: uci set wireless.{r}.disabled=0; uci commit wireless; wifi; then restart oxidair)");
    }
    if s.radios.is_empty() && s.off_radios.is_empty() {
        log!("no Wi-Fi radio found: the UniFi will show this AP without radios (is a Wi-Fi driver installed, and rpcd-mod-iwinfo?)");
    }
    Ok(())
}

/// What runs beside the daemon and ends with it.
struct Beside {
    ssh: Option<SshServer>,
    announcements: Option<Announcements>,
}

fn start(
    o: Options,
    given: &Given,
    model: &Model,
    mac: [u8; 6],
    ap: Option<&Arc<Client>>,
    mut snap: Option<Snapshot>,
) -> Result<(Daemon, Loop, Beside)> {
    let local = o.ap_addr == "local";
    let profile = models::profile(*model);
    let mac_text = base::net::mac_string(&mac);
    let state_dir = PathBuf::from(&o.state_dir);
    let mut uplink = Uplink { port: o.uplink_name.clone(), ..Uplink::default() };
    let (mut mesh_element, mut mesh_helper) = (String::new(), String::new());
    let mut ap_host = split_host_port(&o.ap_addr).map_or_else(String::new, |(host, _)| host.to_string());
    if let Some(s) = &mut snap {
        s.uplink_name.clone_from(&o.uplink_name);
        s.rear_uplink = model.rear_uplink_port();
        uplink.follow(s);
        if local {
            ap_host.clone_from(&s.ip); // keeps the static-IP guard on (translate's network.rs)
            if let Ok(exe) = std::env::current_exe() {
                mesh_helper = exe.to_string_lossy().into_owned();
            }
            if o.mesh_down {
                mesh_element = mesh_parent_element(&mac_text, model);
            }
        } else if o.mesh_down {
            log!("MESH: -mesh-downlink needs the daemon on the AP (-ap local): off");
        }
    }
    make_state_dir(&state_dir)?;
    if local && ap.is_some_and(|ap| ap.is_local()) {
        crate::status::forget_contact();
    }
    let state_path = state_dir.join("state.json");
    crate::active::remove_leftovers(&state_dir);
    let loaded = State::recover(&state_path)?;
    let found = loaded.is_some();
    let mut state = loaded.unwrap_or_else(|| State::new(&o.inform_url));
    if !found || state.version == "unknown" {
        state.version.clone_from(&profile.version);
    }
    let option_noted = state.follow_option(&o.inform_url);
    for (host, ip) in &state.inform_addr {
        inform::set_inform_addr(host, ip);
    }
    let mut my_ip = local_ip_toward(&state.inform_url)?;
    if let Some(s) = &snap {
        my_ip.clone_from(&s.ip);
    }
    let dev = inform::Device {
        mac: mac.to_vec(),
        ip: my_ip.clone(),
        netmask: "255.255.255.0".into(),
        gateway: "192.168.1.1".into(),
        hostname: o.hostname.clone(),
        model: profile.model.clone(),
        model_display: profile.display.clone(),
        ..inform::Device::default()
    };
    let mut x = Session::new(state, dev, state_dir.clone());
    x.boot = clock::now();
    x.check_settings();
    if let Some(s) = &snap {
        x.check_radios(s.radios.len());
    }
    arm_recovery(&mut x);
    x.unhandled = Some(Ledger::open(state_dir.join("unhandled.json")));
    x.known_section = Some(translate::handled);
    if x.s.hash_id.is_empty() || option_noted {
        if x.s.hash_id.is_empty() {
            x.s.hash_id = device::new_hash_id()?;
        }
        x.s.save(&state_path)?;
    }
    if !o.portal_listen.is_empty() && x.s.guest_token.is_empty() {
        x.s.guest_token = device::new_guest_token()?;
        x.s.save(&state_path)?;
    }
    let portal = (ap.is_some() && !o.portal_listen.is_empty())
        .then(|| PortalService::new(&o.portal_listen, &x.s.guest_token, &mac_text));
    x.wifi_caps = word(o.wifi_caps);
    x.hw_caps = word(o.hw_caps);
    let mut caps = BTreeMap::new();
    if o.profile_caps {
        x.wifi_caps = word(profile.wifi_caps);
        x.wifi_caps2 = word(profile.wifi_caps2);
        x.fw_caps = word(profile.fw_caps);
        x.fw2_caps = word(profile.fw2_caps);
        for (band, r) in &profile.radios {
            let c = RadioCaps {
                ieee_modes: r.ieee_modes,
                radio_caps: r.radio_caps,
                radio_caps2: r.radio_caps2,
                has_dfs: r.has_dfs,
                has_fcc_dfs: r.has_fccdfs,
            };
            caps.insert(band.clone(), c);
        }
        log!(
            "profile caps: {} wifi_caps={} wifi_caps2={} fw_caps={} fw2_caps={}",
            profile.model,
            profile.wifi_caps,
            profile.wifi_caps2,
            profile.fw_caps,
            profile.fw2_caps
        );
    }
    let apply = ap.is_some() && o.apply;
    let scans = Scanner::new(load_roaming_peers(&state_dir), o.no_scan_neighbors, o.force_11k);
    let mut core = Core::new(o, apply, x, &state_dir);
    core.uplink = uplink;
    core.ap_host = ap_host;
    core.mesh_element = mesh_element;
    core.mesh_helper = mesh_helper;
    core.publish();
    let guest_ap = ap.cloned().unwrap_or_else(|| {
        // a made-up device
        Arc::new(Client::func(|_, _| Err(Failed::new(Error::new("no AP")))))
    });
    let mut d = Daemon::new(core, guest_ap, portal, scans);
    d.reports.caps = caps;
    if let (true, Some(ap)) = (local, ap) {
        // logread is ours
        let device = SyslogDevice {
            model: profile.model.clone(),
            mac: mac_text.replace(':', ""),
            hostname: d.core.opts.hostname.clone(),
            live: d.core.live.clone(),
        };
        let cfg_path = d.core.cfg_path();
        std::thread::Builder::new()
            .name("syslog-target".into())
            .spawn(move || syslog_forwarder(&device, &cfg_path))?;
        d.radar = Some(RadarWatch::new(HOSTAPD_DIR));
        d.clients = Some(client_watch(ap, d.core.opts.experience_checks));
    } else if d.core.opts.experience_checks && given.has("experience-checks") {
        log!("EXPERIENCE: -experience-checks needs the daemon on the AP (-ap local)");
    }
    d.discovery = start_discovery(&d.core, local, snap.as_ref());
    let (adopt, beside) = start_ssh(&mut d, given, model, mac, snap.as_ref())?;
    let s = &d.core.x.s;
    log!(
        "start: mac={mac_text} ip={my_ip} adopted={} gcm={} cfgversion={} version={} (state {})",
        s.adopted,
        s.gcm,
        s.cfg_version,
        s.version,
        if found { "loaded" } else { "new" }
    );
    d.core.console = start_console(&d.core.opts)?;
    let last_health = clock::now();
    d.core.x.restore_from_mgmt_cfg();
    d.reports.prev = Arc::new(snap.unwrap_or_default());
    if let Some(ap) = ap {
        d.led_update(ap); // flashing white until the controller answers
        if apply {
            if d.core.opts.ft_on && local {
                d.ft = start_ft(ap, d.core.opts.ft_verbose);
                d.core.ft_relay = d.ft.is_some();
            }
            d.acs.load(&state_dir.join("auto_channel.json"));
        } else {
            d.core.ft_relay = local && relay_possible(ap, d.core.opts.ft_on);
        }
    }
    let tick = guest_tick();
    if let Some(ap) = ap {
        if apply && local {
            d.guests.nft = Some(NFTWatch::new(Arc::clone(ap)));
            // The previous run's rules are live during the first plan.
            if let Ok(t) = ap.guest_table() {
                if let Some(t) = &t {
                    d.guests.redirect_first(&d.core, t);
                }
                let names = t.map_or_else(Vec::new, |t| t.ifnames);
                d.guests.watch_nft(&d.core, &names);
            }
        }
        if d.core.cfg_path().exists() {
            d.sync_ap(ap);
            d.guests.synced(&mut d.core);
        }
        d.sync_ft(ap);
    }
    let l = Loop {
        // The inform POST dials the address inform_ip reports (for a host name
        // the AP cannot resolve: the controller address learned at adoption).
        http: http::Client::new(Dur::secs(10), Box::new(inform::dial_context), http::Roots::system()),
        stop: signals::notify()?,
        adopt,
        tick,
        overrides: BTreeMap::new(),
        model: model.code.into(),
        mac: mac_text,
        last_health,
        last_listing: String::new(),
        wlan_bad_checks: 0,
    };
    Ok((d, l, beside))
}

/// The lower 32 bits.
fn word(caps: i64) -> u32 {
    let [_, _, _, _, a, b, c, d] = caps.to_be_bytes();
    u32::from_be_bytes([a, b, c, d])
}

fn make_state_dir(dir: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| Error::io("mkdir", dir, &e))?;
    ignore(std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)));
    Ok(())
}

fn client_watch(ap: &Client, experience_checks: bool) -> ClientWatch {
    let taps = if experience_checks { netcheck::Taps::new() } else { netcheck::Taps::new_address() };
    let joins = experience_checks.then(|| taps.watch.clone());
    let mut w = ClientWatch::new(HOSTAPD_DIR, ap.stations.clone(), joins);
    if experience_checks {
        let watch = taps.watch.clone();
        ap.stations.set_checks(move |mac, since, now| watch.check(mac, since, now));
    }
    w.taps = Some(taps);
    w
}

fn start_discovery(c: &Core, local: bool, snap: Option<&Snapshot>) -> Option<Arc<Discoverer>> {
    let o = &c.opts;
    if !o.discovery_on {
        return None;
    }
    if o.ssh_listen.is_empty() {
        log!("discovery: off, it needs the adoption responder (-ssh-listen)");
        return None;
    }
    let Some(s) = snap.filter(|_| local) else {
        log!("discovery: off, it needs the daemon on the AP (-ap local)");
        return None;
    };
    if let Err(e) = discovery::check_from(&o.discovery_from) {
        log!("{e}: discovery off");
        return None;
    }
    let lan = lan_addr(s.own_bridge(), &s.ip, &s.netmask);
    Some(Arc::new(Discoverer::new(&o.discovery_from, lan, c.x.s.adopted)))
}

fn start_ssh(
    d: &mut Daemon,
    given: &Given,
    model: &Model,
    mac: [u8; 6],
    snap: Option<&Snapshot>,
) -> Result<(Receiver<AdoptRequest>, Beside)> {
    let o = &d.core.opts;
    if o.ssh_listen.is_empty() {
        return Ok((never(), Beside { ssh: None, announcements: None }));
    }
    let Some((_, port)) = split_host_port(&o.ssh_listen) else {
        bail!("address {}: missing port in address", o.ssh_listen);
    };
    d.core.x.ssh_port = port.parse().unwrap_or(0);
    let allow = adopt_allow(given.has("console"), &o.console, &o.inform_url);
    let (requests, adopt) = bounded(4);
    // set-adopt and mgmt_cfg move the inform URL at runtime (and the
    // state keeps it): the session's current inform host is allowed too,
    // a name looked up as for inform_ip (`Core::live` is kept current
    // by the main loop). So is the AP itself, for console SSH that is forwarded
    // through it: With the address that it has now, as the last one can belong
    // to another device.
    let live = d.core.live.clone();
    let current = move |host: &str| admitted_now(&Live::get(&live), host);
    let ssh = SshAdopt {
        listen: o.ssh_listen.clone(),
        allow_from: allow.clone(),
        allow_func: Some(Arc::new(current)),
        host_key: d.core.state_dir.join("ssh_host_ed25519.pem"),
        requests,
        verify: Some(device_login(&d.core.cfg_path())),
        guests: d.discovery.clone().map(|d| -> Arc<dyn device::GuestGate> { d }),
    };
    let ssh = ssh.start().map_err(|e| e.context("ssh-adopt"))?;
    let port = d.core.x.ssh_port;
    log!(
        "ssh-adopt listening on {} (only from {} + current inform host + this AP), reported as sshd_port={port}",
        o.ssh_listen,
        list(&allow)
    );
    let mut announcements = None;
    if let (Some(disc), Some(s)) = (&d.discovery, snap) {
        let a = discovery::Announcement {
            mac: mac.to_vec(),
            ip: s.ip.parse().ok(),
            hostname: o.hostname.clone(),
            model: model.code.into(),
            version: model.version.into(),
            ssh_port: port.into(),
            ..Default::default()
        };
        announcements = Some(disc.run(a)?);
    }
    Ok((adopt, Beside { ssh: Some(ssh), announcements }))
}

/// Console health checks (development safety net) need the UniFi API key;
/// -health-every 0 runs without them (the daemon on the AP itself must never
/// hold that key). AP-side checks and rollbacks stay.
fn start_console(o: &Options) -> Result<Option<Console>> {
    if o.health_every <= Dur::ZERO {
        log!("console health checks off (-health-every 0)");
        return Ok(None);
    }
    let key = unifiapi::key_from_secrets()?;
    let api = unifiapi::Client::new(&o.console, "default", &key, &o.console_ca)?;
    let base = api.health().map_err(|e| err!("health check failed, not starting: {e} (certificate problem: See -console-ca, or -health-every 0 switches the checks off)"))?;
    log!("health: {}", fmt_health(&base));
    Ok(Some(Console { api, base }))
}

impl Daemon {
    /// Ends what others would notice, in this order.
    fn shutdown(&mut self, ap: Option<&Client>, beside: Beside) {
        if let Some(nft) = &mut self.guests.nft {
            nft.update(&[], false, false);
        }
        if let Some(ft) = &mut self.ft {
            ft.close();
        }
        drop(beside.ssh);
        drop(beside.announcements);
        if let Some(p) = &mut self.guests.portal {
            p.stop();
        }
        self.clients = None;
        self.radar = None;
        self.led.stop();
        self.scans.stop(); // last, as a scan that runs takes some seconds
        if let Some(ap) = ap {
            ap.close();
        }
    }
}

/// An address as it stands in an inform URL, also `fe80::1%br-lan`, and the
/// number of its interface (0 = none).
fn address(s: &str) -> Option<(IpAddr, u32)> {
    let (ip, zone) = s.split_once('%').unwrap_or((s, ""));
    let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
    if zone.is_empty() {
        return Some((ip, 0));
    }
    Some((ip, if_index(zone).or_else(|| zone.parse().ok())?))
}

/// a and b are one address, whatever their spelling.
fn same_addr(a: &str, b: &str) -> bool {
    address(a).is_some_and(|a| address(b) == Some(a))
}

/// The AP itself and the controller of the moment may log in on the adoption
/// port too.
fn admitted_now(now: &Live, host: &str) -> bool {
    !now.ap_ip.is_empty() && same_addr(&now.ap_ip, host)
        || inform::inform_ip(&now.inform_url).is_ok_and(|ip| same_addr(&ip, host))
}

/// Lists the hosts that may always log in on the adoption port. The console
/// that adopts is the one behind the inform URL. -console counts only when it
/// was given: Its default is a guess, and on another network that address can
/// be any device.
fn adopt_allow(console_set: bool, console: &str, inform_url: &str) -> Vec<String> {
    let mut allow = Vec::new();
    if console_set {
        allow.push(console.to_string());
    }
    if let Ok(u) = Url::parse(inform_url) {
        let host = u.hostname().to_string();
        if !host.is_empty() && !allow.contains(&host) {
            allow.push(host);
        }
    }
    allow
}

/// This host's address on the way to the controller.
fn local_ip_toward(inform_url: &str) -> Result<String> {
    let ip = inform::inform_ip(inform_url)?;
    let (ip, scope) = address(&ip).ok_or_else(|| err!("no address of the controller: {ip}"))?;
    let (any, to): (&str, SocketAddr) = match ip {
        IpAddr::V4(ip) => ("0.0.0.0:0", (ip, 9).into()),
        IpAddr::V6(ip) => ("[::]:0", SocketAddrV6::new(ip, 9, 0, scope).into()),
    };
    let c = UdpSocket::bind(any)?;
    c.connect(to)?;
    Ok(c.local_addr()?.ip().to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Starts the daemon on `ap`, lets the time pass, and stops it after one
    /// round of the loop.
    pub(crate) fn one_round(o: Options, ap: &Arc<Client>, later: impl FnOnce()) -> Result<()> {
        let snap = ap.collect_for_inform(None)?;
        let model = models::lookup(&o.model_code).ok_or_else(|| err!("no model"))?;
        let (mut d, mut l, beside) =
            start(o, &Given::default(), &model, [2, 0, 0, 0, 0, 1], Some(ap), Some(snap))?;
        d.scans.defer_background();
        later();
        let (stop, stopped) = bounded(1);
        ignore(stop.send(()));
        l.stop = stopped;
        d.run(Some(ap), &mut l);
        d.shutdown(Some(ap), beside);
        Ok(())
    }

    // Who may always log in on the adoption port. The default of -console must
    // not let 192.168.1.1 in on a network whose controller is elsewhere.
    #[test]
    fn who_may_adopt() {
        const CONSOLE: &str = "192.168.1.1";
        const URL: &str = "http://192.0.2.10:8080/inform";
        const AP: &str = "192.0.2.50";
        let given = |console: &'static str| ["-console", console].to_vec();
        for (name, args, url, want) in [
            ("default console, default inform URL", vec![], "http://192.168.1.1:8080/inform", vec![CONSOLE]),
            ("default console, custom inform URL", vec![], URL, vec!["192.0.2.10"]),
            ("console given", given("198.51.100.7"), URL, vec!["198.51.100.7", "192.0.2.10"]),
            ("console given as its default", given(CONSOLE), URL, vec![CONSOLE, "192.0.2.10"]),
            ("same as the inform host", given("192.0.2.10"), URL, vec!["192.0.2.10"]),
            (
                "console and another flag given",
                vec!["-console", "198.51.100.7", "-hostname", "x"],
                URL,
                vec!["198.51.100.7", "192.0.2.10"],
            ),
            ("another flag given", vec!["-hostname", "x"], URL, vec!["192.0.2.10"]),
            ("host name", vec![], "http://unifi.example:8080/inform", vec!["unifi.example"]),
            ("inform URL without a host", vec![], "/inform", vec![]),
            ("bad inform URL", vec![], "http://[::1", vec![]),
        ] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            let (o, given) = Options::parse("oxidair", &args).unwrap();
            assert_eq!(adopt_allow(given.has("console"), &o.console, url), want, "{name}");
        }
        // The AP has moved: Its old address can be that of any device now
        let now = Live { inform_url: URL.into(), ap_ip: "198.51.100.60".into(), ..Live::default() };
        for (host, want) in [("198.51.100.60", true), ("192.0.2.10", true), (AP, false), ("", false)] {
            assert_eq!(admitted_now(&now, host), want, "{host}");
        }
        assert!(!admitted_now(&Live::default(), ""));
    }

    // After a restart the daemon must start even when the AP cannot resolve
    // the inform host (.invalid never resolves): it uses the learned address.
    #[test]
    fn local_ip_toward_a_learned_address() {
        inform::set_inform_addr("unifi.invalid", "127.0.0.1");
        assert_eq!(local_ip_toward("http://unifi.invalid:8080/inform").unwrap(), "127.0.0.1");
    }

    // The check after an apply dials the controller like the inform POST does,
    // so a name the AP cannot resolve does not roll every apply back.
    #[test]
    fn reachable_at_a_learned_address() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        inform::set_inform_addr("ctrl.invalid", "127.0.0.1");
        // musl asks a DNS server that is not there for 5 s, all the time that
        // the check has. A failed lookup is not repeated for a minute.
        inform::inform_ip("http://ctrl.invalid/").unwrap();
        let port = l.local_addr().unwrap().port();
        crate::reach::reachable(&format!("http://ctrl.invalid:{port}/inform")).unwrap();
    }

    #[test]
    fn same_addresses() {
        assert!(same_addr("192.0.2.1", "::ffff:192.0.2.1") && !same_addr("x", "x"));
    }

    // http://[fe80::1%25br-lan]:8080/inform: a controller on the link
    #[test]
    fn addresses_with_an_interface() {
        let lo = if_index("lo").unwrap();
        assert_eq!(address("fe80::1%lo"), Some(("fe80::1".parse().unwrap(), lo)));
        assert!(same_addr("fe80::1%lo", &format!("fe80::1%{lo}")));
        assert!(!same_addr("fe80::1%lo", "fe80::1") && !same_addr("fe80::1%lo", "fe80::2%lo"));
        assert_eq!(address("fe80::1%no-such-device"), None);
        // Needs no answer, only a route on that interface
        if let Ok(ip) = local_ip_toward("http://[::1%25lo]:8080/inform") {
            assert_eq!(ip, "::1");
        }
    }
}
