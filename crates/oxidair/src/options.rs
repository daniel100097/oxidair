// SPDX-License-Identifier: GPL-2.0-or-later

//! The daemon's command line. The init script starts it with these flags.

use crate::flag::{FlagSet, Given, Stop, Value};
use base::clock::MINUTE;
use base::Dur;

/// The values of all flags. They stay as they are after the start.
#[derive(Clone, Debug)]
pub(crate) struct Options {
    pub inform_url: String,
    pub console_ca: String,
    pub console: String,
    pub mac_str: String,
    pub ap_addr: String,
    pub ap_user: String,
    pub ap_key: String,
    pub ap_known_hosts: String,
    pub hostname: String,
    pub wifi_caps: i64,
    pub uplink_name: String,
    pub no_scan_neighbors: bool,
    pub force_11k: bool,
    pub mesh_uplink: bool,
    pub mesh_down: bool,
    pub hw_caps: i64,
    pub portal_listen: String,
    pub led_idle: String,
    pub inform_every: Dur,
    pub model_code: String,
    pub list_models: bool,
    pub suggest: bool,
    pub profile_caps: bool,
    pub wlan_ids: String,
    pub apply: bool,
    pub stop_on_reset: bool,
    pub locate_beep_on: bool,
    pub state_dir: String,
    pub health_every: Dur,
    pub ssh_listen: String,
    pub discovery_on: bool,
    pub discovery_from: String,
    pub dump: String,
    pub doctor_on: bool,
    pub plan_on: bool,
    pub status_on: bool,
    pub quick: bool,
    pub anon: bool,
    pub ft_on: bool,
    pub ft_verbose: bool,
    pub experience_checks: bool,
    pub max_errors: i64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            inform_url: "http://192.168.1.1:8080/inform".into(),
            console: "192.168.1.1".into(),
            mac_str: "02:6f:77:72:74:01".into(),
            ap_user: "root".into(),
            ap_key: "ap_ed25519".into(),
            ap_known_hosts: "ap_known_hosts".into(),
            hostname: "OpenWrt".into(),
            model_code: "U7PG2".into(),
            stop_on_reset: true,
            locate_beep_on: true,
            state_dir: "oxidair-state".into(),
            health_every: MINUTE,
            ssh_listen: ":2222".into(),
            ft_on: true,
            console_ca: String::new(),
            ap_addr: String::new(),
            wifi_caps: 0,
            uplink_name: String::new(),
            no_scan_neighbors: false,
            force_11k: false,
            mesh_uplink: false,
            mesh_down: false,
            hw_caps: 0,
            portal_listen: String::new(),
            led_idle: String::new(),
            inform_every: Dur::ZERO,
            list_models: false,
            suggest: false,
            profile_caps: false,
            wlan_ids: String::new(),
            apply: false,
            discovery_on: false,
            discovery_from: String::new(),
            dump: String::new(),
            doctor_on: false,
            plan_on: false,
            status_on: false,
            quick: false,
            anon: false,
            ft_verbose: false,
            experience_checks: true,
            max_errors: 0,
        }
    }
}

impl Options {
    /// Reads the command line after the program's name.
    pub(crate) fn parse(program: &str, args: &[String]) -> Result<(Options, Given), Stop> {
        let mut o = Options::default();
        let given = o.flags(program).parse(args)?;
        Ok((o, given))
    }

    pub(crate) fn flags(&mut self, program: &str) -> FlagSet<'_> {
        let mut f = FlagSet::new(program);
        f.add("url", Value::Str(&mut self.inform_url), "controller inform URL (IP literal host)");
        f.add(
            "console-ca",
            Value::Str(&mut self.console_ca),
            "PEM CA bundle for console health checks (empty = system roots)",
        );
        f.add("console", Value::Str(&mut self.console), "console host for read-only health checks. When given, it may also log in on the adoption port (-ssh-listen)");
        f.add(
            "mac",
            Value::Str(&mut self.mac_str),
            "device MAC: made-up (02:...) without -ap; with -ap it must equal the AP's br-lan MAC",
        );
        f.add(
            "ap",
            Value::Str(&mut self.ap_addr),
            "real OpenWrt AP to report (ssh host:port); empty = made-up device",
        );
        f.add("ap-user", Value::Str(&mut self.ap_user), "ssh user on the AP");
        f.add("ap-key", Value::Str(&mut self.ap_key), "ssh key for the AP");
        f.add("ap-known-hosts", Value::Str(&mut self.ap_known_hosts), "known_hosts with the AP's key");
        f.add("hostname", Value::Str(&mut self.hostname), "hostname reported to the controller");
        f.add(
            "wifi-caps",
            Value::Int(&mut self.wifi_caps),
            "UNIFI_WIFI_CAP bitmap to claim (131072 = WPA3); only what the AP can do",
        );
        f.add(
            "uplink-port",
            Value::Str(&mut self.uplink_name),
            "port that is always the uplink (e.g. wan); empty = the port the gateway is behind",
        );
        f.add(
            "no-scan-neighbors",
            Value::Bool(&mut self.no_scan_neighbors),
            "omit scan hints from 802.11k neighbour reports and 802.11v requests",
        );
        f.add(
            "force-11k",
            Value::Bool(&mut self.force_11k),
            "802.11k on for every WLAN, also when the controller leaves it off (its UI has no switch for it)",
        );
        f.add(
            "mesh-uplink",
            Value::Bool(&mut self.mesh_uplink),
            "join the site's mesh as a wireless uplink when no cable is the uplink (AP-side watcher)",
        );
        f.add("mesh-downlink", Value::Bool(&mut self.mesh_down), "let other APs of the site without a cable uplink to this one over 5 GHz, while a cable is its own uplink (daemon on the AP)");
        f.add(
            "hw-caps",
            Value::Int(&mut self.hw_caps),
            "hw_caps to claim (2 = LED colour, 16384 = LED brightness); 0 = the model's",
        );
        f.add(
            "portal-listen",
            Value::Str(&mut self.portal_listen),
            "guest portal redirect endpoint (UniFi APs: :8882); empty = off",
        );
        f.add("led-idle", Value::Str(&mut self.led_idle), "idle LED effect instead of steady blue: \"rainbow\" (RGB LED rings, daemon on the AP); empty = blue like the UniFi model");
        f.add("inform-every", Value::Dur(&mut self.inform_every), "inform at least this often (0 = the controller's interval, 10 s); 2s makes the panel's live bars move");
        f.add(
            "model",
            Value::Str(&mut self.model_code),
            "UniFi model to be adopted as (see -models / -suggest)",
        );
        f.add("models", Value::Bool(&mut self.list_models), "list the UniFi AP models and exit");
        f.add(
            "suggest",
            Value::Bool(&mut self.suggest),
            "suggest the closest UniFi model for the AP (-ap) and exit",
        );
        f.add("profile-caps", Value::Bool(&mut self.profile_caps), "report the real U7PG2's capability words (wifi/fw/radio caps); the translator clamps what the AP can't do");
        f.add(
            "wlan-ids",
            Value::Str(&mut self.wlan_ids),
            "override WLAN short IDs in VAP reports (SSID=ID,SSID=ID)",
        );
        f.add(
            "apply",
            Value::Bool(&mut self.apply),
            "apply the controller's wireless settings to the AP (with automatic rollback); default log-only",
        );
        f.add(
            "stop-on-reset",
            Value::Bool(&mut self.stop_on_reset),
            "exit after a setdefault (device removed) instead of going pending again",
        );
        f.add("locate-beep", Value::Bool(&mut self.locate_beep_on), "beep on Locate (APs with a speaker)");
        f.add("state", Value::Str(&mut self.state_dir), "state directory (created mode 700)");
        f.add("health-every", Value::Dur(&mut self.health_every), "health check period");
        f.add("ssh-listen", Value::Str(&mut self.ssh_listen), "fake device SSH (adoption only); empty = off");
        f.add("discovery", Value::Bool(&mut self.discovery_on), "announce this AP on the LAN while it is not adopted, so the UniFi lists it without being given its address (for 15 minutes after the start; the adoption responder then also accepts hosts of the AP's subnet)");
        f.add("discovery-from", Value::Str(&mut self.discovery_from), "with -discovery: the only addresses or networks that may adopt the announced AP (e.g. 192.0.2.1 or 192.0.2.0/24); empty = the AP's own subnet");
        f.add("dump", Value::Str(&mut self.dump), "write what the daemon reads from the AP to this file, with MAC and IP addresses, SSIDs and names replaced, and exit (to attach to a bug report; \"-\" = standard output)");
        f.add("doctor", Value::Bool(&mut self.doctor_on), "check the setup of the AP this runs on and exit (0 = no check failed): Reads only, sends no inform");
        f.add("plan", Value::Bool(&mut self.plan_on), "print what the controller's last saved settings would change on the AP this runs on and exit: Applies nothing, sends no inform");
        f.add("status", Value::Bool(&mut self.status_on), "print the state of the AP this runs on as JSON, for the page in LuCI, and exit: Reads only, sends no inform");
        f.add("quick", Value::Bool(&mut self.quick), "with -status: Only what the daemon has written down, without a look at the radios and the controller");
        f.add(
            "anon",
            Value::Bool(&mut self.anon),
            "with -doctor: Replace MAC and IPv4 addresses and the controller's name (for a bug report)",
        );
        f.add("ft-relay", Value::Bool(&mut self.ft_on), "relay 802.11r key exchange and roam announcements between this AP and UniFi APs (daemon on the AP, kernel veth driver)");
        f.add(
            "ft-verbose",
            Value::Bool(&mut self.ft_verbose),
            "log every relayed 802.11r frame and roam announcement",
        );
        f.add("experience-checks", Value::Bool(&mut self.experience_checks), "watch the clients' DHCP, ARP, DNS and ping frames for their Wi-Fi experience score: Listens only (daemon on the AP)");
        f.add(
            "max-errors",
            Value::Int(&mut self.max_errors),
            "stop after this many bad answers in a row (0 = never: keep trying, up to a minute apart)",
        );
        f
    }
}
