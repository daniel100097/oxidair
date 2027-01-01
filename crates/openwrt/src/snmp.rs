// SPDX-License-Identifier: GPL-2.0-or-later

//! SNMP the UniFi way (docs/internals.md). With SNMP on for the site, the
//! controller's system_cfg carries:
//!
//! ```text
//! snmp.status=enabled  snmp.version=1_2c|3|all
//! snmp.community=<v1/v2c community>        (1_2c, all)
//! snmp.user.1.name / snmp.user.1.password  (3, all)
//! snmp.location / snmp.contact             (per device, optional)
//! ```
//!
//! The daemon writes a net-snmp config (root-only: the community and password
//! are secrets) and procd runs snmpd on it (init script instance "snmp").

use crate::client::{sh_quote, Client, PUT};
use base::{bail, err, Result, StrMap};
use std::fmt::Write;
use translate::Cfg;

pub const SNMP_CONF: &str = "/etc/oxidair/snmpd.conf";

/// Printable, no spaces, and nothing that ends a quoted word in snmpd.conf.
fn safe(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| (0x21..=0x7e).contains(&b)) && !s.contains(['"', '\\'])
}

/// Builds snmpd.conf from system_cfg keys; "" = SNMP off.
pub fn snmp_config(cfg: &Cfg) -> Result<String> {
    if cfg.s("snmp.status") != "enabled" {
        return Ok(String::new());
    }
    let (v12, v3) = match cfg.s("snmp.version") {
        "1_2c" => (true, false),
        "3" => (false, true),
        "all" => (true, true),
        _ => bail!("missing or unknown SNMP version"),
    };
    let mut b = String::from("# unifi-openwrt: explicit SNMP settings\nagentaddress udp:161,udp6:161\n");
    for (key, name) in [("snmp.location", "sysLocation"), ("snmp.contact", "sysContact")] {
        // free text: one line, no quotes
        let s = cfg.s(key).replace(['\n', '\r'], " ").replace('"', "'");
        if !s.is_empty() {
            _ = writeln!(b, "{name} {s}");
        }
    }
    if v12 {
        let c = cfg.s("snmp.community");
        if c.is_empty() {
            bail!("missing SNMP v1/v2c community");
        }
        if !safe(c) {
            bail!("snmp community with characters snmpd.conf can't hold");
        }
        _ = writeln!(b, "rocommunity {c} default\nrocommunity6 {c} default");
    }
    if v3 {
        let (u, p) = (cfg.s("snmp.user.1.name"), cfg.s("snmp.user.1.password"));
        if u.is_empty() || p.is_empty() {
            bail!("missing SNMP v3 credentials");
        }
        if !safe(u) || !safe(p) || p.len() < 8 {
            bail!("snmp v3 user/password unusable (8+ printable characters, no quotes)");
        }
        _ = writeln!(b, "createUser {u} SHA \"{p}\" AES \"{p}\"\nrouser {u} priv");
    }
    Ok(b)
}

const SNMP_RUNNING: &str = r#"
running() {
	ubus call service list '{"name":"oxidair"}' 2>/dev/null |
		jsonfilter -e '@["oxidair"].instances.snmp.running' 2>/dev/null |
		grep -q true
}
"#;
const SNMP_REMOVE: &str = r#"rm -f "$f.new"
# A previous reload may have failed after removing the file.
[ -e "$f" ] || running || { echo same; exit 0; }
rm -f "$f"
"#;
const SNMP_INSTALL: &str = r#"cat > "$f.new"
same=0
if cmp -s "$f.new" "$f"; then same=1; rm -f "$f.new"; else settle "$f.new"; mv "$f.new" "$f"; fi
[ -x /usr/sbin/snmpd ] || { echo nosnmpd; exit 0; }
if [ $same = 1 ]; then
	# snmpd installed after the config was written, or its own service holds the port
	running && { echo same; exit 0; }
fi
"#;

fn snmp_script(conf: &str) -> String {
    let change = if conf.is_empty() { SNMP_REMOVE } else { SNMP_INSTALL };
    [
        "set -e\numask 077\nf=",
        SNMP_CONF,
        "\n",
        PUT,
        SNMP_RUNNING,
        change,
        "/etc/init.d/oxidair reload\necho changed",
    ]
    .concat()
}

impl Client {
    /// Installs or removes the snmpd config; the init script runs snmpd on a
    /// validated file (a reload starts or stops it). An unchanged config whose
    /// snmpd is not running is reloaded too: snmpd may have been installed
    /// later, and OpenWrt's own snmpd service may hold port 161. It returns
    /// whether something changed, also with an error.
    pub fn sync_snmp(&self, conf: &str) -> (bool, Result<()>) {
        let script = snmp_script(conf);
        match self.run_stdin(&format!("sh -c {}", sh_quote(&script)), conf.as_bytes()) {
            Err(f) => (false, Err(err!("snmp: {} ({})", f.err, String::from_utf8_lossy(&f.out).trim()))),
            Ok(out) => match String::from_utf8_lossy(&out).trim() {
                "nosnmpd" => (
                    true,
                    Err(err!("SNMP is on in the UniFi but snmpd is not installed (apk add snmpd, then /etc/init.d/oxidair reload)")),
                ),
                "changed" => (true, Ok(())),
                _ => (false, Ok(())),
            },
        }
    }
}

#[cfg(test)]
#[path = "snmp_tests.rs"]
mod tests;
