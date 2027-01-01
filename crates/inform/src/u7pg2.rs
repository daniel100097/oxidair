// SPDX-License-Identifier: GPL-2.0-or-later

use base::{
    bail,
    clock::{self, MINUTE},
    err, log, quote, Dur, Error, Result, Time,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Mutex, OnceLock},
};

pub const U7PG2_MODEL: &str = "U7PG2";
pub const U7PG2_MODEL_DISPLAY: &str = "UniFi AP-AC-Pro";
pub const U7PG2_VERSION: &str = "6.8.2.15592";
// Bits 0 and 1 are not among the 22 fw_caps bits the controller tests.
pub const PLACEHOLDER_FW_CAPS: i64 = 3;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize), serde(default))]
pub struct Radio {
    pub name: String,
    pub radio: String,
    pub channel: Value,
    pub ht: String,
    pub min_txpower: i64,
    pub max_txpower: i64,
    pub nss: i64,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub tx_power: Value,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tx_power_mode: String,
    pub radio_caps: i64,
    pub antenna_gain: i64,
    #[serde(rename = "builtin_antenna")]
    pub builtin_ant: bool,
    #[serde(rename = "builtin_ant_gain")]
    pub builtin_gain: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub mac: Vec<u8>,
    pub ip: String,
    pub netmask: String,
    pub gateway: String,
    pub hostname: String,
    pub serial: String,
    pub inform_url: String,
    pub uptime: i64,
    pub time: i64,
    pub radios: Option<Vec<Radio>>,
    pub model: String,
    pub model_display: String,
}

/// Pending fields. An adopted session replaces the relevant entries.
pub fn u7pg2_fields(d: &Device) -> Result<serde_json::Map<String, Value>> {
    fields(d, inform_ip)
}

fn fields(
    d: &Device,
    resolve: impl FnOnce(&str) -> Result<String>,
) -> Result<serde_json::Map<String, Value>> {
    if d.mac.len() != 6 {
        bail!("u7pg2: MAC must be 6 bytes")
    }
    // Network rejects a zone on the reported address. Keep it for dialing.
    let ip = resolve(&d.inform_url)?;
    let ip = ip.split_once('%').map_or(ip.as_str(), |(addr, _)| addr);
    let mac = base::net::mac_string(&d.mac);
    let serial =
        if d.serial.is_empty() { mac.replace(':', "").to_ascii_uppercase() } else { d.serial.clone() };
    let model = if d.model.is_empty() { U7PG2_MODEL } else { &d.model };
    let display = if d.model_display.is_empty() { U7PG2_MODEL_DISPLAY } else { &d.model_display };
    let defaults;
    let radios = if let Some(r) = &d.radios {
        r
    } else {
        defaults = default_u7pg2_radios();
        &defaults
    };
    // A regular inform carries no "_type". Pending devices claim no
    // features unless the session adds measured capability words.
    let Value::Object(m) = serde_json::json!({
        "mac": mac, "serial": serial,
        "model": model, "model_display": display, "display_name": display,
        "type": "uap", "version": U7PG2_VERSION, "board_rev": 0,
        "ip": d.ip, "netmask": d.netmask, "gateway_ip": d.gateway, "hostname": d.hostname,
        "inform_url": d.inform_url, "inform_ip": ip, "uptime": d.uptime, "time": d.time,
        "cfgversion": "0", "state": 1, "default": true, "_default_key": true,
        "x_authkey": crate::DEFAULT_KEY_HEX,
        "isolated": false, "locating": false, "selfrun_beacon": true,
        "fw_caps": PLACEHOLDER_FW_CAPS,
        "uplink": "eth0", "has_eth1": false,
        "if_table": [{"name": "eth0", "mac": mac, "ip": d.ip, "netmask": d.netmask, "up": true}],
        "radio_table": radios, "vap_table": []
    }) else {
        bail!("u7pg2: invalid fields")
    };
    Ok(m)
}

/// Both AC-Pro bands are 3x3. Power ranges come from the hardware DB.
pub fn default_u7pg2_radios() -> Vec<Radio> {
    let ng = Radio {
        name: "wifi0".into(),
        radio: "ng".into(),
        channel: "auto".into(),
        ht: "20".into(),
        min_txpower: 5,
        max_txpower: 22,
        nss: 3,
        tx_power: "auto".into(),
        tx_power_mode: "auto".into(),
        radio_caps: 0,
        antenna_gain: 3,
        builtin_ant: true,
        builtin_gain: 3,
    };
    let na =
        Radio { name: "wifi1".into(), radio: "na".into(), ht: "80".into(), max_txpower: 23, ..ng.clone() };
    vec![ng, na]
}

fn host_of(url: &str) -> String {
    let url = url.split_once("://").map_or(url, |(_, s)| s);
    let authority = url.split_once('/').map_or(url, |(s, _)| s);
    let host = authority.rsplit_once('@').map_or(authority, |(_, s)| s);
    let host = match host.rsplit_once(':') {
        Some((h, port))
            if !port.contains(['[', ']'])
                && (!h.contains([':', '[', ']']) || (h.starts_with('[') && h.ends_with(']'))) =>
        {
            h
        }
        _ => host,
    };
    let host = host.strip_prefix('[').unwrap_or(host);
    host.strip_suffix(']').unwrap_or(host).replacen("%25", "%", 1)
}

#[derive(Default)]
struct Entry {
    ip: String,
    at: Time,
    failed_at: Time,
    learned: String,
    warned: bool,
}

#[derive(Default)]
struct Resolver {
    names: BTreeMap<String, Entry>,
}

impl Resolver {
    fn learn(&mut self, host: &str, ip: &str) {
        self.names.entry(host.into()).or_default().learned = ip.into();
    }

    fn resolve(&mut self, url: &str, lookup: impl FnOnce(&str) -> Result<Vec<IpAddr>>) -> Result<String> {
        let host = host_of(url);
        if host.is_empty() {
            bail!("u7pg2: inform_url has no host: {}", quote(url))
        }
        let (addr, zone) = host.split_once('%').unwrap_or((&host, ""));
        match addr.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if addr == host => return Ok(ip.to_string()),
            Ok(IpAddr::V6(ip)) if !zone.is_empty() || addr == host => {
                if ip.is_unicast_link_local() && zone.is_empty() {
                    bail!("u7pg2: a link-local inform_url host needs its interface, as in [fe80::1%25br-lan]: {}",quote(url))
                }
                if let Some(v4) = ip.to_ipv4_mapped() {
                    return Ok(v4.to_string());
                }
                return Ok(if zone.is_empty() { ip.to_string() } else { format!("{ip}%{zone}") });
            }
            _ => {}
        }
        let e = self.names.entry(host.clone()).or_default();
        if !e.ip.is_empty() && clock::since(e.at) < MINUTE * 5 {
            return Ok(e.ip.clone());
        }
        // Remember failure even when adoption has not yet supplied the
        // fallback. Without an address we still retry on every request.
        if (e.ip.is_empty() && e.learned.is_empty()) || clock::since(e.failed_at) >= MINUTE {
            let ips = lookup(&host);
            let mut first = None;
            if let Ok(ips) = &ips {
                for ip in ips {
                    match ip.to_canonical() {
                        IpAddr::V4(ip) => {
                            first = Some(ip.to_string());
                            break;
                        }
                        IpAddr::V6(ip) if first.is_none() && !ip.is_unicast_link_local() => {
                            first = Some(ip.to_string());
                        }
                        IpAddr::V6(_) => {}
                    }
                }
            }
            if let Some(ip) = first {
                e.ip.clone_from(&ip);
                e.at = clock::now();
                e.failed_at = Time::ZERO;
                return Ok(ip);
            }
            e.failed_at = clock::now();
            if e.ip.is_empty() && e.learned.is_empty() {
                let why = ips.err().map_or_else(|| "<nil>".into(), |e| e.to_string());
                bail!("u7pg2: inform_url host {} has no address ({why})", quote(&host))
            }
        }
        if !e.ip.is_empty() {
            return Ok(e.ip.clone());
        }
        if !e.warned {
            e.warned = true;
            let domain =
                host.split_once('.').map(|(_, tail)| tail).filter(|s| !s.is_empty()).unwrap_or(&host);
            log!("inform host {host} does not resolve on this AP (OpenWrt's dnsmasq drops answers with private addresses); using {}, the controller address learned at adoption. To fix DNS: uci add_list dhcp.@dnsmasq[0].rebind_domain='{domain}' && uci commit dhcp && /etc/init.d/dnsmasq restart",e.learned);
        }
        Ok(e.learned.clone())
    }
}

// The SSH allow list, inform body and HTTP dialer must see the same answer.
fn resolver() -> std::sync::MutexGuard<'static, Resolver> {
    static DNS: OnceLock<Mutex<Resolver>> = OnceLock::new();
    DNS.get_or_init(Mutex::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn inform_ip(url: &str) -> Result<String> {
    resolver().resolve(url, |host| {
        let addrs = (host, 0).to_socket_addrs().map_err(|e| err!("lookup {host}: {}", Error::from(e)))?;
        Ok(addrs.map(|a| a.ip()).collect())
    })
}

pub fn set_inform_addr(host: &str, ip: &str) {
    resolver().learn(host, ip);
}

pub fn dial_context(host: &str, port: u16, timeout: Dur) -> Result<TcpStream> {
    let start = clock::now();
    let ip = inform_ip(host)?;
    connect(&ip, port, timeout - clock::since(start))
}

fn connect(ip: &str, port: u16, timeout: Dur) -> Result<TcpStream> {
    let (host, zone) = ip.split_once('%').unwrap_or((ip, ""));
    let ip = host.parse::<IpAddr>().map_err(|_| err!("dial tcp: invalid address"))?;
    let mut addr = SocketAddr::new(ip, port);
    if let SocketAddr::V6(addr) = &mut addr {
        if !zone.is_empty() {
            addr.set_scope_id(base::net::if_index(zone).or_else(|| zone.parse().ok()).unwrap_or_default());
        }
    }
    if timeout <= Dur::ZERO {
        return Err(err!("dial tcp {addr}: i/o timeout").with_kind(base::error::Kind::Timeout));
    }
    TcpStream::connect_timeout(&addr, timeout.std()).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            err!("dial tcp {addr}: i/o timeout").with_kind(base::error::Kind::Timeout)
        } else {
            Error::from(e).context(format!("dial tcp {addr}: connect"))
        }
    })
}

#[cfg(test)]
#[path = "u7pg2_tests.rs"]
mod tests;
