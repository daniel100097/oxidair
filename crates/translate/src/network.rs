// SPDX-License-Identifier: GPL-2.0-or-later

use crate::management::Management;
use crate::{indices, list_eq, Cfg, Op, Plan, UCI};
use base::{net::is_global_unicast, StrMap};
use std::net::Ipv4Addr;

/// The bridge that carries the AP's own address on a UniFi AP.
pub(crate) fn uplink_bridge(cfg: &Cfg) -> &str {
    match cfg.s("connectivity.uplink_bridge") {
        "" => "br0",
        v => v,
    }
}

fn uses_dhcp(cfg: &Cfg) -> bool {
    let bridge = uplink_bridge(cfg);
    indices(cfg, "dhcpc").iter().any(|n| {
        cfg.s(&format!("dhcpc.{n}.devname")) == bridge && cfg.s(&format!("dhcpc.{n}.status")) == "enabled"
    })
}

fn default_gateway(cfg: &Cfg) -> &str {
    indices(cfg, "route")
        .into_iter()
        .rev()
        .filter(|n| {
            cfg.s(&format!("route.{n}.status")) == "enabled" && cfg.s(&format!("route.{n}.ip")) == "0.0.0.0"
        })
        .map(|n| cfg.s(&format!("route.{n}.gateway")))
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}

/// What the controller says about a fixed address.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StaticAddress {
    /// DHCP
    None,
    Usable,
    Invalid,
}

/// Whether the AP could live with its fixed address in another network. An
/// address, a mask without holes, and a gateway in that network, if any.
pub(crate) fn static_address(cfg: &Cfg) -> StaticAddress {
    if uses_dhcp(cfg) {
        return StaticAddress::None;
    }
    let bridge = uplink_bridge(cfg);
    let n =
        indices(cfg, "netconf").into_iter().rev().find(|n| cfg.s(&format!("netconf.{n}.devname")) == bridge);
    let get = |opt: &str| n.map_or("", |n| cfg.s(&format!("netconf.{n}.{opt}")));
    let usable = || {
        let ip: Ipv4Addr = get("ip").parse().ok()?;
        let mask = u32::from(get("netmask").parse::<Ipv4Addr>().ok()?);
        let host = |a: Ipv4Addr| {
            let part = u32::from(a) & !mask;
            is_global_unicast(a) && part != 0 && part != !mask
        };
        let whole = mask.leading_ones().checked_add(mask.trailing_zeros()) == Some(32);
        let gateway = match default_gateway(cfg) {
            "" => None,
            g => Some(g.parse::<Ipv4Addr>().ok()?),
        };
        let near = |g: Ipv4Addr| host(g) && g != ip && u32::from(g) & mask == u32::from(ip) & mask;
        (whole && (8..=30).contains(&mask.leading_ones()) && host(ip) && gateway.is_none_or(near))
            .then_some(())
    };
    if usable().is_some() {
        StaticAddress::Usable
    } else {
        StaticAddress::Invalid
    }
}

/// Translate the management bridge to network.lan. A static IP different
/// from the one used to reach the AP would cut off the daemon, unless the AP
/// moves to another network with it.
pub(crate) fn plan_network(cfg: &Cfg, cur: &UCI, ap_addr: &str, m: &Management, r: &mut Plan) -> Vec<Op> {
    let mut ops = Vec::new();
    if cur.s("network.lan") != "interface" || cfg.s("netconf.status") != "enabled" {
        return ops;
    }
    if m.refused {
        r.note("netconf: the IP settings are for another network than the AP is in: left alone");
        return ops;
    }
    let bridge = uplink_bridge(cfg);
    let Some(n) =
        indices(cfg, "netconf").into_iter().rev().find(|n| cfg.s(&format!("netconf.{n}.devname")) == bridge)
    else {
        return ops;
    };
    // An unnumbered LAN carries client traffic. A DHCP client here could
    // replace a separate management default route.
    if cur.s("network.lan.proto") == "none" {
        r.note("netconf: network.lan is unnumbered (proto none): IP settings left alone");
        return ops;
    }
    let dhcp = uses_dhcp(cfg);
    let mut set = |opt: &str, value: &str| {
        let key = format!("network.lan.{opt}");
        if value.is_empty() {
            if let Some(old) = cur.get(&key) {
                ops.push(Op::del(key, old));
            }
        } else if cur.s(&key) != value {
            ops.push(Op::set(&key, value, cur.s(&key)));
        }
    };
    if dhcp {
        set("proto", "dhcp");
        for opt in ["ipaddr", "netmask", "gateway", "dns"] {
            set(opt, "");
        }
        return ops;
    }
    let ip = cfg.s(&format!("netconf.{n}.ip"));
    let mask = cfg.s(&format!("netconf.{n}.netmask"));
    if matches!(ip, "" | "0.0.0.0") || mask.is_empty() {
        r.note("netconf: static without an address: IP settings left alone");
        return ops;
    }
    if !ap_addr.is_empty() && ip != ap_addr && !m.moves {
        r.note(format!("netconf: static {ip} differs from the address the AP is reached on ({ap_addr}): not applied (would lose the AP)"));
        return ops;
    }
    let gateway = default_gateway(cfg);
    let dns: Vec<String> = indices(cfg, "resolv.nameserver")
        .into_iter()
        .filter(|n| cfg.s(&format!("resolv.nameserver.{n}.status")) != "disabled")
        .map(|n| cfg.s(&format!("resolv.nameserver.{n}.ip")))
        .filter(|ip| !ip.is_empty())
        .map(str::to_owned)
        .collect();
    set("proto", "static");
    set("ipaddr", ip);
    set("netmask", mask);
    set("gateway", gateway);
    let old = cur.s("network.lan.dns");
    if dns.is_empty() {
        set("dns", "");
    } else if !list_eq(old, &dns) {
        ops.push(Op::list("network.lan.dns", dns, old));
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_cfg, parse_uci};

    #[test]
    fn static_and_back() {
        let base = "netconf.status=enabled
netconf.1.status=enabled
netconf.1.devname=br0
connectivity.uplink_bridge=br0
dhcpc.status=enabled";
        let fixed = parse_cfg(&format!(
            "{base}
netconf.1.ip=192.0.2.2
netconf.1.netmask=255.255.255.0
route.status=enabled
route.1.status=enabled
route.1.devname=br0
route.1.ip=0.0.0.0
route.1.gateway=192.0.2.1
resolv.status=enabled
resolv.nameserver.1.ip=192.0.2.53"
        ));
        let dhcp = parse_cfg(&format!(
            "{base}
netconf.1.ip=0.0.0.0
dhcpc.1.status=enabled
dhcpc.1.devname=br0
resolv.nameserver.1.status=disabled"
        ));
        let cur = parse_uci(
            "network.lan=interface
network.lan.device='br-lan'
network.lan.proto='dhcp'",
        );
        let mut r = Plan::default();
        assert_eq!(
            plan_network(&fixed, &cur, "192.0.2.2", &Management::default(), &mut r),
            [
                Op::set("network.lan.proto", "static", "dhcp"),
                Op::add("network.lan.ipaddr", "192.0.2.2"),
                Op::add("network.lan.netmask", "255.255.255.0"),
                Op::add("network.lan.gateway", "192.0.2.1"),
                Op::list("network.lan.dns", vec!["192.0.2.53".into()], "")
            ]
        );
        assert_eq!(plan_network(&fixed, &cur, "192.0.2.99", &Management::default(), &mut r), []);
        assert_eq!(r.notes.len(), 1);
        let cur = parse_uci(
            "network.lan=interface
network.lan.device='br-lan'
network.lan.proto='static'
network.lan.ipaddr='192.0.2.2'
network.lan.netmask='255.255.255.0'
network.lan.gateway='192.0.2.1'
network.lan.dns='192.0.2.53'",
        );
        let ops = plan_network(&dhcp, &cur, "192.0.2.2", &Management::default(), &mut r);
        assert_eq!(ops.len(), 5);
        assert_eq!(ops[0], Op::set("network.lan.proto", "dhcp", "static"));
        assert!(ops[1..].iter().all(Op::is_del));
    }

    #[test]
    fn unnumbered_lan() {
        let cur = parse_uci(
            "network.lan=interface
network.lan.device='br-lan'
network.lan.proto='none'
network.management=interface
network.management.device='eth0.42'
network.management.proto='static'
network.management.ipaddr='192.0.2.2'
network.management.gateway='192.0.2.1'",
        );
        for dhcp in ["", "dhcpc.1.status=enabled\ndhcpc.1.devname=br0"] {
            let cfg = parse_cfg(&format!(
                "netconf.status=enabled
netconf.1.devname=br0
netconf.1.ip=192.0.2.2
netconf.1.netmask=255.255.255.0
{dhcp}"
            ));
            let mut r = Plan::default();
            assert_eq!(plan_network(&cfg, &cur, "192.0.2.2", &Management::default(), &mut r), []);
            assert_eq!(r.notes.len(), 1);
        }
    }
}
