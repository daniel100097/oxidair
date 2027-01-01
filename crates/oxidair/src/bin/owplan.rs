// SPDX-License-Identifier: GPL-2.0-or-later

//! Print the changes for a saved system_cfg. Never apply them.

mod common;

use base::net::split_host_port;
use base::{err, quote, text::list, Result};
use openwrt::{Client, Target};
use oxidair::flag::Value;
use oxidair::settings;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use translate::Features;

fn main() -> ExitCode {
    let mut target = Target::default();
    let mut cfg = "system_cfg.txt".to_string();
    let mut model = "U7PG2".to_string();
    let mut uplink = String::new();
    let mut flags = common::flags(&mut target);
    flags.add(
        "cfg",
        Value::Str(&mut cfg),
        "system_cfg from the controller (saved by the daemon in its state directory)",
    );
    flags.add("model", Value::Str(&mut model), "UniFi model code for port numbering");
    flags.add("uplink-port", Value::Str(&mut uplink), "explicit uplink port (e.g. wan); empty = auto-detect");
    if let Err(code) = common::parse(flags) {
        return code;
    }
    common::finish(plan(target, &cfg, &model, &uplink, &mut io::stdout().lock()))
}

fn plan(target: Target, cfg: &str, code: &str, uplink: &str, w: &mut dyn Write) -> Result<()> {
    let model = models::lookup(code).ok_or_else(|| err!("unknown UniFi model {}", quote(code)))?;
    let b = settings::read_settings(Path::new(cfg))?;
    let addr = split_host_port(&target.addr).map_or_else(String::new, |(host, _)| host.into());
    let ap = Client::new(target);
    let out = ap.run("uci show wireless; uci show system; uci show network")?;
    let mut f = ap.features();
    f.ap_addr = addr;
    f.uplink_port = uplink.into();
    if let Ok(mut s) = ap.collect() {
        s.uplink_name = uplink.into();
        s.rear_uplink = model.rear_uplink_port();
        if s.switch_jack(uplink) {
            f.uplink_port.clear();
        }
        f.switch_uplink = s.uplink_port_name().into();
        f.switch_ports = s.downlink_ports();
    }
    writeln!(w, "AP hostapd features: {}", features(&f))?;
    let p = translate::plan(
        &translate::parse_cfg(&String::from_utf8_lossy(&b)),
        &translate::parse_uci(&String::from_utf8_lossy(&out)),
        &f,
    );
    writeln!(w, "{} change(s):", p.ops.len())?;
    for op in p.ops {
        writeln!(w, "  {op}")?;
    }
    writeln!(w, "notes:")?;
    for note in p.notes {
        writeln!(w, "  {note}")?;
    }
    writeln!(w, "not translated (yet): {}", list(p.skipped))?;
    Ok(())
}

fn map<K: Display, V: Display>(m: &BTreeMap<K, V>) -> String {
    format!("map{}", list(m.iter().map(|(k, v)| format!("{k}:{v}"))))
}

fn set(keys: &BTreeSet<String>) -> String {
    format!("map{}", list(keys.iter().map(|k| format!("{k}:true"))))
}

// All features with their names. The policy options are always unset for this
// standalone feature probe.
fn features(f: &Features) -> String {
    // The set has only the radios that support it. Show the others as false.
    let apvlan = f.apvlan.as_ref().map_or_else(
        || "map[]".into(),
        |supported| {
            let entries = f.channels.keys().map(|name| format!("{name}:{}", supported.contains(name)));
            format!("map{}", list(entries))
        },
    );
    let powers = list(f.tx_power.iter().map(|(k, (lo, hi))| format!("{k}:[{lo} {hi}]")));
    let channels = list(f.channels.iter().map(|(k, v)| format!("{k}:{}", map(v))));
    let auto = list(
        f.auto_channel.iter().map(|(k, v)| format!("{k}:{{Channel:{} HTMode:{}}}", v.channel, v.htmode)),
    );
    format!(
        concat!(
            "{{DeferVLANs:{} RefusedBridge:{} TDLS:{} PMKSA:{} OWETransition:{} OWE:{} ",
            "APAddr:{} UplinkPort:{} SwitchUplink:{} SwitchPorts:{} K:{} V:{} R:{} ",
            "BridgeFilter:{} BridgeMulticast:{} Force11k:{} MeshDown:{} Phys:{} Sections:{} ",
            "AllowWiredOnly:{} TxPower:map{} AutoChannel:map{} Channels:map{} ",
            "FTRelay:{} NoFTPSK:{} NoFTSAE:{} SplitBSSOptions:{} RequiresPSKFile:{} ",
            "APVLAN:{} RADIUS:{} EAPSHA256:{} DynamicVLAN:{} EnterpriseUnknown:{} ",
            "ProbeError:{} NoRadios:{} CCMP:{} CMAC:{}}}"
        ),
        f.defer_vlans,
        f.refused_bridge,
        f.tdls,
        f.pmksa,
        f.owe_transition,
        f.owe,
        f.ap_addr,
        f.uplink_port,
        f.switch_uplink,
        map(&f.switch_ports),
        f.k,
        f.v,
        f.r,
        f.bridge_filter,
        f.bridge_multicast,
        f.force11k,
        f.mesh_down,
        f.phys.as_ref().map_or_else(|| "map[]".into(), map),
        map(&f.sections),
        f.allow_wired_only,
        powers,
        auto,
        channels,
        f.ft_relay,
        set(&f.no_ft_psk),
        set(&f.no_ft_sae),
        f.split_bss_options,
        f.requires_psk_file,
        apvlan,
        f.radius,
        f.eap_sha256,
        f.dynamic_vlan,
        f.enterprise_unknown,
        f.probe_error,
        f.no_radios,
        map(&f.ccmp),
        map(&f.cmac)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_of_the_features() {
        let f = Features {
            switch_ports: BTreeMap::from([(2, "lan2".into()), (1, "lan1".into())]),
            tx_power: BTreeMap::from([("wifi0".into(), (1, 21))]),
            channels: BTreeMap::from([
                ("wifi0".into(), BTreeMap::from([(36, false), (52, true)])),
                ("wifi1".into(), BTreeMap::new()),
            ]),
            apvlan: Some(BTreeSet::from(["wifi0".into()])),
            ..Features::default()
        };
        let report = features(&f);
        assert!(report.contains("APVLAN:map[wifi0:true wifi1:false]"));
        assert!(report.contains("SwitchPorts:map[1:lan1 2:lan2]"));
        assert!(report.contains(
            "TxPower:map[wifi0:[1 21]] AutoChannel:map[] Channels:map[wifi0:map[36:false 52:true] wifi1:map[]]"
        ));
    }
}
