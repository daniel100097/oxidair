// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{Cfg, Op, Plan, UCI};
use base::StrMap;

/// logd sends plain UDP only. The daemon sends UniFi-encrypted syslog
/// itself, so remove any previous logd target when encryption is enabled.
pub(crate) fn plan_syslog(cfg: &Cfg, cur: &UCI, r: &mut Plan) -> Vec<Op> {
    let ip = cfg.s("syslog.remote.ip");
    let port = cfg.s("syslog.remote.port");
    let enabled =
        cfg.s("syslog.status") == "enabled" && cfg.s("syslog.remote.status") == "enabled" && !ip.is_empty();
    let encrypted = cfg.s("syslog.remote.encrypt") == "enabled";
    if enabled && encrypted {
        r.note(format!("syslog: remote {ip}:{port} is UniFi-encrypted: sent by the daemon"));
    }
    let port = if port.is_empty() { "514" } else { port };
    let mut ops = Vec::new();
    for (opt, value) in [("log_ip", ip), ("log_port", port), ("log_proto", "udp")] {
        let key = format!("system.@system[0].{opt}");
        if enabled && !encrypted {
            if cur.s(&key) != value {
                ops.push(Op::set(&key, value, cur.s(&key)));
            }
        } else if opt != "log_proto" {
            if let Some(old) = cur.get(&key) {
                ops.push(Op::del(key, old));
            }
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_cfg, parse_uci};

    #[test]
    fn syslog() {
        let cur = parse_uci("system.@system[0]=system");
        let enc = parse_cfg(
            "syslog.status=enabled
syslog.remote.status=enabled
syslog.remote.ip=192.0.2.1
syslog.remote.port=5514
syslog.remote.encrypt=enabled",
        );
        let mut r = Plan::default();
        assert_eq!(plan_syslog(&enc, &cur, &mut r), []);
        assert_eq!(r.notes, ["syslog: remote 192.0.2.1:5514 is UniFi-encrypted: sent by the daemon"]);
        let plain = parse_cfg(
            "syslog.status=enabled
syslog.remote.status=enabled
syslog.remote.ip=192.0.2.20
syslog.remote.port=514",
        );
        assert_eq!(plan_syslog(&plain, &cur, &mut r).len(), 3);
        let set = parse_uci(
            "system.@system[0]=system
system.@system[0].log_ip='192.0.2.20'
system.@system[0].log_port='514'
system.@system[0].log_proto='udp'",
        );
        assert_eq!(plan_syslog(&plain, &set, &mut r), []);
        assert_eq!(plan_syslog(&enc, &set, &mut r).len(), 2);
    }
}
