// SPDX-License-Identifier: GPL-2.0-or-later

use super::{plan_ap, show};
use regex_lite::Regex;
use std::sync::OnceLock;

// Scan the actual scripts used by -doctor and -plan. Check also that an
// injected command in each common shell position is seen.
fn script_writes(script: &str) -> bool {
    type Rule = (Regex, usize, &'static [&'static str]);
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    let rules = RULES.get_or_init(|| {
        let rule =
            |s: &str, group, allowed: &'static [&'static str]| (Regex::new(s).unwrap(), group, allowed);
        let ubus = r"\bubus\s+(?:-\S+\s+)*(\w+)(?:\s+(\S+)\s+(\w+))?";
        vec![
            rule(
                concat!(
                    r"(?:^|[^\w./-])(touch|rm|mv|cp|ln|tee|dd|mkdir|chmod|chown|ping6?|arping|",
                    r"kill|killall|reboot|insmod|modprobe|rmmod|logger|flush)(?:\s|;|$)"
                ),
                1,
                &[],
            ),
            rule(
                concat!(
                    r"(?m)(?:^|[;&|({!]|\b(?:do|then|else|exec|xargs)\b)\s*",
                    r"(wifi|apk|opkg|service|/etc/init[.]d/\S+)(?:\s|;|$)"
                ),
                1,
                &[],
            ),
            rule(r"\buci((?:\s+-\w+)*)\s+(\w+)", 2, &["show", "get"]),
            rule(r"\bip\s+(?:-\S+\s+)*(?:link|addr|address|route|neigh|rule)\s+(\w+)", 1, &["show"]),
            rule(r"\bnft\s+(\S+)", 1, &["list"]),
            rule(r"\biw\s+(?:dev|phy)\s+\S+\s+(set|del|scan|connect|disconnect|interface)\b", 1, &[]),
            rule(ubus, 1, &["call", "list"]),
            rule(
                ubus,
                3,
                &[
                    "board",
                    "info",
                    "status",
                    "devices",
                    "assoclist",
                    "get_clients",
                    "get_status",
                    "txpowerlist",
                    "",
                ],
            ),
            rule(r"\bsed\s+-\w*i", 0, &[]),
            rule(r">+\s*([^\s;)}]+)", 1, &["/dev/null", "&1", "&2"]),
        ]
    });
    rules.iter().any(|(re, group, allowed)| {
        re.captures_iter(script).any(|caps| {
            let word = caps.get(*group).map_or("", |m| m.as_str());
            // >= is an awk comparison.
            !(allowed.contains(&word) || (re.as_str().starts_with('>') && word.starts_with('=')))
        })
    })
}

#[test]
fn scripts_only_read() {
    let mut a = plan_ap();
    a.setup += "wpad wpad-basic-mbedtls\n";
    a.run();
    show(&a, 0);
    a.ran.lock().unwrap().push(crate::status::TOOLS_SCRIPT.into());
    let mut scripts = a.ran.lock().unwrap();
    scripts.sort();
    scripts.dedup();
    assert_eq!(scripts.len(), 7);
    for s in scripts.iter() {
        assert!(!script_writes(s), "potential write in {s}");
        for w in [
            "touch /etc/x",
            "rm -f /etc/x",
            "mv a b",
            "ping -c 1 192.0.2.1",
            "arping 192.0.2.1",
            "wifi",
            "wifi reload",
            "ip neigh flush dev br-lan",
            "ip link add x type veth",
            "ip link set x up",
            "ip addr add 192.0.2.3/24 dev br-lan",
            "ip route del default",
            "uci set a.b.c=1",
            "uci -q commit",
            "uci delete a.b",
            "uci add a b",
            "uci batch",
            "nft -f -",
            "nft delete table ip x",
            "echo 1 > /proc/x",
            "echo 1 >> /etc/x",
            "echo 1 >/tmp/x",
            "echo 1 | tee /etc/x",
            "sed -i s/a/b/ /etc/x",
            "ubus call network reload",
            "ubus send x",
            "iw dev phy0-ap0 scan",
            "/etc/init.d/network restart",
            "service network restart",
            "kill 1",
        ] {
            for with in
                [format!("{w}\n{s}"), format!("{s}\n{w}"), format!("{s}; {w}"), format!("true && {w}\n{s}")]
            {
                assert!(script_writes(&with), "missed {w}");
            }
        }
    }
}
