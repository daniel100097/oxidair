// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::guest::tests::{guest_vlan_config, new_guest_runtime, GUEST_CONFIG};
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn refresh() {
    const NAME: &str = "login.example.org";
    let (a, b) = (ip("192.0.2.3"), ip("192.0.2.4"));
    for cfg in [GUEST_CONFIG, &guest_vlan_config()] {
        let mut x = new_guest_runtime(true);
        let answers = vec![
            b,
            ip("::ffff:192.0.2.3"),
            b,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ];
        x.ap.f().answers.insert(NAME.into(), answers);
        x.config(&cfg.replace("192.0.2.1", NAME));
        assert_eq!((x.policy.portal_ips.as_slice(), x.ap.f().lookups), (&[a, b][..], 1));
        let mut rules = x.ap.f().rules;
        for ips in [vec![a, b], vec![b], vec![], vec![a]] {
            x.ap.f().answers.insert(NAME.into(), ips.clone());
            clock::sleep(Dur::secs(31));
            x.look();
            if ips.len() != 2 {
                rules += 1;
            }
            assert_eq!((&x.policy.portal_ips, x.ap.f().rules), (&ips, rules));
        }
    }
}

#[test]
fn allow() {
    let mut x = new_guest_runtime(true);
    let cfg = guest_vlan_config()
        + "dnsmasq.1.ipset.1.name.1=guest_pre_allow
dnsmasq.1.ipset.1.domain.1=login.example.org
dnsmasq.1.ipset.1.domain.2=*.example.org
dnsmasq.1.ipset.1.domain.3=bad;echo
dnsmasq.1.ipset.2.name.1=guest_restricted
dnsmasq.1.ipset.2.domain.1=restricted.example.org
ipset.1.name=guest_pre_allow
ipset.1.entry.1.value=other.example.org
ipset.1.entry.2.value=192.0.2.3
";
    let (a, b) = (ip("192.0.2.3"), ip("192.0.2.4"));
    x.ap.f().answers = [
        ("login.example.org".into(), vec![ip("::ffff:192.0.2.3"), b]),
        ("other.example.org".into(), vec![b]),
    ]
    .into();
    x.config(&cfg);
    assert_eq!(x.ap.f().lookups, 2);
    assert_eq!(x.policy.pre_ips, [a, b]);
    assert_eq!(x.policy.pre_allow, ["192.0.2.3"]);
    x.ap.f().answers.remove("login.example.org");
    x.dns.next = Time::ZERO;
    x.next_look = Time::ZERO;
    x.look();
    assert_eq!(x.policy.pre_ips, [b]);
}

/// Names that take the whole time leave none for the next ones.
#[test]
fn lookups_have_an_end() {
    let x = new_guest_runtime(true);
    x.ap.f().answers.insert("a.example.org".into(), vec![ip("192.0.2.3")]);
    let names = ["a.example.org".to_string()];
    assert_eq!(x.lookup_guest(clock::now() + Dur(1), &names).len(), 1);
    assert_eq!(x.lookup_guest(clock::now(), &names).len(), 0);
}
