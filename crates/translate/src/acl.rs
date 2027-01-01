// SPDX-License-Identifier: GPL-2.0-or-later

use crate::translate::lower;
use crate::{Policy, ACL, UCI};
use base::StrMap;

/// The MAC filter UCI holds for each of `sections`, in the form of
/// `Plan::acls`. A section with a macfile is left out, as `plan` leaves it out.
pub fn acls_from_uci(cur: &UCI, sections: &[&str]) -> Vec<ACL> {
    let mut out = Vec::new();
    for s in sections {
        let opt = |o: &str| cur.s(&format!("wireless.{s}.{o}"));
        if !opt("macfile").is_empty() {
            continue;
        }
        let policy = Policy::parse(opt("macfilter"));
        let mut macs = Vec::new();
        if policy != Policy::None {
            let list = opt("maclist").split_whitespace();
            macs = list.map(|m| lower(m.trim_matches('\''))).filter(|m| !m.is_empty()).collect();
        }
        out.push(ACL { section: s.to_string(), policy, macs });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_uci;

    #[test]
    fn filters_of_sections() {
        let cur = parse_uci(
            "wireless.a.macfilter='deny'
wireless.a.maclist='02:00:00:00:00:01' '02:00:00:00:00:02'
wireless.b.macfilter='allow'
wireless.b.maclist='02:00:00:00:00:03'
wireless.c.maclist='02:00:00:00:00:04'
wireless.d.macfilter='deny'
wireless.e.macfilter='deny'
wireless.e.macfile='/etc/macs'
wireless.f.macfilter='deny'
wireless.f.maclist='02:00:00:00:00:AA' '02:00:00:00:00:BB'
",
        );
        let acl = |s: &str, policy, macs: &[&str]| ACL {
            section: s.into(),
            policy,
            macs: macs.iter().map(ToString::to_string).collect(),
        };
        let a = acl("a", Policy::Deny, &["02:00:00:00:00:01", "02:00:00:00:00:02"]);
        let b = acl("b", Policy::Allow, &["02:00:00:00:00:03"]);
        for (name, sections, want) in [
            ("deny two", vec!["a"], vec![a.clone()]),
            ("allow one", vec!["b"], vec![b.clone()]),
            ("stale maclist", vec!["c"], vec![acl("c", Policy::None, &[])]),
            ("deny no list", vec!["d"], vec![acl("d", Policy::Deny, &[])]),
            ("macfile", vec!["e"], vec![]),
            (
                "upper case",
                vec!["f"],
                vec![acl("f", Policy::Deny, &["02:00:00:00:00:aa", "02:00:00:00:00:bb"])],
            ),
            ("order kept", vec!["b", "a"], vec![b, a]),
        ] {
            assert_eq!(acls_from_uci(&cur, &sections), want, "{name}");
        }
    }
}
