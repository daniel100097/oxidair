// SPDX-License-Identifier: GPL-2.0-or-later

//! Read the AP twice and print its inform fields with shortened client MACs.

mod common;

use base::{clock, exec, json, quote, Result};
use openwrt::{Client, Target};
use oxidair::flag::Value;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut target = Target::default();
    let mut raw = String::new();
    let mut flags = common::flags(&mut target);
    flags.add("raw", Value::Str(&mut raw), "also save the raw collection output here (mode 600)");
    if let Err(code) = common::parse(flags) {
        return code;
    }
    common::finish(probe(&Client::new(target), &raw, &mut io::stdout().lock()))
}

fn probe(ap: &Client, raw: &str, w: &mut dyn Write) -> Result<()> {
    let first = ap.collect()?;
    clock::sleep(clock::SECOND * 3);
    let mut s = ap.collect()?;
    if !raw.is_empty() {
        let out = exec::either(ap.run(openwrt::collect_script()));
        base::ignore(device::write_file(Path::new(raw), &out, 0o600));
    }
    writeln!(
        w,
        "model={} host={} release={} mac={} ip={}/{} gw={} uptime={} radios={} ports={}",
        quote(&s.model),
        quote(&s.hostname),
        quote(&s.release),
        s.mac,
        s.ip,
        s.netmask,
        s.gateway,
        s.uptime,
        s.radios.len(),
        s.ports.len()
    )?;
    let fields = s.fields(
        Some(&first),
        &openwrt::CfgInfo::default(),
        &std::collections::BTreeMap::new(),
        &ap.stations,
    );
    let text = json::marshal_indent(&serde_json::Value::Object(fields), "  ");
    writeln!(w, "{}", shorten(&text)?)?;
    Ok(())
}

fn shorten(text: &str) -> Result<std::borrow::Cow<'_, str>> {
    let re = regex_lite::Regex::new(r#""([0-9a-f]{2}):([0-9a-f]{2}):[0-9a-f:]{11}""#)
        .map_err(|e| base::err!("{e}"))?;
    Ok(re.replace_all(text, r#""$1:$2:…""#))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_complete_mac_strings() {
        assert_eq!(
            shorten(r#"["02:00:00:00:00:01","x02:00:00:00:00:01"]"#).unwrap(),
            r#"["02:00:…","x02:00:00:00:00:01"]"#
        );
    }
}
