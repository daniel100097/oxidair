// SPDX-License-Identifier: GPL-2.0-or-later

use base::{log, Result};
use openwrt::Target;
use oxidair::flag::{FlagSet, Given, Value};
use std::io::Write;
use std::process::ExitCode;

pub(crate) fn flags(t: &mut Target) -> FlagSet<'_> {
    t.addr = "192.168.1.2:22".into();
    t.user = "root".into();
    t.key_file = "ap_ed25519".into();
    t.known_hosts = "ap_known_hosts".into();
    let mut flags = FlagSet::new(&std::env::args_os().next().unwrap_or_default().to_string_lossy());
    flags.add("addr", Value::Str(&mut t.addr), "AP ssh address");
    flags.add("user", Value::Str(&mut t.user), "ssh user");
    flags.add("key", Value::Str(&mut t.key_file), "ssh private key for the AP");
    flags.add("known-hosts", Value::Str(&mut t.known_hosts), "known_hosts file with the AP's host key");
    flags
}

pub(crate) fn parse(flags: FlagSet<'_>) -> Result<Given, ExitCode> {
    let args: Vec<_> = std::env::args_os().skip(1).map(|s| s.to_string_lossy().into_owned()).collect();
    flags.parse(&args).map_err(|e| {
        base::ignore(std::io::stderr().write_all(e.text.as_bytes()));
        ExitCode::from(e.code)
    })
}

pub(crate) fn finish(r: Result<()>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!("{e}");
            ExitCode::FAILURE
        }
    }
}
