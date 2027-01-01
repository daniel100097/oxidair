// SPDX-License-Identifier: GPL-2.0-or-later

//! Run one action on an AP over SSH, for testing without a controller.

mod common;

use base::{bail, Result};
use openwrt::{Client, Target};
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut target = Target::default();
    let given = match common::parse(common::flags(&mut target)) {
        Ok(g) => g,
        Err(code) => return code,
    };
    common::finish(action(&Client::new(target), &given.args, &mut io::stdout().lock()))
}

fn action(ap: &Client, args: &[String], w: &mut dyn Write) -> Result<()> {
    let Some((cmd, rest)) = args.split_first() else {
        bail!("usage: owctl bans | kick <mac> | ban <mac>... | unblock <mac>... | beep | led on|off|locate");
    };
    match (cmd.as_str(), rest) {
        ("bans", _) => {
            let result = ap.bans();
            // What the command wrote is shown also when it failed.
            w.write_all(result.as_ref().unwrap_or_else(|f| &f.out))?;
            result.map(drop).map_err(Into::into)
        }
        ("kick", [mac]) => ap.kick(mac),
        ("ban", [_, ..]) => ap.enforce_blocked(rest),
        ("unblock", [_, ..]) => ap.unblock(rest),
        ("beep", _) => {
            let result = ap.beep();
            writeln!(w, "beeped: {}", matches!(result, Ok(true)))?;
            result.map(drop)
        }
        ("led", [mode]) => ap.set_led(mode),
        _ => bail!("bad arguments"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_bad_actions_before_any_command() {
        let ap = Client::func(|_, _| panic!("unexpected command"));
        for args in ["", "kick", "kick x y", "led", "ban", "unblock", "unknown", "kick 02:00:00:00:00:01;id"]
        {
            let args = args.split_whitespace().map(str::to_string).collect::<Vec<_>>();
            assert!(action(&ap, &args, &mut Vec::new()).is_err());
        }
    }
    #[test]
    fn bans_of_a_failed_command() {
        let failed = || base::exec::Failed { out: b"part\n".to_vec(), err: base::err!("exit status 1: no") };
        let mut out = Vec::new();
        let e = action(&Client::func(move |_, _| Err(failed())), &["bans".into()], &mut out).unwrap_err();
        assert_eq!((out.as_slice(), e.to_string().as_str()), (&b"part\n"[..], "exit status 1: no"));
    }
}
