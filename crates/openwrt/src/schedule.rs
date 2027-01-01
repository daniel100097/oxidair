// SPDX-License-Identifier: GPL-2.0-or-later

//! The timetable of the WLANs, kept by cron on the AP.

use crate::client::{sh_quote, sprintf, Client, PUT};
use base::{bail, err, quote, Result};
use std::fmt::Write;
use translate::Schedule;

/// Runs every minute from cron on the AP: for each scheduled wifi-iface it
/// works out whether it should be up now (local time, the timezone the
/// controller set) and flips `disabled` + `wifi reload` when needed. It keeps
/// working when the daemon is away, like a UniFi AP.
const SCHEDULE_SCRIPT: &str = r#"#!/bin/sh
if [ "$1" != apply ]; then
  for f in /etc/oxidair/pending-* /etc/oxidair/restoring-*; do
    [ ! -f "$f" ] || exit 0
  done
fi
C=/etc/oxidair/schedule.conf
if [ "$1" = apply ]; then
  stage=$2
  C=$stage/schedule
  uci() { command uci -c "$stage" -t "$stage/delta" "$@"; }
fi
[ -s "$C" ] || exit 0
d=$(date +%a | tr A-Z a-z); t=$(date +%H%M)
changed=0
for l in $(awk -v d="$d" -v t="$t" '
  NF == 5 { if (!($1 in mode)) mode[$1] = $2
    if ($3 == d) { a = $4 + 0; b = $5 + 0; tt = t + 0
      if (a <= b ? (tt >= a && tt < b) : (tt >= a || tt < b)) win[$1] = 1 } }
  END { for (s in mode) { up = (mode[s] == "on") ? (s in win) : !(s in win); print s ":" up } }' "$C"); do
  sec=${l%%:*}; up=${l##*:}
  want=1; [ "$up" = 1 ] && want=0
  cur=$(uci -q get wireless.$sec.disabled || echo 0)
  if [ "$cur" != "$want" ]; then
    uci set wireless.$sec.disabled=$want || exit 1; changed=1
    logger -t oxidair "schedule: $sec $( [ $want = 0 ] && echo on || echo off )"
  fi
done
if [ $changed = 1 ]; then
  uci commit wireless || exit 1
  [ "$1" = apply ] || wifi reload
fi
exit 0
"#;

/// A UCI section or an apply id: letters, digits and _.
pub(crate) fn section_ok(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Renders schedule.conf: "<section> <on|off> <day> <start> <end>", plus
/// "<section> <mode> - 0 0" so a WLAN with no window today is known.
fn schedule_conf(ss: &[Schedule]) -> Result<String> {
    let mut conf = String::new();
    for s in ss {
        if !section_ok(&s.section) {
            bail!("bad section {}", quote(&s.section));
        }
        let mode = if s.on_during { "on" } else { "off" };
        _ = writeln!(conf, "{} {mode} - 0 0", s.section);
        for (day, windows) in &s.windows {
            for w in windows {
                let (a, b, _) = base::text::cut(w, "-");
                _ = writeln!(conf, "{} {mode} {day} {a} {b}", s.section);
            }
        }
    }
    Ok(conf)
}

/// 1 `PUT`, 2 the helper, 3 the wanted timetable
const PREPARE: &str = r#"set -e
%smkdir -p /etc/oxidair
helper=$(cat <<'SCRIPT'
%sSCRIPT
)
S=/etc/oxidair/schedule.sh
if [ ! -x "$S" ] || [ "$helper" != "$(cat "$S")" ]; then
  printf '%%s\n' "$helper" | put "$S" 755
fi
want=%s
C=/etc/oxidair/schedule.conf
current=
if [ -f "$C" ]; then current=$(cat "$C"); fi
root=/etc/crontabs/root
old=
if [ -f "$root" ]; then old=$(cat "$root"); fi
job='* * * * * /etc/oxidair/schedule.sh # unifi-openwrt schedule'
have=$(printf '%%s\n' "$old" | grep '# unifi-openwrt schedule' || true)
[ -n "$want$current" ] || job=
if [ "$have" != "$job" ]; then
  {
    [ ! -f "$root" ] || awk '!/# unifi-openwrt schedule/' "$root"
    [ -z "$job" ] || echo "$job"
  } | put "$root" 600
  /etc/init.d/cron restart
elif [ -n "$job" ]; then
  pgrep crond >/dev/null || /etc/init.d/cron restart
fi
if [ "$want" != "$current" ]; then echo changed; fi"#;

impl Client {
    /// Installs the helper without changing wireless or the active schedule.
    /// Keep the cron entry while either schedule needs it. It returns the new
    /// timetable when it differs from the active one, for `apply`.
    pub fn prepare_schedules(&self, ss: &[Schedule]) -> Result<Option<String>> {
        let conf = schedule_conf(ss)?;
        let want = sh_quote(conf.strip_suffix('\n').unwrap_or(&conf));
        let script = sprintf(PREPARE, &[PUT, SCHEDULE_SCRIPT, &want]);
        let out = self
            .run(&script)
            .map_err(|f| err!("schedules: {} ({})", f.err, String::from_utf8_lossy(&f.out).trim()))?;
        Ok(String::from_utf8_lossy(&out).trim().ends_with("changed").then_some(conf))
    }
}

#[cfg(test)]
#[path = "schedule_tests.rs"]
mod tests;
