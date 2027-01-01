// SPDX-License-Identifier: GPL-2.0-or-later

use crate::translate::Opts;
use crate::{Op, Plan, UCI};
use base::StrMap;

/// The lower end of the presets in dBm, as on a UAP-AC-Pro (6, 14 and 22 dBm).
/// OpenWrt's drivers list values down to 0, which no UniFi AP uses.
const LOWEST_POWER: i64 = 6;

impl Plan {
    /// Named presets take precedence over a stale number in txpower.
    #[expect(clippy::too_many_arguments, reason = "all of one radio")]
    pub(crate) fn tx_power(
        &mut self,
        value: &str,
        mode: &str,
        limits: Option<(i64, i64)>,
        sec: &str,
        k: &str,
        want: &mut Opts,
        cur: &UCI,
    ) {
        match mode {
            "medium" | "low" => {
                if let Some((lo, hi)) = limits.filter(|(lo, hi)| *hi > 0 && lo <= hi) {
                    let lo = lo.max(LOWEST_POWER).min(hi);
                    let dbm = if mode == "medium" { lo.midpoint(hi) } else { lo };
                    want.set("txpower", dbm.to_string());
                    return;
                }
                self.note(format!("radio {sec}: txpower mode {mode} needs the radio's power range, which is unknown: left at maximum"));
            }
            "custom" | "" if value.parse::<i64>().is_ok() => {
                want.set("txpower", value);
                return;
            }
            _ => {}
        }
        let key = format!("{k}txpower");
        let old = cur.s(&key);
        if !old.is_empty() {
            self.ops.push(Op::del(key, old));
        }
    }
}
