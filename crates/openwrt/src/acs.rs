// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::BTreeMap;

// A radio on "auto" leaves the channel to hostapd (ACS). hostapd can fail at
// it and then the radio's WLANs stay off, with netifd still reporting the
// radio as up. Seen on mwl8k (Linksys E4200 v2): with HT40 on 5 GHz hostapd
// picked channel 48 every time, which has no upper neighbour on that radio,
// and gave up ("ACS: Could not (err: -3) select hw_mode for freq=5240
// channel=48"); a retry ends the same way. With a wireless uplink on the
// radio the channel is the parent's and ACS never runs, so it shows once the
// AP is on a cable.
//
// The daemon looks for such a radio once a minute and, when it stays that
// way, picks a channel itself. The plan then asks for that channel instead of
// "auto" (`auto_channel` of translate::Features).

// Prints, for every enabled wifi-device on channel auto whose interfaces are
// all AP interfaces without a channel, a "UOW-ACS section band htmode" line
// followed by the channels of its phy (iw phy ... channels).
const ACS_PROBE: &str = r###"st=$(ubus call network.wireless status 2>/dev/null) || exit 0
for dev in $(uci show wireless 2>/dev/null | sed -n "s/^wireless\.\([A-Za-z0-9_]*\)=wifi-device$/\1/p"); do
  [ "$(uci -q get wireless.$dev.channel)" = auto ] || continue
  [ "$(uci -q get wireless.$dev.disabled)" = 1 ] && continue
  ifs=$(echo "$st" | jsonfilter -e "@.$dev.interfaces[*].ifname" 2>/dev/null)
  [ -n "$ifs" ] || continue
  bad=1; phy=
  for i in $ifs; do
    inf=$(iw dev "$i" info 2>/dev/null) || {
      # On 23.05 ACS can fail before hostapd creates the other BSSes.
      # netifd lists them and their control sockets already answer.
      [ ! -e "/sys/class/net/$i" ] &&
        status=$(hostapd_cli -p /var/run/hostapd -i "$i" status 2>/dev/null) &&
        printf '%s\n' "$status" | grep -qx 'state=DISABLED' &&
        printf '%s\n' "$status" | grep -qx 'freq=0' && continue
      bad=0; break
    }
    case "$inf" in *"type AP"*) ;; *) bad=0;; esac
    case "$inf" in *channel*) bad=0;; esac
    p=$(cat /sys/class/net/$i/phy80211/name 2>/dev/null); [ -n "$p" ] && phy=$p
  done
  [ $bad = 1 ] && [ -n "$phy" ] || continue
  echo "UOW-ACS $dev $(uci -q get wireless.$dev.band) $(uci -q get wireless.$dev.htmode) | $(uci -q get wireless.$dev.channels)"
  iw phy "$phy" channels 2>/dev/null
done
true"###;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct ACSFailure {
    pub section: String,
    pub band: String,
    pub ht_mode: String,
    pub channels: Vec<i64>,
}

impl crate::Client {
    pub fn acs_failures(&self) -> base::Result<Vec<ACSFailure>> {
        let out = self.run(ACS_PROBE)?;
        Ok(parse_acs_probe(&String::from_utf8_lossy(&out)))
    }
}

fn iw_channel(line: &str) -> Option<(i64, i64)> {
    let line = line.trim_start_matches([' ', '\t', '\r', '\x0c']).strip_prefix("* ")?;
    let (freq, rest) = line.split_once(" MHz [")?;
    let (channel, _) = rest.split_once(']')?;
    let (mhz, fraction, dot) = base::text::cut(freq, ".");
    if dot && (fraction.is_empty() || !fraction.bytes().all(|c| c == b'0')) {
        return None;
    }
    let number =
        |s: &str| (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| crate::collect::atoi(s));
    Some((number(mhz)?, number(channel)?))
}

fn parse_acs_probe(out: &str) -> Vec<ACSFailure> {
    // Radar detection and No IR come on separate lines after the channel.
    // Finish the previous channel only once we reach the next one.
    let mut res = Vec::new();
    let mut lines = out.split('\n').peekable();
    while let Some(line) = lines.next() {
        let Some(header) = line.strip_prefix("UOW-ACS ") else { continue };
        let (header, list, _) = base::text::cut(header, "|");
        let mut words = header.split_whitespace();
        let (Some(section), Some(band)) = (words.next(), words.next()) else { continue };
        if !crate::schedule::section_ok(section) {
            continue;
        }
        let allowed: std::collections::BTreeSet<_> =
            list.trim().split(' ').filter(|s| !s.is_empty()).collect();
        let mut channels = Vec::new();
        let mut pending = None;
        while let Some(line) = lines.next_if(|l| !l.starts_with("UOW-ACS ")) {
            if let Some((freq, n)) = iw_channel(line) {
                channels.extend(pending.take());
                let b = match freq {
                    ..3000 => "2g",
                    5926.. => "6g",
                    _ => "5g",
                };
                if band == b
                    && !line.contains("disabled")
                    && (allowed.is_empty() || allowed.contains(n.to_string().as_str()))
                {
                    pending = Some(n);
                }
            } else if line.contains("Radar detection") || line.contains("No IR") {
                pending = None;
            }
        }
        channels.extend(pending);
        channels.sort_unstable();
        res.push(ACSFailure {
            section: section.into(),
            band: band.into(),
            ht_mode: words.next().unwrap_or_default().into(),
            channels,
        });
    }
    res
}

/// Use the least crowded complete block the radio can start at once.
/// Restrict 2.4 GHz to channels 1, 6 and 11. Leave 6 GHz alone.
pub fn pick_channel(f: &ACSFailure, seen: &BTreeMap<i64, i64>) -> i64 {
    let ok: std::collections::BTreeSet<_> = f.channels.iter().copied().collect();
    let mut best = None;
    let mut consider = |primary: i64, block: &[i64]| {
        let score = block.iter().filter_map(|n| seen.get(n)).fold(0_i64, |sum, &v| sum.wrapping_add(v));
        if best.is_none_or(|old| (score, primary) < old) {
            best = Some((score, primary));
        }
    };
    match f.band.as_str() {
        "2g" => {
            for (c, overlap) in [(1, [-1, 0, 1, 2, 3]), (6, [4, 5, 6, 7, 8]), (11, [9, 10, 11, 12, 13])] {
                if ok.contains(&c) {
                    consider(c, &overlap);
                }
            }
        }
        "5g" => {
            let width = translate::ht_width(&f.ht_mode);
            for &c in &ok {
                if c < 36 || c.wrapping_sub(36) % 4 != 0 && (c < 149 || c.wrapping_sub(149) % 4 != 0) {
                    continue;
                }
                // A block is at most eight channels wide. Invalid frequencies
                // near the integer limit cannot produce a complete block.
                if c.checked_add(28).is_none() && width > 20 {
                    continue;
                }
                let block = translate::block5(c, width);
                if block.first() == Some(&c) && block.iter().all(|n| ok.contains(n)) {
                    consider(c, &block);
                }
            }
        }
        _ => {}
    }
    best.map_or(0, |(_, n)| n)
}
pub(crate) fn radio_channels(
    features: &std::collections::BTreeSet<&str>,
    phy: &str,
    band: &str,
) -> BTreeMap<i64, bool> {
    let prefix = format!("channel:{phy}:{band}:");
    features
        .iter()
        .filter_map(|k| {
            let raw = k.strip_prefix(&prefix)?;
            let (number, dfs, _) = base::text::cut(raw, ":");
            let n = number.parse::<i64>().ok()?;
            (1..=233).contains(&n).then_some((n, dfs == "1"))
        })
        .collect()
}

#[cfg(test)]
#[path = "acs_tests.rs"]
mod tests;
