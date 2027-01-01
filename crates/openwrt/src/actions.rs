// SPDX-License-Identifier: GPL-2.0-or-later

//! What the controller asks for at once: LEDs, restart, clients sent away or
//! kept out.

use crate::client::Client;
use crate::led::{Blink, LedState, LED_BLUE, LED_DARK, LED_WHITE};
use crate::liveacl::BSS_SOCKET;
use crate::rrm::station_mac;
use base::clock::SECOND;
use base::net::ifname_ok;
use base::{bail, quote, Dur, Result};

/// How long one `enforce_blocked` call keeps a blocked client out. hostapd has
/// no "unban", so bans are short and refreshed by the daemon: an unblock takes
/// effect within BAN_TIME.
pub const BAN_TIME: Dur = Dur(90 * SECOND.0);

/// Six pairs of lower-case hex digits with colons: safe for the shell.
pub(crate) fn mac_ok(s: &str) -> bool {
    s.len() == 17
        && s.bytes().enumerate().all(|(i, b)| match i % 3 {
            2 => b == b':',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// A nonzero unicast address in lower-case colon notation.
pub(crate) fn valid_mac(s: &str) -> bool {
    mac_ok(s) && station_mac(s) && s != "00:00:00:00:00:00"
}

fn check_macs(macs: &[String]) -> Result<()> {
    match macs.iter().find(|m| !mac_ok(m)) {
        Some(m) => bail!("bad MAC {}", quote(m)),
        None => Ok(()),
    }
}

const KICK: &str = r#"ubus call $o del_client "{\"addr\":\"$m\",\"reason\":5,\"deauth\":true,\"ban_time\":0}" >/dev/null 2>&1"#;

/// Resolves each BSS once per batch. A BSS without a control socket still has
/// the ubus fallback.
pub(crate) fn acl_action(macs: &[String], action: &str) -> Result<String> {
    check_macs(macs)?;
    let macs = macs.join(" ");
    Ok(["UOW_RUN=/var/run\n", BSS_SOCKET, ACL_ACTION_BSS, &macs, "; do\n", action, "\n\tdone\ndone"].concat())
}

const ACL_ACTION_BSS: &str = r#"
for o in $(ubus list 'hostapd.*'); do
	i=${o#hostapd.}
	cli=
	if command -v hostapd_cli >/dev/null && uow_socket "$i"; then cli=1; fi
	for m in "#;

const BLOCK_ACTION: &str = r#"		if [ -n "$cli" ] && { uow_cli deny_acl SHOW | grep -qi "^$m " || uow_cli deny_acl ADD_MAC "$m" | grep -q '^OK'; }; then
			uow_cli accept_acl DEL_MAC "$m" >/dev/null && continue
		fi
		ubus call "$o" del_client "{\"addr\":\"$m\",\"reason\":5,\"deauth\":true,\"ban_time\":%d}" >/dev/null 2>&1"#;

pub(crate) fn block_action() -> String {
    BLOCK_ACTION.replace("%d", &BAN_TIME.as_millis().to_string())
}

pub(crate) const UNBLOCK_ACTION: &str = r#"		[ -n "$cli" ] || continue
		sec=$(ubus call network.wireless status | jsonfilter -e "@.*.interfaces[@.ifname='$i'].section") || continue
		case "$sec" in ''|*[!A-Za-z0-9_]*) continue ;; esac
		[ "$(uci -q get "wireless.$sec")" = wifi-iface ] || continue
		policy=$(uci -q get "wireless.$sec.macfilter") || policy=
		if uci -q get "wireless.$sec.maclist" | tr ' A-F' '\na-f' | grep -qx "$m"; then
			case "$policy" in
			deny) continue ;;
			allow) uow_cli accept_acl ADD_MAC "$m" >/dev/null ;;
			esac
		fi
		uow_cli deny_acl DEL_MAC "$m" >/dev/null"#;

const BANS: &str = r#"for o in $(ubus list 'hostapd.*'); do i=${o#hostapd.}; echo "$o bans: $(ubus call $o list_bans | jsonfilter -e '@.clients[*]' 2>/dev/null | tr '\n' ' ') deny: $(uow_socket "$i" && uow_cli deny_acl SHOW 2>/dev/null | cut -d' ' -f1 | tr '\n' ' ')"; done"#;

impl Client {
    /// Shows a named state on the status LEDs (tools): on (blue), off, locate,
    /// white, starting, busy, or a colour "#rrggbb". The daemon uses `show_led`
    /// with the UniFi state.
    pub fn set_led(&self, mode: &str) -> Result<()> {
        self.show_led(match mode {
            "on" | "blue" => LED_BLUE,
            "off" => LED_DARK,
            "white" => LED_WHITE,
            "locate" => LedState { blink: Blink::FastFlash, ..LED_BLUE },
            "starting" => LedState { blink: Blink::Flash, ..LED_WHITE },
            "busy" => LedState { blink: Blink::Alternate, ..LED_BLUE },
            _ => match colour(mode) {
                Some((r, g, b)) => LedState { r, g, b, ..LED_BLUE },
                None => bail!("unknown LED mode {}", quote(mode)),
            },
        })
    }

    /// Restarts the AP (UniFi "Restart"). It returns before the AP goes down.
    pub fn reboot(&self) -> Result<()> {
        let r = self.run(r#"logger -t oxidair "restart requested by the UniFi controller"; (sleep 3; reboot) >/dev/null 2>&1 </dev/null &"#);
        self.close();
        r?;
        Ok(())
    }

    /// Disconnects a client from every BSS (UniFi "Reconnect"); it may come
    /// straight back.
    pub fn kick(&self, mac: &str) -> Result<()> {
        if !mac_ok(mac) {
            bail!("bad MAC {}", quote(mac));
        }
        self.stations.sent_away(mac);
        self.run(&format!(
            "n=0; for o in $(ubus list 'hostapd.*'); do for m in {mac}; do {KICK}; n=$((n+1)); done; done; echo \"calls=$n\""
        ))?;
        Ok(())
    }

    /// Disconnects a client from one BSS only: It may have moved to another one
    /// of this AP since the reading.
    pub fn kick_from(&self, iface: &str, mac: &str) -> Result<()> {
        if !ifname_ok(iface) || !mac_ok(mac) {
            bail!("bad interface {} or MAC {}", quote(iface), quote(mac));
        }
        self.stations.sent_away(mac);
        self.run(&format!(
            r#"ubus call hostapd.{iface} del_client '{{"addr":"{mac}","reason":5,"deauth":true,"ban_time":0}}'"#
        ))?;
        Ok(())
    }

    /// Keeps the given clients off every BSS. With hostapd_cli it puts them on
    /// hostapd's runtime deny list (hostapd disconnects them; lost on a Wi-Fi
    /// reload, so call it again after one); without it, it falls back to a
    /// BAN_TIME ban. Idempotent: call it periodically.
    pub fn enforce_blocked(&self, macs: &[String]) -> Result<()> {
        if !macs.is_empty() {
            self.run(&acl_action(macs, &block_action())?)?;
        }
        Ok(())
    }

    /// Takes clients off the runtime deny list right away, except where the
    /// BSS's own MAC filter in UCI denies them. Timed bans (fallback mode)
    /// cannot be lifted and run out within BAN_TIME.
    pub fn unblock(&self, macs: &[String]) -> Result<()> {
        if !macs.is_empty() {
            self.run(&acl_action(macs, UNBLOCK_ACTION)?)?;
        }
        Ok(())
    }

    /// Lists, per BSS, the timed bans and the runtime deny list. A failed
    /// command gives what it wrote until then (owctl prints that).
    pub fn bans(&self) -> base::exec::Output {
        self.run(&["UOW_RUN=/var/run\n", BSS_SOCKET, BANS].concat())
    }
}

/// "#rrggbb"
fn colour(s: &str) -> Option<(u8, u8, u8)> {
    let hex = s.strip_prefix('#').filter(|h| h.len() == 6 && h.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let [_, r, g, b] = u32::from_str_radix(hex, 16).ok()?.to_be_bytes();
    Some((r, g, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_colours() {
        assert!(mac_ok("02:00:00:00:00:0a"));
        for bad in [
            "",
            "02:00:00:00:00:0A",
            "02:00:00:00:00:0",
            "02:00:00:00:00:0a\n",
            "02-00-00-00-00-0a",
            "$(reboot)........",
        ] {
            assert!(!mac_ok(bad), "{bad}");
        }
        assert_eq!(colour("#0180ff"), Some((1, 128, 255)));
        assert_eq!((colour("0180ff"), colour("#0180f"), colour("#+180ff")), (None, None, None));
    }
}
