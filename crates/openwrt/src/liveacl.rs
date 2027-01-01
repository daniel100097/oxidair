// SPDX-License-Identifier: GPL-2.0-or-later

//! MAC filter changes without a Wi-Fi reload.
//!
//! On a `wifi reload` a changed maclist or macfilter restarts each affected
//! BSS, and every client of it drops. hostapd changes both lists at runtime
//! (hostapd_cli deny_acl|accept_acl ADD_MAC|DEL_MAC|SHOW) and disconnects a
//! client that a change denies. So a plan that changes nothing but MAC
//! filters, and switches no WLAN between deny and allow (hostapd's
//! macaddr_acl), is applied there. The UCI change is committed all the same,
//! so the next start of hostapd reads the same lists.

use crate::actions::mac_ok;
use crate::client::{sh_quote, Client};
use crate::schedule::section_ok;
use base::{bail, err, quote, Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use translate::{Op, Policy, ACL};

/// Whether ops change only the MAC filters of WLAN sections in acls, without
/// switching one between deny and allow ("" and "deny" are both hostapd's
/// "accept unless denied"). It returns the wanted filter of each section with a
/// change, in the order of acls.
pub fn live_acl(ops: &[Op], acls: &[ACL]) -> Option<Vec<ACL>> {
    if ops.is_empty() {
        return None;
    }
    let mut touched = BTreeSet::new();
    let mut old_policy = BTreeMap::new(); // sections whose macfilter changes
    for op in ops {
        let (sec, opt) = op.key.strip_prefix("wireless.")?.split_once('.')?;
        if !acls.iter().any(|a| a.section == sec) || opt != "maclist" && opt != "macfilter" {
            return None;
        }
        touched.insert(sec);
        if opt == "macfilter" {
            old_policy.insert(sec, op.old.as_str());
        }
    }
    let changed: Vec<ACL> = acls.iter().filter(|a| touched.contains(a.section.as_str())).cloned().collect();
    // hostapd's macaddr_acl stays the same: "" and "deny" accept unless
    // denied, "allow" denies unless accepted.
    let same = |a: &ACL| match (old_policy.get(a.section.as_str()), a.policy) {
        (None, _) => true,
        (Some(old), Policy::Allow) => *old == "allow",
        (Some(old), Policy::None | Policy::Deny) => matches!(*old, "" | "deny"),
    };
    changed.iter().all(same).then_some(changed)
}

/// netifd names the interface, hostapd the socket. Match by BSSID.
pub(crate) const BSS_SOCKET: &str = r#"uow_socket() {
	case "$1" in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac
	[ ${#1} -le 15 ] || return 1
	read -r uow_addr < "/sys/class/net/$1/address" || return 1
	[ -n "$uow_addr" ] && [ "$uow_addr" != 00:00:00:00:00:00 ] || return 1
	for uow_path in "$UOW_RUN/hostapd/$1" "$UOW_RUN/hostapd/"*; do
		[ -S "$uow_path" ] || continue
		uow_sock=${uow_path##*/}
		case "$uow_sock" in global|*[!A-Za-z0-9_.-]*) continue ;; esac
		if hostapd_cli -p "$UOW_RUN/hostapd" -i "$uow_sock" get_config 2>/dev/null | { read -r first && [ "$first" = "bssid=$uow_addr" ]; }; then
			return 0
		fi
	done
	return 1
}
uow_cli() { hostapd_cli -p "$UOW_RUN/hostapd" -i "$uow_sock" "$@"; }
"#;

/// `uow_live <section> <deny_acl|accept_acl> <write|delete> [mac...]` brings
/// hostapd's list on every running interface of the section to the wanted MACs,
/// never taking $UOW_KEEP off a deny list, rewrites the maclist file OpenWrt
/// would write, and checks the result. On a problem it sets uow_err and returns
/// one. It runs in an if condition, so set -e does not apply inside it: it
/// reports every failure itself. It avoids special builtins with redirections
/// (": > file"), whose failed redirection would end the whole shell instead of
/// returning. It needs BSS_SOCKET before it.
///
/// The file is made anew, and for everybody: hostapd does not run as root.
const LIVE_FUNCS: &str = r#"uow_err=
uow_live() {
	uow_sec=$1 uow_acl=$2 uow_file=$3
	shift 3
	uow_configured=$*
	if [ "$uow_acl" = accept_acl ] && [ -n "$UOW_KEEP" ]; then
		set --
		for uow_m in $uow_configured; do
			case " $UOW_KEEP " in *" $uow_m "*) continue ;; esac
			set -- "$@" "$uow_m"
		done
	fi
	uow_st=$(ubus call network.wireless status 2>/dev/null) || { uow_err="ubus network.wireless status failed"; return 1; }
	uow_ifs=$(printf '%s' "$uow_st" | jsonfilter -e "@.*.interfaces[@.section='$uow_sec'].ifname" 2>/dev/null) || uow_ifs=
	uow_ifs=$(printf '%s\n' "$uow_ifs" | tr '\n' ' ')
	case "$uow_ifs" in
	*[!A-Za-z0-9_.\ -]*) uow_err="bad interface name for $uow_sec"; return 1 ;;
	esac
	for uow_if in $uow_ifs; do
		if [ ${#uow_if} -gt 15 ]; then uow_err="bad interface name for $uow_sec"; return 1; fi
		if ! uow_socket "$uow_if"; then uow_err="no hostapd control socket for $uow_if"; return 1; fi
		uow_raw=$(uow_cli $uow_acl SHOW 2>/dev/null) || { uow_err="$uow_acl SHOW failed on $uow_if"; return 1; }
		if [ ${#uow_raw} -ge 4000 ]; then uow_err="$uow_acl list too long for hostapd_cli SHOW on $uow_if"; return 1; fi
		uow_have=" $(printf '%s\n' "$uow_raw" | cut -d' ' -f1 | tr 'A-F\n' 'a-f ') "
		for uow_m in "$@"; do
			case "$uow_have" in
			*" $uow_m "*) ;;
			*)
				if ! uow_cli $uow_acl ADD_MAC "$uow_m" | grep -q '^OK'; then
					uow_err="$uow_acl ADD_MAC failed on $uow_if"; return 1
				fi ;;
			esac
		done
		for uow_m in $uow_have; do
			case " $* " in *" $uow_m "*) continue ;; esac
			if [ "$uow_acl" = deny_acl ]; then
				case " $UOW_KEEP " in *" $uow_m "*) continue ;; esac
			fi
			if ! uow_cli $uow_acl DEL_MAC "$uow_m" | grep -q '^OK'; then
				uow_err="$uow_acl DEL_MAC failed on $uow_if"; return 1
			fi
		done
		if [ "$uow_file" = write ]; then
			{ rm -f "$UOW_RUN/hostapd-$uow_if.maclist" && (umask 022; for uow_m in $uow_configured; do echo "$uow_m"; done > "$UOW_RUN/hostapd-$uow_if.maclist"); } || { uow_err="cannot write $UOW_RUN/hostapd-$uow_if.maclist"; return 1; }
		else
			rm -f "$UOW_RUN/hostapd-$uow_if.maclist" || { uow_err="cannot remove $UOW_RUN/hostapd-$uow_if.maclist"; return 1; }
		fi
		uow_raw=$(uow_cli $uow_acl SHOW 2>/dev/null) || { uow_err="$uow_acl SHOW failed on $uow_if"; return 1; }
		if [ ${#uow_raw} -ge 4000 ]; then uow_err="$uow_acl list too long for hostapd_cli SHOW on $uow_if"; return 1; fi
		uow_now=" $(printf '%s\n' "$uow_raw" | cut -d' ' -f1 | tr 'A-F\n' 'a-f ') "
		for uow_m in "$@"; do
			case "$uow_now" in
			*" $uow_m "*) ;;
			*) uow_err="$uow_m missing from $uow_acl on $uow_if"; return 1 ;;
			esac
		done
		for uow_m in $uow_now; do
			case " $* " in *" $uow_m "*) continue ;; esac
			if [ "$uow_acl" = deny_acl ]; then
				case " $UOW_KEEP " in *" $uow_m "*) continue ;; esac
			fi
			uow_err="$uow_m still on $uow_acl on $uow_if"; return 1
		done
	done
	return 0
}
"#;

const LIVE_TOOLS: &str = r#"uow_ok=1
command -v hostapd_cli >/dev/null 2>&1 || { uow_ok=; uow_err='hostapd_cli is not installed'; }
command -v jsonfilter >/dev/null 2>&1 || { [ -z "$uow_ok" ] || { uow_ok=; uow_err='jsonfilter is not installed'; }; }
"#;

/// The shell that replaces the Wi-Fi reload in a live apply. It changes
/// hostapd's lists for every changed section (LIVE_FUNCS), never taking keep
/// (the blocked clients) off a deny list. It prints "UOW-LIVE ok", or "UOW-LIVE
/// reload <reason>" and runs reload. run is /var/run (tests: a directory of
/// their own). MACs are lower-cased and checked, and section names checked,
/// before anything is built.
pub(crate) fn live_block(changed: &[ACL], keep: &[String], run: &str, reload: &str) -> Result<String> {
    let keep = clean_macs(keep)?;
    if run.contains(['\'', '\n']) {
        bail!("bad run directory {}", quote(run));
    }
    let mut b = format!("UOW_RUN='{run}'\nUOW_KEEP='{keep}'\n");
    b.push_str(BSS_SOCKET);
    b.push_str(LIVE_FUNCS);
    b.push_str(LIVE_TOOLS);
    for a in changed {
        if !section_ok(&a.section) {
            bail!("bad section name {}", quote(&a.section));
        }
        let (acl, file) = match a.policy {
            Policy::None => ("deny_acl", "delete"),
            Policy::Deny => ("deny_acl", "write"),
            Policy::Allow => ("accept_acl", "write"),
        };
        _ = writeln!(
            b,
            "if [ -n \"$uow_ok\" ] && ! uow_live {} {acl} {file} {}; then uow_ok=; fi",
            a.section,
            clean_macs(&a.macs)?
        );
    }
    _ = writeln!(
        b,
        "if [ -n \"$uow_ok\" ]; then echo 'UOW-LIVE ok'; else echo \"UOW-LIVE reload $uow_err\"; {reload}; fi"
    );
    Ok(b)
}

/// Lower-cases, checks and de-duplicates MACs, keeping their order, for a line
/// of the shell.
fn clean_macs(macs: &[String]) -> Result<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for m in macs {
        let m = m.to_lowercase();
        if !mac_ok(&m) {
            bail!("bad MAC {}", quote(&m));
        }
        if seen.insert(m.clone()) {
            out.push(m);
        }
    }
    Ok(out.join(" "))
}

/// Reads live_block's report from the apply output: "live", or "reload:
/// <reason>".
pub(crate) fn live_outcome(out: &str) -> String {
    for r in out.split('\n').filter_map(|l| l.strip_prefix("UOW-LIVE ")) {
        if r == "ok" {
            return "live".into();
        }
        if let Some(why) = r.strip_prefix("reload ") {
            return format!("reload: {why}");
        }
    }
    "reload: no report from the live update".into()
}

/// The shell that brings hostapd's lists for acls in line, as live_block does,
/// without a reload: it prints "UOW-LIVE ok" or "UOW-LIVE reload <reason>" and
/// changes nothing else.
fn sync_script(acls: &[ACL], keep: &[String], run: &str) -> Result<String> {
    Ok(format!("set -e\n{}", live_block(acls, keep, run, ":")?))
}

/// Turns sync_script's output into an error with the reason.
fn sync_outcome(out: &str) -> Result<()> {
    match live_outcome(out).as_str() {
        "live" => Ok(()),
        how => Err(Error::new(how.strip_prefix("reload: ").unwrap_or(how))),
    }
}

impl Client {
    /// Brings hostapd's MAC lists on every running interface of acls' sections
    /// in line with acls (keep stays on deny lists). Needed because netifd
    /// restarts a BSS on a reload only when its config differs from what netifd
    /// last loaded: after live changes, a reload that brings a list back to
    /// that state leaves hostapd's live-changed list in place.
    pub fn sync_acls(&self, acls: &[ACL], keep: &[String]) -> Result<()> {
        if acls.is_empty() {
            return Ok(());
        }
        let s = sync_script(acls, keep, "/var/run")?;
        let out = self
            .run(&format!("sh -c {}", sh_quote(&s)))
            .map_err(|f| err!("{} ({})", f.err, String::from_utf8_lossy(&f.out).trim()))?;
        sync_outcome(&String::from_utf8_lossy(&out))
    }
}

#[cfg(test)]
#[path = "liveacl_tests.rs"]
mod tests;
