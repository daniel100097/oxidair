// SPDX-License-Identifier: GPL-2.0-or-later

//! Changes the AP's settings: staged beside the live files, with backups and
//! a timer on the AP that takes them back unless the change is confirmed.

use crate::acs::radio_channels;
use crate::client::{sh_quote, sprintf, Client};
use crate::collect::{decode, reading, Snapshot};
use crate::guest_vlan::{vlan_id_ok, GUEST_VLAN_PREF};
use crate::liveacl::{live_acl, live_block, live_outcome};
use crate::restore::{file_helpers, restore_files, RESTORE_LOCK};
use crate::scan::SCAN_IFACE;
use crate::schedule::section_ok;
use base::text::list;
use base::{bail, err, quote, Dur, Error, Result, StrMap};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use translate::{Change, Features, Op, ACL, VAP};

/// Renders ops as `uci batch` input. Values are quoted for uci's parser; a
/// value with a newline is refused.
pub fn uci_batch(ops: &[Op]) -> Result<String> {
    let mut b = String::new();
    let delete = |b: &mut String, key: &str| _ = writeln!(b, "delete {key}");
    let line = |b: &mut String, cmd: &str, key: &str, v: &str| -> Result<()> {
        if has_control(v) {
            bail!("refusing value with a control character for {key}");
        }
        _ = writeln!(b, "{cmd} {key}={}", uci_quote(v));
        Ok(())
    };
    for op in ops {
        match &op.change {
            Change::Set(v) => line(&mut b, "set", &op.key, v)?,
            Change::Del => delete(&mut b, &op.key),
            Change::List(l) => {
                delete(&mut b, &op.key);
                l.iter().try_for_each(|v| line(&mut b, "add_list", &op.key, v))?;
            }
        }
    }
    Ok(b)
}

/// A newline would end the batch line, a NUL the string that uci reads; no
/// UCI value needs any control character.
fn has_control(v: &str) -> bool {
    v.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn uci_quote(v: &str) -> String {
    if !v.contains('\'') {
        return format!("'{v}'");
    }
    format!("\"{}\"", v.replace('\\', r"\\").replace('"', "\\\""))
}

/// What `apply` needs to change MAC filters without a Wi-Fi reload (`live_acl`).
#[derive(Clone, Debug, Default)]
pub struct LiveLists {
    /// the wanted filter of every planned WLAN section
    pub acls: Vec<ACL>,
    /// blocked clients: never taken off a deny list
    pub keep: Vec<String>,
}

/// A change that is live on the AP, with the rollback timer running.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    /// for `confirm` and `rollback_now`
    pub id: String,
    /// How the Wi-Fi took the change: "reload" (the plan's normal reloads, as
    /// before), "live" (MAC filters changed in hostapd, no reload; see
    /// `live_acl`), or "reload: <reason>" (a live change was not possible, so
    /// it reloaded).
    pub how: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyError {
    /// asks for a fresh plan before any package was installed
    Stale,
    /// With an id the AP may have got as far as the timer: roll back.
    Failed { id: Option<String>, err: Error },
}
impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApplyError::Stale => f.write_str("configuration changed while staging"),
            ApplyError::Failed { err, .. } => err.fmt(f),
        }
    }
}
impl std::error::Error for ApplyError {}
impl From<Error> for ApplyError {
    fn from(err: Error) -> Self {
        ApplyError::Failed { id: None, err }
    }
}

// The scan interface may sit on a radio that gets an AP now. Usually
// it is absent, so iw's ENODEV must not stop the apply under set -e.
fn remove_scan_iface() -> String {
    format!("iw dev {SCAN_IFACE} del 2>/dev/null || true; ")
}
fn wifi_reload() -> String {
    remove_scan_iface() + "wifi reload"
}

/// `apply_script` for a plan of MAC filter changes only (`live_acl`): the same
/// backup, rollback timer and commit, with `live_block` in place of the Wi-Fi
/// reload. The rollback still restores and reloads.
pub(crate) fn live_apply_script(
    ops: &[Op],
    changed: &[ACL],
    keep: &[String],
    rollback: Dur,
    id: &str,
) -> Result<(String, String)> {
    let (batch, script) = apply_script(ops, rollback, id)?;
    let block = live_block(changed, keep, "/var/run", &wifi_reload())?;
    let reload = wifi_reload() + "\n";
    if script.matches(&reload).count() != 1 {
        bail!("no single Wi-Fi reload in the apply script");
    }
    Ok((batch, script.replacen(&reload, &block, 1)))
}

/// Before a network reload that moves network.lan to or from the bridge of the
/// AP's own VLAN. netifd puts a WLAN back into `lan` while `lan` still has its old
/// bridge, and the WLAN then keeps that bridge alive without a port (seen on
/// 24.10.8 each time). So the Wi-Fi leaves the bridges first. It is `wifi` that
/// starts it again, not `wifi reload`.
const WIFI_OUT: &str = "wifi down; sleep 2; ";
/// The same where the change is not known: The bridge is there, or will be.
pub(crate) const WIFI_OUT_OF_MANAGEMENT: &str = "if [ -e /sys/class/net/br-oxmgmt ] || grep -qs br-oxmgmt /etc/config/network; then wifi down; sleep 2; fi; ";

/// The AP can have an address on a guest VLAN for the portal, and a rule that
/// sends what comes from there to a table without a default route
/// (guest_vlan.rs). When that VLAN becomes the AP's own, the AP usually gets the
/// same address and would reach nobody. The daemon removes the rest of it later.
fn leave_guest_vlan(ops: &[Op]) -> String {
    let ports = ops.iter().filter(|op| op.key == format!("{}.ports", translate::MGMT_DEVICE));
    let ids = ports.flat_map(Op::values).filter_map(|p| p.rsplit_once('.')).map(|(_, id)| id);
    let mut out = String::new();
    for id in ids.filter(|id| vlan_id_ok(id)) {
        _ = write!(
            out,
            r"for a in $(ip -4 -o addr show dev br-uow{id} 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p'); do ip rule del from $a pref {GUEST_VLAN_PREF}; done; "
        );
    }
    out
}

fn moves_management(ops: &[Op]) -> bool {
    ops.iter().any(|op| op.key.starts_with(translate::MGMT_DEVICE))
}

/// Whether ops change bridge VLAN filtering, network.lan.device (for example
/// br-lan <-> br-lan.1) or the bridge with the AP's own VLAN. On OpenWrt 25.12, netifd drops default-network AP
/// interfaces from the bridge across that transition unless wifi reload runs
/// after /etc/init.d/network reload settles.
fn needs_bridge_wifi_reload(ops: &[Op]) -> bool {
    moves_management(ops)
        || ops.iter().any(|op| {
            op.key == "network.lan.device"
                || (op.key.starts_with("network.") && op.key.ends_with(".vlan_filtering"))
        })
}

/// Builds the uci batch and the shell script for `apply`.
fn apply_script(ops: &[Op], rollback: Dur, id: &str) -> Result<(String, String)> {
    scheduled_apply_script(ops, rollback, id, None)
}

const NEIGHBOR_RELOAD: &str =
    r#"if grep -qs 'netifd/hostapd\.sh' /lib/netifd/wireless/mac80211.sh; then wifi; else wifi reload; fi"#;
const STAGE_SCHEDULE: &str = r#" > "$stage/schedule"
[ -s "$stage/schedule" ] || echo > "$stage/schedule"
/etc/oxidair/schedule.sh apply "$stage""#;

pub(crate) fn scheduled_apply_script(
    ops: &[Op],
    rollback: Dur,
    id: &str,
    schedule: Option<&str>,
) -> Result<(String, String)> {
    let batch = uci_batch(ops)?;
    let mut pkgs = BTreeSet::new();
    if schedule.is_some() {
        pkgs.insert("wireless");
    }
    let mut log_changed = false;
    let reload_only = wifi_reload();
    let mut wifi = reload_only.clone();
    for op in ops {
        let p = op.key.split_once('.').map_or(op.key.as_str(), |(p, _)| p);
        pkgs.insert(p);
        // A reload can leave existing bridge ports attached with their
        // old isolation flag. Recreate them when that flag changes.
        if p == "wireless" && op.key.ends_with(".bridge_isolate") {
            wifi = remove_scan_iface() + "wifi";
        }
        // On 23.05 a reload can leave hostapd without its own neighbour
        // entry when 802.11k comes back on. Check the active Wi-Fi loader.
        if wifi == reload_only && p == "wireless" && op.key.ends_with(".ieee80211k") && op.value() == "1" {
            wifi = remove_scan_iface() + NEIGHBOR_RELOAD;
        }
        if op.key.starts_with("system.@system[0].log_") {
            log_changed = true;
        }
    }
    let out = if moves_management(ops) { leave_guest_vlan(ops) + WIFI_OUT } else { String::new() };
    if !out.is_empty() {
        wifi = remove_scan_iface() + "wifi";
    }
    let bridge_wifi = pkgs.contains("network") && needs_bridge_wifi_reload(ops);
    let bridge_only = bridge_wifi && !pkgs.contains("wireless");
    let (mut packages, mut commit, mut reload) = (Vec::new(), Vec::new(), Vec::new());
    for p in ["wireless", "system", "network"] {
        if !pkgs.remove(p) {
            continue;
        }
        packages.push(p);
        commit.push(format!("uci commit {p}"));
        match p {
            "wireless" => {
                if !bridge_wifi {
                    reload.push(wifi.clone());
                }
            }
            "system" => {
                reload.push("/etc/init.d/system reload; /etc/init.d/sysntpd restart".into());
                if log_changed {
                    reload.push("/etc/init.d/log reload".into());
                }
            }
            // detached: the reload may drop this SSH session. When changing
            // vlan_filtering or network.lan.device, reload Wi-Fi after netifd
            // settles so AP interfaces re-attach to the rebuilt bridge.
            _ if bridge_wifi => reload.push(format!(
                "(trap \"\" HUP; set +e; sleep 1; {out}/etc/init.d/network reload; sleep 3; {wifi}) </dev/null >/dev/null 2>&1 &"
            )),
            _ => reload.push("(sleep 1; /etc/init.d/network reload) </dev/null >/dev/null 2>&1 &".into()),
        }
    }
    if !pkgs.is_empty() {
        let names: Vec<String> = pkgs.iter().map(|p| format!("{p}:true")).collect();
        bail!("refusing ops on packages map{}", list(names));
    }
    if let Some(s) = schedule {
        packages.push("schedule");
        commit.push(format!("printf '%s' {}{STAGE_SCHEDULE}", sh_quote(s)));
    }
    let reload = reload.join("\n");
    let script = sprintf(
        APPLY_SCRIPT,
        &[
            id,
            &rollback.as_secs().to_string(),
            &file_helpers(),
            &packages.join(" "),
            &reload.replace("wifi reload", "wifi"),
            &commit.join("\n"),
            &reload,
            &restore_script(id, true),
            &cleanup_script(id),
            RESTORE_LOCK,
            &bridge_only.to_string(),
            RUN_DIR_SCRIPT,
            REMOVE_LEFTOVERS,
            READABLE,
        ],
    );
    Ok((batch, script))
}

/// 1 id, 2 seconds to the rollback, 3 file helpers, 4 packages, 5 reload of
/// the rollback, 6 commit, 7 reload, 8 restore, 9 cleanup, 10 lock, 11 only
/// the bridge changes, 12 the runtime directory, 13 leftovers, 14 umask for
/// what follows
const APPLY_SCRIPT: &str = r#"set -e
%[12]s
%[3]s
# Recovery must not claim the marker before installation finishes.
%[10]s
%[13]sumask 077
mkdir -p /etc/oxidair/failed-rollback
id=%[1]s
stage=/var/run/oxidair/stage-$id
record=/etc/oxidair/.pending-$id
mkdir -p "$stage/delta"
cleanup_stage() {
    rm -rf "$stage"
    rm -f "$record"
    [ -f /etc/oxidair/pending-$id ] || [ -f /etc/oxidair/restoring-$id ] ||
        rm -f /etc/config/*.pre-unifi-$id
}
trap cleanup_stage EXIT
packages="%[4]s"
for p in $packages; do
    destination "$p"
    if [ "$p" = schedule ] && [ ! -s "$dest" ]; then
        echo > "$stage/$p"
    else
        [ -s "$dest" ] || exit 1
        cp -p "$dest" "$stage/$p"
    fi
    replace_file "$stage/$p" /etc/config/$p.pre-unifi-$id
done
uci() { command uci -c "$stage" -t "$stage/delta" "$@"; }
uci batch
%[6]s
unset -f uci
{
    echo "$packages"
    for p in $packages; do
        old=$(digest /etc/config/$p.pre-unifi-$id)
        new=$(digest "$stage/$p")
        if [ "$p" = wireless ] && grep -q unifi_mesh "$stage/$p"; then
            plain=$(without_mesh "$stage/$p")
            echo "$old $new $plain"
        elif [ "$p" = network ] && %[11]t; then
            echo "$old $new bridge"
        else
            echo "$old $new"
        fi
    done
    echo "end $id"
} > "$stage/record"
replace_file "$stage/record" "$record"
mv "$record" /etc/oxidair/pending-$id
sync
cat > /var/run/oxidair/rollback-%[1]s.sh <<'RB'
#!/bin/sh
read -r up rest < /proc/uptime
echo "$$ ${up%%.*}" > /var/run/oxidair/timer-%[1]s
sleep %[2]d
%[8]s
logger -t oxidair "apply %[1]s not confirmed: rolling back"
%[14]s%[5]s
%[9]s
RB
chmod +x /var/run/oxidair/rollback-%[1]s.sh
# the timer must outlive this session; not every image has setsid (a
# BusyBox without the applet: the timer would silently never run)
if command -v setsid >/dev/null 2>&1; then
	setsid sh /var/run/oxidair/rollback-%[1]s.sh 9>&- </dev/null >/dev/null 2>&1 &
else
	(trap "" HUP; exec sh /var/run/oxidair/rollback-%[1]s.sh) 9>&- </dev/null >/dev/null 2>&1 &
fi
for p in $packages; do
    destination "$p"
    if [ "$p" = schedule ] && [ ! -s "$dest" ]; then
        echo > "$stage/empty"
        dest=$stage/empty
    fi
    if ! cmp -s /etc/config/$p.pre-unifi-$id "$dest"; then
        rm "/etc/oxidair/pending-$id"
        rm -f /var/run/oxidair/rollback-$id.sh /var/run/oxidair/timer-$id
        sync
        echo uow-stale-apply
        exit 0
    fi
done
for p in $packages; do
    destination "$p"
    replace_file "$stage/$p" "$dest"
done
exec 9>&-
%[14]s%[7]s
echo applied
"#;

/// What a staging or an installation has left that was cut off by a power cut
/// or a kill. It runs under the lock, so no other one is under way. With a
/// marker a change is not decided yet, and nothing is touched. A rollback whose
/// marker is gone may still look at its backups, to see what to reload: Its
/// script in the runtime directory stays until it is through (`keep_backups`).
///
/// Only names that are ours to the last character go, never a plain config file.
pub(crate) const REMOVE_LEFTOVERS: &str = r#"leftover() {
    case "$1" in ''|*[!0-9a-f]*) return 0 ;; esac
    [ "${#1}" = 16 ] || return 0
    [ ! -e "/var/run/oxidair/rollback-$1.sh" ] || return 0
    rm -rf "$2" || true
}
remove_leftovers() {
    local f p id
    for f in /etc/oxidair/pending-* /etc/oxidair/restoring-*; do
        if [ -e "$f" ] || [ -L "$f" ]; then return 0; fi
    done
    for p in wireless system network schedule; do
        for f in /etc/config/$p.pre-unifi-*; do
            id=${f#/etc/config/$p.pre-unifi-}
            leftover "${id%.uow-new}" "$f"
        done
    done
    for f in /etc/oxidair/.pending-*; do
        id=${f#/etc/oxidair/.pending-}
        leftover "${id%.uow-new}" "$f"
    done
    for f in /var/run/oxidair/stage-*; do
        leftover "${f#/var/run/oxidair/stage-}" "$f"
    done
    rm -f /etc/config/wireless.uow-new /etc/config/system.uow-new /etc/config/network.uow-new \
        /etc/oxidair/schedule.conf.uow-new || true
}
remove_leftovers
# Older versions made them for root alone. netifd keeps the mode.
chmod 644 /var/run/hostapd-*.maclist 2>/dev/null || true
"#;

/// The staged files and the backups are for root alone. What the reloads write is
/// not: hostapd runs as the user `network` and could not read its MAC list any
/// more. Then the whole radio stays off, also after a rollback, as netifd writes
/// into the file that is there, until the next boot.
pub(crate) const READABLE: &str = "umask 022 # for what the services write and read\n";

/// The backups of this change are still needed, also when its marker is gone
/// (REMOVE_LEFTOVERS). `cleanup_script` ends that. For after the marker has been
/// claimed, and never a reason to stop: The rollback matters more.
pub(crate) fn keep_backups(id: &str) -> String {
    let file = format!("/var/run/oxidair/rollback-{id}.sh");
    format!("[ -e \"{file}\" ] || echo > \"{file}\" || true\n")
}

/// Makes the daemon's runtime directory. Its files are written and then run or
/// trusted by root, so they must not sit in /tmp, where any local user can put
/// a file of that name first. /var/run itself is root's.
pub(crate) const RUN_DIR_SCRIPT: &str = r"mkdir -p /var/run/oxidair && chmod 700 /var/run/oxidair";

pub(crate) fn confirm_script(id: &str) -> String {
    format!("sync && rm /etc/oxidair/pending-{id} && sync || exit 1\n{}", cleanup_script(id))
}

pub(crate) fn cleanup_script(id: &str) -> String {
    format!("rm -f /etc/config/*.pre-unifi-{id} /var/run/oxidair/rollback-{id}.sh /var/run/oxidair/timer-{id} || true")
}

const RESTORE_WAIT: &str = r#"n=0
while [ -f "$active" ] && [ "$n" -lt 30 ]; do sleep 1; n=$((n+1)); done
[ -f "$pending" ] || exit 0
"#;
const RESTORE_SCRIPT: &str = r#"pending=/etc/oxidair/pending-%[1]s
active=/etc/oxidair/restoring-%[1]s
%[2]s%[4]s
mv "$pending" "$active" || exit 1
trap 'mv "$active" "$pending"' EXIT
id=%[1]s
%[3]s
restore_files live || exit 1
trap - EXIT
exec 9>&-"#;

/// A failed immediate restore returns the manifest to the sleeping timer.
/// If they overlap, give the immediate copies time to finish.
pub(crate) fn restore_script(id: &str, timer: bool) -> String {
    let wait = if timer { RESTORE_WAIT } else { "" };
    sprintf(RESTORE_SCRIPT, &[id, wait, &restore_files(), RESTORE_LOCK])
}

const RELOAD_NOW: &str = r#"if [ -f /etc/config/network.pre-unifi-%[1]s ]; then
	(trap "" HUP; set +e; sleep 1; %[2]s/etc/init.d/network reload; sleep 3; wifi) </dev/null >/dev/null 2>&1 &
else
	wifi
fi"#;
const RELOAD_NOW_WIRED: &str = r#"if [ -f /etc/config/network.pre-unifi-%[1]s ]; then
	(trap "" HUP; set +e; sleep 1; /etc/init.d/network reload) </dev/null >/dev/null 2>&1 &
fi"#;
const RELOAD_NOW_SYSTEM: &str = r"
[ -f /etc/config/system.pre-unifi-%[1]s ] && { /etc/init.d/system reload; /etc/init.d/sysntpd restart; /etc/init.d/log reload; }
";

/// Builds the immediate rollback script for apply id.
pub(crate) fn rollback_now_script(id: &str, wired_only: bool) -> String {
    let reload = if wired_only { RELOAD_NOW_WIRED } else { RELOAD_NOW };
    let reload = sprintf(&[RELOAD_NOW_SYSTEM, reload].concat(), &[id, WIFI_OUT_OF_MANAGEMENT]);
    let claimed = "mv \"$pending\" \"$active\" || exit 1\n";
    let restore = restore_script(id, false).replacen(claimed, &[claimed, &keep_backups(id)].concat(), 1);
    [RUN_DIR_SCRIPT, "\n", &restore, &reload, "\n", &cleanup_script(id)].concat()
}

/// Prints netifd's view of the radios, hostapd's state of every BSS
/// ("hostapd.<ifname> <state>") and the kernel's interfaces. On OpenWrt 25.12+,
/// hostapd does not register ubus objects until ACS and DFS CAC finish, so for
/// any /var/run/hostapd/<ifname> socket not already answered by ubus, fall back
/// to hostapd_cli when installed (zero extra forks during steady state).
const WIFI_PROBE: &str = r#"ubus call network.wireless status || exit 1
echo "=== hostapd"
seen=" "
for o in $(ubus list "hostapd.*" 2>/dev/null); do
  st=$(ubus call "$o" get_status 2>/dev/null | jsonfilter -e "@.status" 2>/dev/null)
  echo "$o $st"
  [ -n "$st" ] && seen="$seen${o#hostapd.} "
done
if command -v hostapd_cli >/dev/null 2>&1; then
  for s in /var/run/hostapd/*; do
    [ -S "$s" ] || continue
    i=${s##*/}
    [ "$i" = global ] && continue
    case "$seen" in *" $i "*) continue ;; esac
    st=$(hostapd_cli -p /var/run/hostapd -i "$i" status 2>/dev/null | sed -n 's/^state=//p' | head -n 1)
    [ -n "$st" ] && echo "hostapd.$i $st"
  done
fi
echo "=== iw"
iw dev 2>/dev/null
true"#;

pub(crate) const HOSTAPD_CTRL_DIR: &str = "/var/run/hostapd";

/// Removes the socket of a question to hostapd when it is answered.
struct Unlink(PathBuf);
impl Drop for Unlink {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

/// Queries hostapd's UNIX datagram control socket directly for the BSS state
/// ("DFS", "ACS", "HT_SCAN", "COUNTRY_UPDATE", "ENABLED", etc.), "" without an
/// answer. Used in local mode so stock OpenWrt APs without hostapd_cli still
/// see exact states before hostapd registers its ubus objects.
pub(crate) fn hostapd_ctrl_state(ctrl_dir: &str, ifname: &str) -> String {
    ctrl_state(ctrl_dir, ifname).unwrap_or_default()
}

fn ctrl_state(ctrl_dir: &str, ifname: &str) -> Option<String> {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    if ctrl_dir.is_empty() || matches!(ifname, "" | "global" | "." | "..") || ifname.contains(['/', '\\']) {
        return None;
    }
    let sock = Path::new(ctrl_dir).join(ifname);
    let meta = std::fs::metadata(&sock).ok()?;
    if !meta.file_type().is_socket() {
        return None;
    }
    let seq = SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let local = std::env::temp_dir().join(format!("oxidair-hp-{}-{seq}.sock", std::process::id()));
    std::fs::remove_file(&local).ok();
    // bind fails when the name exists again, and nothing is removed then
    let conn = std::os::unix::net::UnixDatagram::bind(&local).ok()?;
    let _gone = Unlink(local.clone());
    conn.connect(&sock).ok()?;
    // OpenWrt runs hostapd under procd-ujail as user/group network without
    // CAP_DAC_OVERRIDE; match the control socket's owner/group and mode 0660
    // so hostapd can sendto() replies back to our ephemeral client socket.
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o660)).ok();
    if std::os::unix::fs::lchown(&local, Some(meta.uid()), Some(meta.gid())).is_err() {
        std::os::unix::fs::lchown(&local, None, Some(meta.gid())).ok();
    }
    let limit = Some(std::time::Duration::from_millis(500));
    conn.set_read_timeout(limit).ok()?;
    conn.set_write_timeout(limit).ok()?;
    conn.send(b"STATUS").ok()?;
    let mut buf = vec![0u8; 8192];
    let n = conn.recv(&mut buf).ok()?;
    let reply = String::from_utf8_lossy(buf.get(..n)?);
    let state = reply.split('\n').find_map(|l| l.trim().strip_prefix("state=").filter(|s| !s.is_empty()));
    state.map(str::to_string)
}

/// How the Wi-Fi is doing after a change, and the words for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    pub state: HealthState,
    pub why: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthState {
    Ok,
    /// Nothing is broken, but a BSS is still on its way up (hostapd is
    /// choosing a channel or scanning for neighbours): look again.
    Starting,
    /// The same, but it waits solely for unstarted sibling BSSes whose radio
    /// is in DFS CAC (no other radio is down, off the air, or still in
    /// ACS/HT_SCAN/COUNTRY_UPDATE).
    WaitingOnDfs,
    Broken,
}

impl Health {
    pub fn good(why: impl Into<String>) -> Health {
        Health { state: HealthState::Ok, why: why.into() }
    }
    pub fn bad(why: impl Into<String>) -> Health {
        Health { state: HealthState::Broken, why: why.into() }
    }
    pub fn ok(&self) -> bool {
        self.state == HealthState::Ok
    }
    pub fn starting(&self) -> bool {
        matches!(self.state, HealthState::Starting | HealthState::WaitingOnDfs)
    }
    pub fn dfs_only(&self) -> bool {
        self.state == HealthState::WaitingOnDfs
    }
}

// A radio of ubus's report. netifd up to OpenWrt 24.10 sends "mode" twice.
reading!(RadioStatus { up: bool, disabled: bool, #[slice] interfaces: Vec<IfaceStatus> });
reading!(IfaceStatus { section: String, ifname: String, config: IfaceConfig });
reading!(IfaceConfig { ssid: String, mode: String });

/// Reads WIFI_PROBE's output. netifd reports a radio as up as soon as its
/// setup script has run, also when hostapd then failed to start the BSSes
/// (seen with a failed automatic channel selection: WLANs off, radio "up").
/// So every AP interface is checked too:
///   - hostapd says ENABLED, or DFS (the radar check before the first beacon,
///     up to 10 minutes on some channels): fine.
///   - hostapd says ACS, HT_SCAN or COUNTRY_UPDATE, or netifd has no name for
///     the interface yet: starting.
///   - hostapd says anything else (DISABLED, UNINITIALIZED): not on the air.
///   - hostapd has no answer for it (no ubus object under that name): the
///     kernel's interface must be an AP on a channel, unless another AP BSS on
///     the same radio is in DFS (sibling BSSes wait until CAC finishes so they
///     are judged once on the air; callers may accept DFS alone if a long CAC
///     outlasts retries) or in ACS / HT_SCAN / COUNTRY_UPDATE (still starting).
///
/// Output without the hostapd and iw parts (only the status JSON) checks the
/// radios alone. `lookup` asks for the state of an interface that ubus and
/// hostapd_cli did not answer for.
pub(crate) fn wifi_health_with_fallback(
    out: &[u8],
    lookup: Option<&dyn Fn(&str) -> String>,
    required: &BTreeMap<String, VAP>,
    enabled: &[String],
) -> Health {
    let out = base::json::repair(out);
    let (js, rest) = out.split_once("\n=== hostapd\n").map_or((&*out, None), |(a, b)| (a, Some(b)));
    let probed = rest.is_some();
    let rest = rest.unwrap_or_default();
    let (hp, iw) = rest.split_once("=== iw\n").unwrap_or((rest, ""));
    let m: BTreeMap<String, RadioStatus> = match decode::<BTreeMap<_, Option<_>>>(js) {
        Ok(m) => m.into_iter().map(|(sec, r)| (sec, r.unwrap_or_default())).collect(),
        Err(e) => return Health::bad(format!("wireless status: {e}")),
    };
    for sec in enabled {
        if m.get(sec).is_none_or(|r| r.disabled) {
            return Health::bad(format!("expected radio missing or disabled: {sec}"));
        }
    }
    // ifname -> hostapd state
    let mut state: BTreeMap<String, String> = hp
        .split('\n')
        .filter_map(|l| l.strip_prefix("hostapd.")?.split_once(' '))
        .filter(|(_, st)| !st.is_empty())
        .map(|(name, st)| (name.into(), st.into()))
        .collect();
    let mut on_air = BTreeSet::new(); // kernel interfaces of type AP with a channel
    let (mut cur, mut is_ap) = ("", false);
    for l in iw.split('\n') {
        let mut f = l.split_whitespace();
        match (f.next(), f.next(), f.next()) {
            (Some("Interface"), Some(name), None) => (cur, is_ap) = (name, false),
            (Some("type"), Some(t), None) => is_ap = t == "AP",
            (Some("channel"), Some(_), _) if is_ap => _ = on_air.insert(cur),
            _ => {}
        }
    }
    let (mut down, mut off, mut wait, mut dfs_wait) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (section, v) in required {
        let ifaces = m.get(&v.device).map_or_default(|r| r.interfaces.as_slice());
        // netifd gives anonymous sections a generated id. Only those
        // go by the SSID and radio in place of the UCI name. Another SSID
        // under the name of the section is the WLAN before the reload.
        let found = ifaces.iter().any(|i| {
            i.config.mode == "ap"
                && (i.section == *section && (i.config.ssid == v.ssid || i.config.ssid.is_empty())
                    || section.starts_with("@wifi-iface[") && i.config.ssid == v.ssid)
        });
        if !found {
            wait.push(format!("{section} (missing on {})", v.device));
        }
    }
    for (name, r) in &m {
        if r.disabled || r.interfaces.is_empty() {
            continue;
        }
        if !r.up {
            down.push(name.clone());
            continue;
        }
        if !probed {
            continue;
        }
        let aps = || r.interfaces.iter().filter(|i| i.config.mode == "ap").map(|i| i.ifname.as_str());
        // In local mode, query /var/run/hostapd/<ifname> directly for any AP BSS
        // not already answered by ubus or hostapd_cli (e.g. OpenWrt 25.12 during
        // DFS CAC / ACS without hostapd-utils installed).
        if let Some(lookup) = lookup {
            for i in aps() {
                if !i.is_empty() && !state.contains_key(i) {
                    let st = lookup(i);
                    if !st.is_empty() {
                        state.insert(i.into(), st);
                    }
                }
            }
        }
        // On multi-BSS radios, hostapd registers secondary BSSes only after the
        // primary BSS finishes ACS / HT_SCAN / COUNTRY_UPDATE / DFS CAC.
        let states = || aps().filter(|i| !i.is_empty()).map(|i| state.s(i));
        let radio_dfs = states().any(|st| st == "DFS");
        let radio_starting = states().find(|st| is_starting(st));
        for i in aps() {
            match state.s(i) {
                _ if i.is_empty() => wait.push(format!("{name} (an interface without a name yet)")),
                "ENABLED" | "DFS" => {}
                st if is_starting(st) => wait.push(format!("{i} ({st})")),
                "" if on_air.contains(i) => {}
                "" => match radio_starting {
                    Some(st) => wait.push(format!("{i} (waiting on {st})")),
                    None if radio_dfs => dfs_wait.push(format!("{i} (waiting on DFS)")),
                    None => off.push(format!("{i} (no channel)")),
                },
                st => off.push(format!("{i} ({st})")),
            }
        }
    }
    let sorted = |mut v: Vec<String>| {
        v.sort();
        list(v)
    };
    if !down.is_empty() {
        return Health::bad(format!("radios not up: {}", sorted(down)));
    }
    if !off.is_empty() {
        return Health::bad(format!("WLANs not on the air: {}", sorted(off)));
    }
    if !wait.is_empty() {
        wait.append(&mut dfs_wait);
        return Health {
            state: HealthState::Starting,
            why: format!("WLANs still starting: {}", sorted(wait)),
        };
    }
    if !dfs_wait.is_empty() {
        return Health {
            state: HealthState::WaitingOnDfs,
            why: format!("WLANs waiting on DFS: {}", sorted(dfs_wait)),
        };
    }
    Health::good(format!("{} radios ok", m.len()))
}

fn is_starting(state: &str) -> bool {
    matches!(state, "ACS" | "HT_SCAN" | "COUNTRY_UPDATE")
}

/// Prints "ap-vlan:<phy>", "ccmp:<phy>" and "cmac:<phy>" for the capabilities
/// each radio's driver lists in iw phy.
const AP_VLAN_PROBE: &str = r#"iw phy 2>/dev/null | awk '
  $1 == "Wiphy" { phy = $2 }
  phy != "" && $1 == "*" && $3 == "MHz" && $4 ~ /^\[[0-9]+\]$/ && !/disabled|no IR/ {
    band = $2 < 3000 ? "2g" : ($2 <= 5925 ? "5g" : "6g")
    print "channel:" phy ":" band ":" substr($4,2,length($4)-2) ":" (/radar detection/ ? 1 : 0)
  }
  phy != "" && $1 == "Supported" && $2 == "Ciphers:" { print "ciphers:" phy }
  phy != "" && $1 == "*" && $2 == "CCMP-128" { print "ccmp:" phy }
  phy != "" && $1 == "*" && $2 == "CMAC" { print "cmac:" phy }
  phy != "" && $1 == "*" && $2 == "AP/VLAN" && NF == 2 { print "ap-vlan:" phy }'"#;

/// Prints the optional hostapd features this AP has. hostapd has -v probes for
/// 11r (and 11ac, 11ax, sae, ...), but not for 802.11k/v: those are detected by
/// their config keys in the binary (bss_transition is only compiled in with
/// CONFIG_WNM_AP). bss_transition must be a whole string: a wpad without WNM
/// still holds "bss_transition_request" and friends, and hostapd then rejects
/// the bss_transition line.
///
/// split-bss: The shell Wi-Fi scripts (OpenWrt up to 24.10) loop over
/// hostapd_bss_options with "for val in $opts", which cuts an entry at every
/// space. The ucode scripts (25.12) keep an entry whole. 25.12 still ships
/// the shell hostapd.sh, so the test is that mac80211.sh loads it.
const FEATURE_SCRIPT: &str = r#"b=$(readlink -f "$(command -v hostapd)"); [ -n "$b" ] || exit 0
# Read it once: It is 1.6 MB long, and a grep takes seconds on a slow processor.
s=$(tr '\0' '\n' < "$b" | grep -aF -e WPA-EAP-SHA256 -e acct_server_shared_secret -e auth_server_shared_secret -e disable_pmksa_caching -e dynamic_vlan -e okc -e owe_transition_ifname -e rrm_neighbor_report -e tdls_prohibit -e bss_transition)
has() { case "$s" in *"$1"*) ;; *) return 1 ;; esac; }
has auth_server_shared_secret && has acct_server_shared_secret && echo radius
# Check the script that builds wpa_key_mgmt. Both scripts can be installed.
loader=/usr/share/ucode/wifi/iface.uc
grep -qs 'netifd/hostapd\.sh' /lib/netifd/wireless/mac80211.sh && loader=/lib/netifd/hostapd.sh
has owe_transition_ifname && grep -qsE "(^|[^[:alnum:]_])owe([^[:alnum:]_]|$)" "$loader" && echo owe
[ "$loader" = /usr/share/ucode/wifi/iface.uc ] && grep -qs 'config.owe_transition_ifname' /lib/netifd/wireless/mac80211.sh &&
 grep -qs "'owe-transition'" /usr/share/ucode/wifi/hostapd.uc && echo owe-pair
has tdls_prohibit && echo tdls
has disable_pmksa_caching && has okc && echo pmksa
has WPA-EAP-SHA256 && grep -qs WPA-EAP-SHA256 "$loader" && grep -qs eap-eap2 "$loader" && echo eap256
has dynamic_vlan && echo dynamic-vlan
hostapd -v11r >/dev/null 2>&1 && echo 11r
has rrm_neighbor_report && echo 11k
printf '%s\n' "$s" | grep -qx bss_transition && echo 11v
grep -qs 'netifd/hostapd\.sh' /lib/netifd/wireless/mac80211.sh &&
	grep -sA1 'json_get_values opts hostapd_bss_options' /lib/netifd/hostapd.sh | grep -q 'for val in \$opts' && echo split-bss
# OpenWrt 23.05 checks for a PSK file before assigning its default.
grep -qs 'netifd/hostapd\.sh' /lib/netifd/wireless/mac80211.sh &&
	grep -qF 'elif [ -n "$key" ] || [ -z "$wpa_psk_file" ]' /lib/netifd/hostapd.sh && echo requires-psk-file
if [ -x "/usr/sbin/nft" ] && { [ -d /sys/module/nft_meta_bridge ] || ls /lib/modules/*/nft_meta_bridge.ko >/dev/null 2>&1; }; then echo bridge-filter; fi
[ -e /sys/class/net/br-lan/bridge/multicast_snooping ] &&
	for p in /sys/class/net/*/brport/multicast_to_unicast; do
		[ -e "$p" ] && { echo bridge-multicast; break; }
	done
"#;

pub(crate) fn feature_script() -> String {
    [FEATURE_SCRIPT, AP_VLAN_PROBE, "\ntrue"].concat()
}

/// Puts the causes on one line. They hold the exit status and error output of
/// the read-only probes, never what these read.
fn probe_error(features: Option<&Error>, snapshot: Option<&Error>) -> String {
    let l: Vec<String> = [("reading hostapd features", features), ("collecting radio features", snapshot)]
        .iter()
        .filter_map(|(what, e)| Some(format!("{what}: {}", (*e)?)))
        .collect();
    l.join(", ").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `out`: what the feature script printed, None = it failed.
pub(crate) fn radio_features(out: Option<&[u8]>, snap: Option<&Snapshot>) -> Features {
    let text = String::from_utf8_lossy(out.unwrap_or_default());
    let has: BTreeSet<&str> = text.split_whitespace().collect();
    let on = |k: &str| has.contains(k);
    let mut f = Features {
        k: on("11k"),
        v: on("11v"),
        r: on("11r"),
        split_bss_options: on("split-bss"),
        tdls: on("tdls"),
        pmksa: on("pmksa"),
        owe_transition: on("owe-pair"),
        owe: on("owe"),
        radius: on("radius"),
        eap_sha256: on("eap256"),
        dynamic_vlan: on("dynamic-vlan"),
        requires_psk_file: on("requires-psk-file"),
        bridge_filter: on("bridge-filter"),
        bridge_multicast: on("bridge-multicast"),
        enterprise_unknown: out.is_none() || snap.is_none(),
        ..Features::default()
    };
    let Some(snap) = snap else { return f };
    f.mac.clone_from(&snap.mac);
    f.swconfig = snap.ports.iter().any(|p| !p.switch.is_empty());
    f.no_radios = snap.radios.is_empty() && snap.off_radios.is_empty();
    f.phys = Some(snap.radio_names());
    f.sections = snap.radio_sections();
    f.tx_power = snap.radio_tx_power();
    if out.is_none() {
        return f;
    }
    let mut apvlan = BTreeSet::new();
    for (i, radio) in snap.radios.iter().enumerate() {
        let name = format!("wifi{i}");
        let phy = radio.phy.as_str();
        let phy_has = |k: &str| !phy.is_empty() && has.contains(format!("{k}:{phy}").as_str());
        let band = f.phys.as_ref().map_or("", |p| p.s(&name));
        f.channels.insert(name.clone(), radio_channels(&has, phy, band));
        // Stock iw omits the whole list. Only a reported list can rule a cipher out.
        if phy_has("ciphers") || phy_has("ccmp") || phy_has("cmac") {
            f.ccmp.insert(name.clone(), phy_has("ccmp"));
            f.cmac.insert(name.clone(), phy_has("cmac"));
        }
        if phy_has("ap-vlan") {
            apvlan.insert(name);
        }
    }
    f.apvlan = Some(apvlan);
    f
}

impl Client {
    /// Applies ops to the AP's wireless config with an automatic rollback: the
    /// AP restores its previous config after `rollback` unless `confirm` is
    /// called.
    pub fn apply(
        &self,
        ops: &[Op],
        ll: &LiveLists,
        schedule: Option<&str>,
        rollback: Dur,
    ) -> Result<Applied, ApplyError> {
        let id = base::text::hex(&base::rand::bytes::<8>()?);
        let (mut batch, mut script) = scheduled_apply_script(ops, rollback, &id, schedule)?;
        let mut how = "reload".to_string();
        if let (Some(changed), None) = (live_acl(ops, &ll.acls), schedule) {
            match live_apply_script(ops, &changed, &ll.keep, rollback, &id) {
                Ok((b, s)) => (batch, script, how) = (b, s, "live".into()),
                Err(e) => how = format!("reload: {e}"),
            }
        }
        let failed = |err| ApplyError::Failed { id: Some(id.clone()), err };
        // stdin = the batch only; the script reads it via `uci batch` (stdin).
        let out = self
            .run_stdin(&format!("sh -c {}", sh_quote(&script)), batch.as_bytes())
            .map_err(|f| failed(err!("apply: {} ({})", f.err, String::from_utf8_lossy(&f.out).trim())))?;
        let text = String::from_utf8_lossy(&out);
        if text.trim().ends_with("uow-stale-apply") {
            return Err(ApplyError::Stale);
        }
        if !text.contains("applied") {
            return Err(failed(err!("apply: unexpected output {}", quote(&out))));
        }
        if how == "live" {
            how = live_outcome(&text);
        }
        Ok(Applied { id, how })
    }

    /// Confirm and rollback compete for the same file. Only one can remove its
    /// name. An expired or unknown id must never count as confirmed.
    pub fn confirm(&self, id: &str) -> Result<()> {
        if !section_ok(id) {
            bail!("invalid apply id");
        }
        self.run(&confirm_script(id))?;
        Ok(())
    }

    /// Restores the config saved by apply id right away. A wired-only plan
    /// never touched the bridge or Wi-Fi, so it needs no Wi-Fi restart.
    pub fn rollback_now(&self, id: &str, wired_only: bool) -> Result<()> {
        if !section_ok(id) {
            bail!("invalid apply id");
        }
        self.run(&rollback_now_script(id, wired_only))?;
        Ok(())
    }

    /// Checks that every enabled radio with interfaces is up and that each of
    /// its AP interfaces is on the air. A radio with no (enabled) interfaces is
    /// fine: a disabled device (Disable in the UniFi) gets no WLANs at all
    /// (docs/internals.md). `required`: the planned WLANs by section, which
    /// must be there. `enabled`: the radios that must be.
    pub fn wifi_health(&self, required: &BTreeMap<String, VAP>, enabled: &[String]) -> Health {
        // Cron can change a scheduled section during the wait. Only an explicit
        // disabled flag excuses it, and only for this poll.
        let mut without = None;
        if required.values().any(|v| v.scheduled) {
            let out = match self.run(r"uci show wireless | sed -n '/\.disabled=/p'") {
                Ok(out) => out,
                Err(e) => return Health::bad(e.to_string()),
            };
            let cur = translate::parse_uci(&String::from_utf8_lossy(&out));
            let mut r = required.clone();
            r.retain(|sec, v| !(v.scheduled && cur.s(&format!("wireless.{sec}.disabled")) == "1"));
            without = Some(r);
        }
        let required = without.as_ref().unwrap_or(required);
        let out = match self.run(WIFI_PROBE) {
            Ok(out) => out,
            Err(e) => return Health::bad(e.to_string()),
        };
        let ask = |ifname: &str| hostapd_ctrl_state(HOSTAPD_CTRL_DIR, ifname);
        let lookup: Option<&dyn Fn(&str) -> String> = if self.is_local() { Some(&ask) } else { None };
        wifi_health_with_fallback(&out, lookup, required, enabled)
    }

    /// `wifi_health` without a plan.
    pub fn wifi_healthy(&self) -> Health {
        self.wifi_health(&BTreeMap::new(), &[])
    }

    /// Reports what the AP's hostapd supports, plus its radios. Either probe
    /// can fail independently. Keep what the other one read.
    pub fn features(&self) -> Features {
        let out = self.run(&feature_script());
        let snap = self.collect();
        let mut f = radio_features(out.as_deref().ok(), snap.as_ref().ok());
        f.probe_error = probe_error(out.as_ref().err().map(|f| &f.err), snap.as_ref().err());
        f
    }
}

#[cfg(test)]
#[path = "apply_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "transaction_tests.rs"]
mod transaction_tests;
