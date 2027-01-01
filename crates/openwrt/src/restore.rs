// SPDX-License-Identifier: GPL-2.0-or-later

//! The way back from a change of the settings that nobody confirmed: at boot,
//! after a lost timer, and what is kept when it does not work.

use crate::apply::{keep_backups, RUN_DIR_SCRIPT, WIFI_OUT_OF_MANAGEMENT};
use crate::client::{lock, Client};
use crate::mesh::MESH_UPLINK_OWNED;
use base::exec::shell_within;
use base::{bail, Dur, Result, Time};

// Use UCI in a private directory so the watcher and LuCI keep their own
// pending changes. Only the watcher's station may be left out of a comparison.
const FILE_HELPERS: &str = r#"
without_mesh() (
    dir=/var/run/oxidair/compare-$id
    umask 077
    rm -rf "$dir" && mkdir -p "$dir/delta" || exit 1
    trap 'rm -rf "$dir"' EXIT
    cp -p "$1" "$dir/wireless" || exit 1
    uci() { command uci -c "$dir" -t "$dir/delta" "$@"; }
    if meshing; then
        uci -q delete wireless.unifi_mesh && uci commit wireless || exit 1
    fi
    if [ -n "$2" ]; then replace_file "$dir/wireless" "$2"
    else digest "$dir/wireless"
    fi
)

digest() {
    local sum
    sum=$(sha256sum < "$1") || return 1
    echo "${sum%% *}"
}
# Stage beside the destination so even a short write leaves the old file intact.
replace_file() {
    local tmp="$2.uow-new"
    rm -f "$tmp" &&
    cp -p "$1" "$tmp" && [ -s "$tmp" ] && cmp -s "$1" "$tmp" &&
    sync && mv -f "$tmp" "$2" && sync && return 0
    rm -f "$tmp"
    return 1
}
destination() {
    case "$1" in
        wireless|system|network) dest=/etc/config/$1 ;;
        schedule) dest=/etc/oxidair/schedule.conf ;;
        *) return 1 ;;
    esac
}
"#;

pub(crate) fn file_helpers() -> String {
    [MESH_UPLINK_OWNED, FILE_HELPERS].concat()
}

// Validate the whole manifest and all backups before replacing anything.
// Only recovery without a live timer preserves unrelated edits.
const RESTORE_FILES: &str = r#"
known_wireless() {
    local stripped
    [ "$p" = wireless ] && [ -f "$dest" ] || return 1
    stripped=$(without_mesh "$dest") || return 1
    [ "$stripped" = "${plain:-$new}" ] || [ "$stripped" = "$(without_mesh "$src")" ]
}
restore_files() {
    local p old new plain actual src dest names end todo
    todo= skipped= bridge=
    {
        read -r names && [ -n "$names" ] || return 1
        case "$names" in *[!a-z\ ]*) return 1 ;; esac
        for p in $names; do
            destination "$p" || return 1
            read -r old new plain || return 1
            src=/etc/config/$p.pre-unifi-$id
            [ -f "$src" ] && [ -s "$src" ] && [ "${#old}" = 64 ] &&
                [ "$(digest "$src")" = "$old" ] || return 1
            case "$new" in *[!0-9a-f]*) return 1 ;; esac
            [ "${#new}" = 64 ] || return 1
            if [ "$p" = network ] && [ "$plain" = bridge ]; then
                bridge=1
            elif [ -n "$plain" ]; then
                [ "$p" = wireless ] && [ "${#plain}" = 64 ] || return 1
                case "$plain" in *[!0-9a-f]*) return 1 ;; esac
            fi
            if [ "$p" = schedule ] && [ ! -s "$dest" ]; then
                actual=$(echo | sha256sum) || return 1
                actual=${actual%% *}
            else
                actual=
                [ ! -f "$dest" ] || actual=$(digest "$dest") || return 1
            fi
            [ "$actual" != "$old" ] || continue
            if [ "$actual" != "$new" ] && ! known_wireless; then
                if [ "$1" = recovery ]; then
                    skipped="$skipped $p"
                    continue
                fi
                logger -t oxidair "$p changed during apply, restoring the saved file"
            fi
            todo="$todo $p"
        done
        read -r end && [ "$end" = "end $id" ] || return 1
    } < "$active"
    for p in $todo; do
        destination "$p" || return 1
        # A watcher back on the cable must be the one to add a station.
        if [ "$p" = wireless ] && grep -q unifi_mesh /etc/config/$p.pre-unifi-$id && ! meshing; then
            without_mesh /etc/config/$p.pre-unifi-$id "$dest" || return 1
        else
            replace_file /etc/config/$p.pre-unifi-$id "$dest" || return 1
        fi
    done
    [ -z "$skipped" ] || return 0
    sync && rm "$active" && sync
}
"#;

pub(crate) fn restore_files() -> String {
    file_helpers() + RESTORE_FILES
}

const FIND_ROLLBACK: &str = r#"
file=
for state in pending restoring; do
    for f in /etc/oxidair/$state-*; do
        [ -f "$f" ] || continue
        [ -z "$file" ] || exit 1
        file=$f
    done
done
[ -n "$file" ] || exit 0
id=${file##*-}
case "$id" in *[!0-9a-f]*) exit 1 ;; esac
[ "${#id}" = 16 ] || exit 1
case "$file" in /etc/oxidair/pending-$id|/etc/oxidair/restoring-$id) ;; *) exit 1 ;; esac
"#;

pub(crate) const RESTORE_LOCK: &str = r"
exec 9>/var/run/oxidair/restore.lock
flock -n 9 || exit 1
";

const RECOVER_FILES: &str = r"
active=$file
restore_files recovery || exit 1
exec 9>&-
";

fn recover_files(keep: &str) -> String {
    [RUN_DIR_SCRIPT, " || exit 1\n", RESTORE_LOCK, FIND_ROLLBACK, keep, &restore_files(), RECOVER_FILES]
        .concat()
}

const BOOT_ONCE: &str = r" || exit 1
mkdir /var/run/oxidair/boot-restore || exit 1
";
const BOOT_END: &str = r#"
[ -z "$skipped" ] || exit 1
rm -f /etc/config/*.pre-unifi-$id
"#;

pub(crate) fn boot_restore() -> String {
    [RUN_DIR_SCRIPT, BOOT_ONCE, &recover_files(""), BOOT_END].concat()
}

/// Called before networking. Leave a failed attempt for the daemon and let the
/// existing early guards run even on a slow flash.
pub fn restore_at_boot() -> Result<()> {
    shell_within(Dur::secs(20), &boot_restore())?;
    Ok(())
}

// A timer's identity and start time live only for this boot. One that was set
// before the package was called Oxidair still counts (takeover.sh). Allow one
// minute beyond the normal five for a slow AP. Never use wall time here.
pub(crate) const ROLLBACK_STATUS: &str = r#"
result=
for state in pending restoring; do
    for f in /etc/oxidair/$state-*; do
        [ -f "$f" ] || continue
        result=orphan
        id=${f##*-}
        stamp=/var/run/oxidair/timer-$id
        [ -f "$stamp" ] && read -r pid start < "$stamp" || continue
        case "$pid" in ''|*[!0-9]*) continue ;; esac
        case "$start" in ''|*[!0-9]*) continue ;; esac
        read -r up rest < /proc/uptime || continue
        age=$((${up%%.*}-start))
        if [ "$age" -ge 0 ] && [ "$age" -le 360 ] &&
            tr '\000' '\n' < "/proc/$pid/cmdline" 2>/dev/null | grep -Fxq -e "/var/run/oxidair/rollback-$id.sh" -e "/var/run/unifi-openwrt/rollback-$id.sh"; then
            echo pending
            exit 0
        fi
    done
done
if [ -n "$result" ]; then echo "$result"
elif [ -f /etc/oxidair/failed-rollback/check ]; then echo check
fi"#;

const RECOVER_LIVE: &str = r#"
reload_package() {
    case " $skipped " in *" $1 "*) return 1 ;; esac
    [ -f /etc/config/$1.pre-unifi-$id ]
}
if reload_package system; then
    /etc/init.d/system reload; /etc/init.d/sysntpd restart; /etc/init.d/log reload
fi
if reload_package network; then
    %[1]s/etc/init.d/network reload
    sleep 3
    # A bridge change can detach AP interfaces even without a wireless edit.
    [ -z "$bridge" ] || wifi
fi
if reload_package wireless; then wifi; fi
if [ -n "$skipped" ]; then echo uow-partial-restore; exit 0; fi
rm -f /etc/config/*.pre-unifi-$id /var/run/oxidair/rollback-$id.sh /var/run/oxidair/timer-$id
"#;

pub(crate) fn recover_live() -> String {
    recover_files(&keep_backups("$id")) + &RECOVER_LIVE.replace("%[1]s", WIFI_OUT_OF_MANAGEMENT)
}

// A damaged list is data. Never take paths from its contents. Keep only
// the most recent attempt, including any backups still available.
const ARCHIVE_ROLLBACK: &str = r#"
dir=/etc/oxidair/failed-rollback
latest=
for f in /etc/oxidair/pending-* /etc/oxidair/restoring-*; do
    [ -f "$f" ] || continue
    if [ -z "$latest" ] || [ "$f" -nt "$latest" ]; then latest=$f; fi
done
[ -n "$latest" ] || exit 0
mkdir -p "$dir"
chmod 700 "$dir"
# The marker itself is the durable request for a checked plan. Moving
# existing files into a prepared directory needs no new file contents.
if [ ! -f "$dir/check" ]; then
    rm -f "$dir/marker" "$dir/wireless" "$dir/system" "$dir/network" "$dir/schedule"
fi
keep=${latest##*-}
for f in /etc/oxidair/pending-* /etc/oxidair/restoring-*; do
    [ -f "$f" ] || continue
    id=${f##*-}
    if [ -n "$id" ]; then
        for p in wireless system network schedule; do
            src=/etc/config/$p.pre-unifi-$id
            [ -f "$src" ] || continue
            if [ "$id" = "$keep" ]; then mv "$src" "$dir/$p"; else rm -f "$src"; fi
        done
    fi
    if [ "$f" != "$latest" ]; then rm -f "$f"; fi
done
mv "$latest" "$dir/check"
sync
echo archived
"#;

pub(crate) fn archive_rollback() -> String {
    ["set -e\n", RUN_DIR_SCRIPT, RESTORE_LOCK, ARCHIVE_ROLLBACK].concat()
}

/// The attempts to restore after a lost timer.
#[derive(Default)]
pub(crate) struct RollbackRetry {
    tries: i64,
    next: Time,
}

/// What `check_rollback` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rollback {
    /// Nothing is pending.
    None,
    /// A change is not decided yet: Leave the settings alone.
    Waiting,
    /// The next plan has to be checked. `archived`: the restore failed just
    /// now, and what is left of it has been put aside.
    Check { archived: bool },
}

impl Client {
    /// Waits for a live timer. If it has gone, make at most three attempts
    /// spaced 30 and 60 seconds apart, regardless of controller traffic. A
    /// successful restore gets one settling interval before the next plan.
    /// An error means the same as `Waiting`.
    pub fn check_rollback(&self, at: Time) -> Result<Rollback> {
        let out = self.run(ROLLBACK_STATUS)?;
        let mut r = lock(&self.recovery);
        let status = String::from_utf8_lossy(&out);
        let status = status.trim();
        if status != "orphan" {
            *r = RollbackRetry::default();
        }
        match status {
            "" => return Ok(Rollback::None),
            "check" => return Ok(Rollback::Check { archived: false }),
            "pending" => return Ok(Rollback::Waiting),
            "orphan" => {}
            _ => bail!("unexpected rollback status"),
        }
        if at.before(r.next) {
            return Ok(Rollback::Waiting);
        }
        if r.tries < 3 {
            match self.run(&recover_live()) {
                Err(_) => {
                    r.tries = r.tries.saturating_add(1);
                    r.next = at + Dur::secs(30) * r.tries;
                    if r.tries < 3 {
                        return Ok(Rollback::Waiting);
                    }
                }
                Ok(out) if !String::from_utf8_lossy(&out).trim().ends_with("uow-partial-restore") => {
                    *r = RollbackRetry::default();
                    return Ok(Rollback::Waiting);
                }
                Ok(_) => {}
            }
        }
        let out = self.run(&archive_rollback())?;
        *r = RollbackRetry::default();
        if String::from_utf8_lossy(&out).trim() != "archived" {
            return Ok(Rollback::Waiting);
        }
        Ok(Rollback::Check { archived: true })
    }

    /// Follows a successful save of the unconfirmed state.
    pub fn begin_recovery_check(&self) -> Result<()> {
        self.run("cd /etc/oxidair/failed-rollback && mv check marker && sync")?;
        Ok(())
    }
}
