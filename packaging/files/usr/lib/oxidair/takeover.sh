#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Oxidair was the package unifi-openwrt, its program uow. This takes over the
# settings, the state and what the old version left behind, and gives them
# back when Oxidair is removed.
#
#   takeover.sh run     after installing, exit code 0 when there was something
#   takeover.sh boot    at boot, before everything else
#   takeover.sh back    before removing
#
# Each step can be repeated, and a power cut between two of them is made good
# at boot. What still runs (the timer of an unconfirmed change, the login
# page) uses the old paths, so they stay valid: Until the next boot the new
# paths are links to the old directories. At boot nothing runs, and the
# directory moves. A link with the old name remains for the way back.
old=unifi-openwrt

say() { echo "oxidair: $*"; logger -t oxidair "$*"; }

old_installed() { [ -f /lib/apk/packages/$old.list ] || [ -f /usr/lib/opkg/info/$old.list ]; }

# Two daemons or two watchers must never run. They need some seconds to end.
wait_for() {
	local n=0
	while pgrep -f "$1" >/dev/null; do
		if [ $n -ge 20 ]; then
			say "still running after $n s, killed: $(pgrep -f "$1" | tr '\n' ' ')"
			kill -9 $(pgrep -f "$1") 2>/dev/null
			return
		fi
		sleep 1; n=$((n + 1))
	done
}

# The daemon goes on with the timer of an unconfirmed change, except with one of
# release 0.6.1 or earlier: It has no pending-<id>, so it would put the old
# settings back minutes later, over what the daemon has done since. That happens
# now, and the daemon plans from there.
early_timer() {
	local f id timer
	for f in /var/run/$old/rollback-*.sh; do
		id=${f##*/rollback-}; id=${id%.sh}
		[ -f "$f" ] && [ ! -e /var/run/$old/ok-$id ] && [ ! -e /etc/$old/pending-$id ] && [ ! -e /etc/$old/restoring-$id ] || continue
		timer=$(pgrep -f "rollback-$id.sh") || continue
		kill $timer
		say "the last change was not confirmed, the settings from before it are put back"
		sh -c "$(sed '/^sleep [0-9]*$/d' "$f")" </dev/null >/dev/null 2>&1
	done
}

# install.sh put files there that no package manager removes
manual_install_off() {
	[ -f /etc/init.d/$old ] || return 0
	/etc/init.d/$old disable
	/etc/init.d/$old stop
	[ ! -f /etc/init.d/$old-early ] || /etc/init.d/$old-early disable
	rm -f /etc/init.d/$old /etc/init.d/$old-early /usr/bin/uow
}

# The watchers call the program. Whole or not at all: On a full flash the sed of
# BusyBox writes a part and reports success, its cat does not
program_in_scripts() {
	local f
	for f in /etc/oxidair/mesh.conf /etc/oxidair/mesh.sh /etc/oxidair/mesh-down.sh; do
		[ -f $f ] && grep -q "/usr/bin/$1\>" $f || continue
		cp -p $f $f.uow && sed "s#/usr/bin/$1\>#/usr/bin/$2#g" $f | cat > $f.uow && sync && mv $f.uow $f ||
			{ rm -f $f.uow; say "$f could not be written"; }
	done
}

# A real directory of the old version, and nothing of ours in the way. Installing
# makes an empty one.
state_waits() {
	[ -d /etc/$old ] && [ ! -L /etc/$old ] || return 1
	[ -L /etc/oxidair ] || rmdir /etc/oxidair/state /etc/oxidair 2>/dev/null
	[ -L /etc/oxidair ] || [ ! -e /etc/oxidair ] || {
		say "/etc/$old is left alone: /etc/oxidair has a state of its own"
		return 1
	}
}

# What the scripts of the old version noted since the last boot: a cable that the
# mesh watcher holds, the services of a guest VLAN. Ours from before the way back
# is out of date then
run_dir_waits() {
	[ -f /etc/config/$old ] || state_waits || return 1
	[ -d /var/run/$old ] && [ ! -L /var/run/$old ] && [ ! -L /var/run/oxidair ]
}

take_config() {
	[ -f /etc/config/$old ] || return 1
	# Moved, not copied: The old version would start with a copy
	cp -p /etc/config/$old /etc/oxidair.config.new && sync &&
		mv -f /etc/oxidair.config.new /etc/config/oxidair && rm -f /etc/config/$old && sync && return 0
	rm -f /etc/oxidair.config.new
	say "/etc/config/$old could not be copied. Is the flash full? It is tried again at the next boot"
	return 1
}

run() {
	local taken=1
	old_installed && return 1
	manual_install_off
	wait_for "^/usr/bin/uow |^/bin/sh /etc/$old/mesh"
	early_timer
	if run_dir_waits; then
		[ ! -e /var/run/oxidair ] || mv /var/run/oxidair /var/run/oxidair.before.$$
		ln -s $old /var/run/oxidair
	fi
	if [ ! -L /etc/oxidair ] && state_waits; then
		ln -s $old /etc/oxidair
		taken=0
	fi
	program_in_scripts uow oxidair
	take_config && taken=0
	[ $taken != 0 ] || say "took over the settings and the state of $old"
	return $taken
}

boot() {
	old_installed && return 0
	if state_waits; then
		ln -sfn oxidair /etc/$old.link
		rm -f /etc/oxidair
		mv /etc/$old /etc/oxidair
	fi
	if [ -L /etc/$old.link ]; then
		if [ -e /etc/$old ]; then rm /etc/$old.link; else mv /etc/$old.link /etc/$old; fi
		sync
	fi
	program_in_scripts uow oxidair
	take_config
	return 0
}

back() {
	[ -L /etc/$old ] || [ -L /etc/oxidair ] || return 0
	/etc/init.d/oxidair stop
	wait_for "^/usr/bin/oxidair |^/bin/sh /etc/(oxidair|$old)/mesh"
	program_in_scripts oxidair uow
	[ -e /var/run/$old ] || [ ! -d /var/run/oxidair ] || ln -s oxidair /var/run/$old
	[ -f /etc/config/$old ] || [ ! -f /etc/config/oxidair ] || {
		mv /etc/config/oxidair /etc/config/$old && say "the settings are in /etc/config/$old again"
	}
}

case "$1" in
	run|boot|back) "$1" ;;
	*) echo "usage: $0 run|boot|back" >&2; exit 2 ;;
esac
