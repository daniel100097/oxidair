#!/bin/sh /etc/rc.common
# SPDX-License-Identifier: GPL-2.0-or-later
# Oxidair: Nobody loads the rules for the guests without the program, they would
# have the LAN. So their WLANs go off the air. The daemon switches them on again
# when it is back.
#
# remove.sh uses this before the package is removed. An OpenWrt update deletes the
# package without asking, but it keeps the copy of this file that the package
# leaves as /etc/init.d/oxidair-guests (keep.d/oxidair). That one runs at each
# start and has to work alone: Use no other file of the package here.

START=19

boot() {
	local f guests off mesh
	# There is a program, whether it runs or not: oxidair-early does the rest. The
	# former package unifi-openwrt counts as well
	for f in /usr/bin/oxidair /usr/bin/uow; do
		[ ! -x $f ] || [ ! -s $f ] || return 0
	done
	mesh_off
	guest_wlans_off || {
		logger -t oxidair -p daemon.err "Oxidair is missing, and the guest Wi-Fi could not be switched off. Do it by hand: Nothing keeps guests out of your network"
		return 1
	}
	[ -z "$guests" ] || logger -t oxidair -p daemon.warn "The guest Wi-Fi is off: Oxidair is missing, and without it nothing keeps guests out of your network. An OpenWrt update removes it. Install Oxidair again, then the guest Wi-Fi comes back by itself"
}

# As oxidair-early does when no watcher will start: An uplink over the air next to
# the cable is a loop, and nothing would hold back what comes from a mesh child
mesh_off() {
	local s
	for s in unifi_mesh unifi_meshdown; do
		case "$(uci -q get wireless.$s.uow_mesh)" in uplink|downlink) ;; *) continue ;; esac
		uci -q delete wireless.$s && mesh="$mesh $s"
	done
	[ -n "$mesh" ] && uci commit wireless || return 0
	logger -t oxidair -p daemon.warn "Wireless meshing is off until Oxidair is installed again. An access point without a network cable needs one until then"
}

# The guest WLANs of the settings that came last and of the ones in use before
# them, by SSID as the daemon finds its sections, and the sections in $1.
# Sets guests to all of them and off to those that were on.
guest_wlans_off() {
	local D=/etc/oxidair ssids s
	guests='' off=''
	ssids=$(for s in $D/state/system_cfg.txt $D/state/system_cfg.confirmed; do
		[ ! -f "$s" ] || awk '{ i = index($0, "="); k = substr($0, 1, i - 1); v = substr($0, i + 1) }
			k ~ /^aaa\.[0-9]+\.is_guest$/ && v == "true" { split(k, a, "."); guest[a[2]] = 1 }
			k ~ /^aaa\.[0-9]+\.ssid$/ { split(k, a, "."); ssid[a[2]] = v }
			END { for (n in guest) if (ssid[n] != "") print ssid[n] }' "$s"
	done | sort -u)
	# -X: A section without a name has one in the output
	for s in $(uci -q -X show wireless | sed -n 's/^wireless\.\([A-Za-z0-9_]*\)=wifi-iface$/\1/p'); do
		[ "$(uci -q get wireless.$s.mode)" = ap ] || continue
		case " $1 " in
		*" $s "*) ;;
		*) printf '%s\n' "$ssids" | grep -Fxq -- "$(uci -q get wireless.$s.ssid)" && [ -n "$ssids" ] || continue ;;
		esac
		guests="$guests $s"
		# its timetable would switch it on again
		if grep -qs "^$s " $D/schedule.conf; then
			awk -v s="$s" '$1 != s' $D/schedule.conf | cat > $D/schedule.conf.uow && mv $D/schedule.conf.uow $D/schedule.conf
		fi
		[ "$(uci -q get wireless.$s.disabled)" = 1 ] && continue
		uci set wireless.$s.disabled=1 && off="$off $s"
	done
	[ -z "$off" ] || uci commit wireless
}
