// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{client::sh_quote, mesh_serials, Client};
use base::{bail, quote, Result};

macro_rules! uplink_owned {
    () => { r###"meshing() {
	[ "$(uci -q get wireless.unifi_mesh)" = wifi-iface ] || return 1
	case "$(uci -q get wireless.unifi_mesh.uow_mesh)" in
		uplink) return 0 ;;
		'') ;;
		*) return 1 ;;
	esac
	[ "$(uci -q get wireless.unifi_mesh.mode)" = sta ] &&
		[ "$(uci -q get wireless.unifi_mesh.network)" = lan ] &&
		[ "$(uci -q get wireless.unifi_mesh.wds)" = 1 ] &&
		[ "$(uci -q get wireless.unifi_mesh.encryption)" = psk2+ccmp ] &&
		[ "$(head -n 1 /etc/oxidair/mesh.conf 2>/dev/null)" = "MESH_SSID='$(uci -q get wireless.unifi_mesh.ssid)'" ]
}
"### };
}
pub(crate) const MESH_UPLINK_OWNED: &str = uplink_owned!();

// The AP-side mesh-uplink watcher (procd instance "mesh"). It keeps a 4-address
// (WDS) client to the site's mesh SSID up only while no cable is the uplink. The
// one rule above all others: It never puts a cable with link and the wireless
// uplink into the bridge together, as that is a loop when both lead to one
// network. What others do (a network reload) it undoes on its next pass, see
// docs/internals.md for the times, and the kernel drops the cable's frames
// meanwhile (guard in the script). While the uplink is configured, every wired
// port is held (out of br-lan), with link or without. The ports go back in only
// after the uplink is gone.
//
// A cable is the uplink when the gateway answers through it, not when it has
// link: a client plugged into the AP, or a cable to a switch that has lost
// its own uplink, has link too. Measured on a Linksys E4200 v2 whose switch
// port was moved to an empty VLAN: with link alone as the rule it stayed off
// the network for as long as that lasted. So:
//   - No cable has link for 20 s: The ports are held and the uplink is added.
//   - on a cable: A gateway that answers neither a ping nor ARP in 6 looks
//     (about 42 s) brings the wireless uplink, with the ports held.
//   - meshing, and a cable has link: The daemon's own binary sends an ARP
//     request for the gateway out of the held cable ("oxidair wire-probe",
//     crates/oxidair/src/wireprobe_linux.rs), on each of the first 40 passes and every
//     10 s after that. An answer: The cable is the uplink. The request itself
//     coming back in through the wireless uplink: Both lead to one network.
//     Either way the uplink goes, and then the cable goes back in.
//   - nothing comes back: The cable stays held. That can be wrong (the
//     network may swallow the request), and then costs the devices behind the
//     cable their network, but it is never a loop.
//   - nobody can ask (the daemon runs elsewhere, the probe fails, or br-lan
//     filters VLANs, see vlans below): A cable with link removes the wireless
//     uplink, and none is added next to it. An AP on a cable that leads
//     nowhere then stays off the network.
//
// A step that fails never adds a second path: A port that does not leave the
// bridge means no wireless uplink, and one that does not go back in stays in
// mesh.held and is tried again every second. It can leave none: When the uplink
// cannot be removed from the config, the station is down after a stop next to a
// cable, and for up to two minutes after a network reload at the wrong moment.
// On a bridge that filters VLANs it is also down after a cable was plugged in
// and pulled again, until the config can be written, a Wi-Fi reload sets it up
// or a cable has link.
//
// The ports go back in only when the Wi-Fi has settled: No radio is being set
// up, the status names no wireless uplink, and none is associated. Setting up
// takes seconds, and a station from a join that was just undone comes up at the
// end of it. When it takes more than 30 s the kernel blocks the station instead,
// and the ports go back in (turn in the script).
//
// An AP that never had a default gateway cannot ask: A cable with link is then
// the uplink.
//
// The VLANs follow br-lan: The cable's port leaves the bridge of a VLAN, and a
// tagged device on the station takes its place (carry in the script).
//
// The controller's policy (mesh.disabled) decides only whether a new uplink may
// be added. It never removes one: An uplink without a cable stays, associated or
// not. What a cable with link does to an uplink is the same with either policy.
pub(crate) const MESH_SCRIPT: &str = concat!(
    r###"#!/bin/sh
C=/etc/oxidair/mesh.conf
D=/etc/oxidair/mesh.disabled
STA=unifi_mesh
# The held ports are named in the runtime directory, which only root can
# write: The watcher puts whatever that file names into the bridge.
R=/var/run/oxidair
H=$R/mesh.held
K=$R/mesh.guard
N=$R/mesh.station
M=/etc/oxidair/mesh.mac
mkdir -p $R && chmod 700 $R
# armed: New joins are allowed. The controller's policy is the file D.
# br-oxmgmt: The AP's own address is in a VLAN, and lan is that bridge. A station
# would close a loop there, and the cable cannot be asked through br-lan.
armed() { [ -s "$C" ] && [ ! -e "$D" ] && [ ! -e /sys/class/net/br-oxmgmt ]; }
paused() {
	[ -s "$R/mesh.halt" ] && read -r deadline < "$R/mesh.halt" && read -r uptime idle < /proc/uptime || return 1
	[ "${uptime%%.*}" -lt "$deadline" ]
}
canjoin() { armed && ! paused; }
# bridge: The ports of br-lan, those of the config (held or not) and those that
# are in it now. The second list does not need netifd to answer.
bridge() {
	ubus call network.device status | jsonfilter -e '@["br-lan"]["bridge-members"][*]'
	ls /sys/class/net/br-lan/brif 2>/dev/null
}
# cables NAME...: The wired ones of these ports, each once
cables() {
	o=
	for p in $*; do
		case "$p" in phy*|wlan*|mesh*) continue ;; esac
		# the fast roaming relay's own port: always has link, and leads nowhere.
		# uowm*: a VLAN on the wireless uplink (see carry), uowd*: one of an AP
		# that uplinks to this one
		case "$p" in uowft*|uowfp*|uowm*|uowd*) continue ;; esac
		case " $o " in *" $p "*) continue ;; esac
		# any Wi-Fi interface, whatever its name (e.g. wl0.1-ap0 on ath12k MLO builds)
		[ -e /sys/class/net/$p/phy80211 ] && continue
		[ -e /sys/class/net/$p ] || continue
		o="$o $p"
		echo "$p"
	done
}
# ports: The wired bridge ports with link, in the bridge or held
ports() {
	for p in $(cables $(bridge) $held); do
		[ "$(cat /sys/class/net/$p/carrier 2>/dev/null)" = 1 ] && echo "$p"
	done
}
wired() { [ -n "$(ports)" ]; }
"###,
    uplink_owned!(),
    r###"
gw() { ip route show default 2>/dev/null | while read a b c d; do [ "$b" = via ] && { echo "$c"; break; }; done; }
# route: The variable g is the default gateway. While meshing the last one counts too: The
# join may have taken the lease and the route with it for a moment.
lastg=
route() {
	g=$(gw)
	if [ -n "$g" ]; then lastg=$g; elif meshing; then g=$lastg; fi
	[ -n "$g" ]
}
# the gateway answers within a second (no default gateway: nothing to ask, yes)
reach() { route || return 0; pinggw; }
pinggw() { ping -c 1 -W 1 "$g" >/dev/null 2>&1; }
# known: After a ping without an answer, has the gateway answered the kernel's
# ARP request? For a gateway that filters pings. The entry of one that is gone
# is invalid some 10 s later, as the pings keep asking.
known() {
	while read a t f m; do
		[ "$a" = "$g" ] && [ "$f" = 0x2 ] && return 0
	done < /proc/net/arp
	return 1
}
helper() { [ -n "$MESH_UOW" ] && [ -x "$MESH_UOW" ]; }
# A port that leaves a bridge with VLAN filtering loses its VLANs, and gets
# only VLAN 1 when it goes back in. Nothing is held on such a bridge: A cable
# with link removes the wireless uplink there.
vlans() { [ "$(cat /sys/class/net/br-lan/bridge/vlan_filtering 2>/dev/null)" = 1 ]; }
# wire: Is a cable the uplink? An ARP request for the gateway goes out of the
# cables only, and a second is given to the answer. The wireless uplink is not
# touched. Yes when the gateway answers (W=0), and when the request itself
# comes back in (W=3): The cable and the wireless uplink then lead to one
# network, whether the gateway is there or not. Yes as well when nobody can
# ask (W=2): The two may lead to one network, and then the cable is the one to
# keep. Only "asked, and nothing came back" (W=1) is a no. A probe that fails
# counts as that twice, as a cable next to an uplink is held meanwhile. The
# third failure in a row is a W=2.
bad=0
wire() {
	W=0
	route || return 0
	W=1
	l=$(ports)
	[ -n "$l" ] || return 1
	W=2
	[ -n "$MESH_UOW" ] && ! vlans || return 0
	r=2 # the helper is not there (an upgrade replaces it)
	# It ends itself after 2 s. Not every busybox has a timeout command.
	if helper; then
		"$MESH_UOW" wire-probe "$g" 1 $l >/dev/null 2>&1
		r=$?
	fi
	case $r in
	0|1|3) W=$r bad=0 ;;
	*) bad=$((bad + 1)); [ $bad -ge 3 ] || W=1 ;;
	esac
	[ $W != 1 ]
}
why() {
	case $W in
	2) echo "a cable has link and may lead to the network of the wireless uplink, and nothing can tell (the daemon is not on this AP, its probe failed, or the bridge filters VLANs)" ;;
	3) echo "the cable and the wireless uplink lead to one network" ;;
	*) echo "wired uplink back" ;;
	esac
}
# foreign NAME: It is a bridge, and not br-lan. No for a name that is empty.
foreign() { [ "$1" != br-lan ] && [ -e "/sys/class/net/$1/bridge" ]; }
# master PORT: The bridge it is in, empty when that cannot be read
master() {
	m=$(readlink /sys/class/net/$1/master 2>/dev/null)
	echo "${m##*/}"
}
# apart PORT: It is in another bridge than br-lan (moved in the config), and the
# wireless uplink is not in that one. last names the station (see drop). netifd is
# asked only while that is not known.
apart() {
	foreign "$(master $1)" || return 1
	[ -n "$last" ] || last=$(echo $(stas))
	for i in $last; do
		[ "$(master $i)" = "$(master $1)" ] && return 1
	done
	return 0
}
# hold: Every wired port leaves the bridge, with link or without, so that a
# cable plugged in later is out already. Run on every pass, as a network
# reload puts them back. Fails with 1 when a port did not leave, and with 2
# when the bridge's ports are not known. release puts them back. A port that
# does not go back stays in the list, unless it is gone from the AP or
# somebody else has put it in a bridge. One that is apart is left where it is. It
# stays in the list, as it may come back.
held=
stuck=0
hold() {
	vlans && return 0
	b=$(bridge)
	[ -n "$b" ] || return 2
	for p in $(cables $b $held); do
		case " $held " in *" $p "*) ;; *) held="${held:+$held }$p"; echo "$held" > $H ;; esac
		[ -e /sys/class/net/$p/master ] || continue
		apart $p && continue
		ip link set "$p" nomaster 2>/dev/null || return 1
	done
}
release() {
	uncarry
	l=
	for p in $held; do
		[ -e /sys/class/net/$p/master ] && continue
		ip link set "$p" master br-lan 2>/dev/null && continue
		[ -e /sys/class/net/$p ] && l="${l:+$l }$p"
	done
	held=$l
	if [ -n "$held" ]; then
		echo "$held" > $H
		[ $stuck = 0 ] && logger -t unifi-mesh "$held could not be put back into the bridge, trying again every second"
		stuck=1
		return 1
	fi
	stuck=0
	rm -f $H
}
# tagged: The bridges of the VLANs (docs/internals.md, "VLANs")
tagged() {
	for b in /sys/class/net/br-uow[0-9]*; do
		[ -d "$b/bridge" ] && echo "${b##*/}"
	done
}
# tap: taps names the wired ports of these bridges, as "br-uow20/eth0.20". Those
# that are in one now, and for a bridge without any those of the config: They may
# be out already. br-lan.<vid>, on a br-lan that filters VLANs, is no cable. It is
# listed so that netifd is not asked again on each pass.
taps=
tap() {
	for v in $(tagged); do
		q=$(cables $(ls /sys/class/net/$v/brif 2>/dev/null))
		case "$taps" in *" $v/"*) ;; *) q="$q $(cables $(ubus call network.device status "{\"name\":\"$v\"}" | jsonfilter -e '@["bridge-members"][*]'))" ;; esac
		for p in $q; do
			case "$taps " in *" $v/$p "*) ;; *) taps="$taps $v/$p" ;; esac
		done
	done
}
# tapsof BRIDGE: Its cable's ports, from taps
tapsof() {
	for t in $taps; do
		case "$t" in $1/br-lan.*) ;; $1/*) echo "${t#*/}" ;; esac
	done
}
# guard: While the wireless uplink is configured, the kernel drops each frame
# that comes in or goes out through a wired port in one of these bridges. This is
# the second lock next to hold and carry: It is there when a network reload puts
# the ports back, when no watcher runs, and on a bridge that filters VLANs, where
# nothing is held. guarded names the ports. A port stays in it, as netifd may not
# answer. In another bridge it works. The file K is there as long as the rules can
# be. wire asks past the bridge, so its answers still arrive.
#
# On the way back to the cable the guard can change sides (see turn): over then
# names the station, which is out of the config, and its frames are dropped.
guarded=
unguarded=0
over=
# block NAME...: Load the rules for these ports
block() {
	[ -e $K ] || : > $K
	nft -f - 2>/dev/null <<NFT
table bridge unifi_mesh
delete table bridge unifi_mesh
table bridge unifi_mesh {
	set blocked { type ifname; elements = { $(printf '"%s", ' $*) }; }
	chain in { type filter hook prerouting priority -400; policy accept;
		iifname @blocked meta ibrname "br-lan" drop
		iifname @blocked meta ibrname "br-uow*" drop
	}
	chain out { type filter hook postrouting priority 400; policy accept;
		oifname @blocked meta obrname "br-lan" drop
		oifname @blocked meta obrname "br-uow*" drop
	}
}
NFT
}
guard() {
	[ -n "$over" ] && over= guarded=
	# The uplink cannot be removed and is down, and no port is held: The cable is
	# the one path
	[ $nodrop = 1 ] && [ -z "$held" ] && return 1
	new=
	l=$held
	vlans && l=$(bridge)
	tap
	for p in $(cables $l) $(for v in $(tagged); do tapsof $v; done); do
		case " $guarded $new " in *" $p "*) continue ;; esac
		case "$p" in *[!A-Za-z0-9._-]*) return 1 ;; esac
		new="$new $p"
	done
	[ -n "$new" ] || { [ -n "$guarded" ] && [ ! -e $R/mesh.recheck ]; return; }
	new=$(echo $guarded $new)
	if block $new; then
		: > $K
		guarded=$new unguarded=0
		return 0
	fi
	[ -n "$guarded" ] || rm -f $K
	[ $unguarded = 0 ] && logger -t unifi-mesh "the rules that keep the cable and the wireless uplink apart did not load (is kmod-nft-bridge installed?): No VLAN is carried over the wireless uplink"
	unguarded=1
	return 1
}
unguard() {
	[ -e $K ] || return 0
	# Rules that are gone already are no failure
	if nft delete table bridge unifi_mesh 2>/dev/null || ! nft list table bridge unifi_mesh >/dev/null 2>&1; then
		guarded=
		rm -f $K
	fi
}
# carry: The VLANs go over the wireless uplink as they do on a UniFi AP, tagged:
# uowm<vid> is an 802.1Q device on the station, in the bridge of that VLAN. It
# goes in only when the kernel guards the cable's ports and none of them is in
# that bridge, and it goes out when one does not leave. Run on every pass: A Wi-Fi
# reload makes the station, and with it these devices, again. A VLAN that fails, or
# that the parent does not carry, costs that VLAN alone.
carry() {
	safe=1
	guard || safe=0
	for v in $(tagged); do
		d=uowm${v#br-uow} ok=$safe
		for p in $(tapsof $v); do
			[ -e /sys/class/net/$v/brif/$p ] || continue
			ip link set "$p" nomaster 2>/dev/null || ok=0
		done
		if [ $ok = 0 ]; then
			[ -e /sys/class/net/$d ] && ip link del "$d"
			continue
		fi
		[ -n "$last" ] && [ ! -e /sys/class/net/$v/brif/$d ] || continue
		[ -e /sys/class/net/$d ] || ip link add link "$last" name "$d" type vlan id "${v#br-uow}" 2>/dev/null
		ip link set "$d" master $v 2>/dev/null && ip link set "$d" up
	done
	# the VLAN is gone from the config
	for i in /sys/class/net/uowm[0-9]*; do
		[ -e "$i" ] && [ ! -e "/sys/class/net/br-uow${i##*uowm}" ] && ip link del "${i##*/}"
	done
}
# uncarry: The ports of the VLANs go back in, and the guard goes. Only when the
# wireless uplink is gone (see settled). One that stays keeps the guard, as nothing
# else would keep a cable that is plugged in later apart from it.
uncarry() {
	taps=
	tap
	for v in $(tagged); do
		meshing || [ ! -e /sys/class/net/uowm${v#br-uow} ] || ip link del "uowm${v#br-uow}" || continue
		for p in $(tapsof $v); do
			[ -e /sys/class/net/$p/master ] || ip link set "$p" master $v 2>/dev/null
		done
	done
	taps=
	meshing || [ -n "$over" ] || unguard
}
# turn: The uplink is out of the config, and the Wi-Fi does not settle, for example
# as the radio does not start and netifd tries again for ever. The AP must not stay
# without its cable for that: The guard drops the frames of the station from now on
# instead of those of the cable, and the ports go back in. A station that comes up
# all the same leads nowhere, and each pass sets it down. Not without its name, and
# not next to one that is associated.
turn() {
	[ -n "$last" ] || last=$(cat $N 2>/dev/null)
	case "$last" in ''|*[!A-Za-z0-9._\ -]*) return 1 ;; esac
	linked && return 1
	block $last || return 1
	over=$last guarded=
	echo "$over" > $K
	release
}
# clash MAC: A bridge of this AP has this address. A UniFi AP drops each frame from
# a wireless uplink whose sender is the station itself, so with one address for both
# this AP would stay offline (no DHCP, no controller) while its clients work.
clash() {
	for b in br-lan $(tagged); do
		a=
		read a 2>/dev/null < /sys/class/net/$b/address
		[ "$a" = "$1" ] && return 0
	done
	return 1
}
# spare MAC: It is an address that the station can have: Well-formed, no other
# interface or radio of this AP has it.
spare() {
	case "$1" in *[!0-9a-f:]*) return 1 ;; [0-9a-f][02468ace]:??:??:??:??:??) ;; *) return 1 ;; esac
	! grep -qsx "$1" /sys/class/net/*/address /sys/class/ieee80211/*/macaddress /sys/class/ieee80211/*/addresses
}
# address: OpenWrt gives the station the first free address of its radio. That is
# the radio's own one when no WLAN is on it, and on some boards the LAN has the
# same. The station then gets another one, of the kind that OpenWrt gives to further
# interfaces, with a number that no WLAN reaches. The file M keeps it for the next
# join. Looked at once per station: A Wi-Fi reload makes a new one. The LAN keeps
# its address, as the controller knows the AP by it.
checked=
nomac=0
address() {
	x=
	[ -n "$last" ] && read x 2>/dev/null < /sys/class/net/$last/ifindex
	[ -n "$x" ] && [ "$x" != "$checked" ] || return 0
	checked=$x
	read a 2>/dev/null < /sys/class/net/$last/address && clash "$a" || return 0
	if [ $nomac = 0 ] && [ -z "$(uci -q get wireless.$STA.macaddr)" ]; then
		x=16 p=${last%-sta*} m=
		# a radio that can change the last bits only
		read m 2>/dev/null < "/sys/class/ieee80211/${p%.*}/address_mask"
		case "$m" in 00:00:00:00:00:00) ;; 00:00:00:00:00:0[1-9a-f]) x=$((0x${m##*:} + 1)) ;; esac
		while [ $((x -= 1)) -gt 0 ]; do
			m=$(ucode /usr/share/hostap/wdev.uc "$p" get_macaddr id=$x num_global=1 2>/dev/null)
			spare "$m" || continue
			uci set wireless.$STA.macaddr="$m" && uci commit wireless || break
			echo "$m" > $M
			logger -t unifi-mesh "the wireless uplink had the MAC address of the LAN, with which a UniFi AP would drop what this AP itself sends: It gets $m"
			wifi reload
			return 0
		done
		uci -q revert wireless.$STA
	fi
	rm -f $M
	[ $nomac = 2 ] || logger -t unifi-mesh "the wireless uplink has the MAC address of the LAN, and it cannot be changed: Behind a UniFi AP the Wi-Fi clients work, but this AP itself may stay offline"
	nomac=2
}
# refused: The uplink did not come up. If the driver did not take the address that
# was asked for, the next join does without it.
refused() {
	m=$(uci -q get wireless.$STA.macaddr)
	[ -n "$m" ] || return 0
	a=
	[ -n "$last" ] && read a 2>/dev/null < /sys/class/net/$last/address
	[ "$a" = "$m" ] && return 0
	rm -f $M
	nomac=1
}
# prefer: Mesh Parent in the UniFi names up to two wanted parents (MESH_PREFER). The
# station joins any parent of the site, and is moved to a wanted one when it is
# heard: Soon after it has joined, from the scan of the join, and then after a
# scan every 20 min, until it is on the first one. So an AP is never offline for a
# parent that is gone. A move without the gateway behind it is undone. After each
# move the next one has to wait, for twice as long each time (20 min to 2.7 h), and
# for 20 min again after an hour on one parent. Run on each pass with an associated
# station. On Auto only a failed path can cause a move.
pref=
since=0  # passes on this parent
best=0   # it is the first one of the wanted
rest=0   # passes until the next move
LOOK=1200
span=$LOOK
back=    # the parent before the move, while the new one is on trial
trial=0
late=0   # passes that the first look has waited for a gateway
heard=0  # the list of parents is from the scan of a join
parent() { "$MESH_UOW" mesh-parent "$last" "$@" 2>/dev/null; }
# An associated station can lead nowhere. Without a cable check every five
# passes. With one the watcher already counts the outage in mute. Allow one
# move until the gateway answers again. Never remove the station to scan.
misses=0
retry=0
tried=0
path() {
	[ $retry -gt 0 ] && retry=$((retry - 1))
	if [ -n "$now" ]; then
		[ $mute -ge 25 ] || { misses=0; return; }
		[ $tried = 0 ] && [ $retry = 0 ] || return
		[ $misses = 0 ] && misses=5
	else
		[ $((since % 5)) = 0 ] || return
	fi
	route || return
	if pinggw || known; then
		misses=0 retry=0 tried=0
		return
	fi
	[ $tried = 0 ] && [ $retry = 0 ] || return
	misses=$((misses + 1))
	[ $misses -ge 6 ] || return
	if [ $misses = 6 ]; then
		if parent scan "$MESH_SSID"; then retry=5; else misses=0 retry=30; fi
		return
	fi
	misses=0 retry=$LOOK
	back=$(parent other "$MESH_SSID" $pref)
	if [ $? = 3 ]; then
		logger -t unifi-mesh "the gateway does not answer through the mesh parent, trying another"
		tried=1 trial=30 best=0 since=0 rest=$LOOK mute=0
	fi
}
prefer() {
	[ $rest -gt 0 ] && rest=$((rest - 1))
	if [ "$MESH_PREFER" != "$pref" ]; then
		[ $since = 0 ] || heard=0
		pref=$MESH_PREFER since=0 best=0 rest=0 span=$LOOK trial=0
	fi
	[ -n "$pref" ] || heard=0
	[ -n "$last" ] && helper && armed || return 0
	since=$((since + 1))
	[ $since = $((3 * LOOK)) ] && span=$LOOK
	if [ $trial -gt 0 ]; then
		trial=$((trial - 1))
		if reach || known; then
			trial=0 tried=0 retry=0
		elif [ $trial = 0 ]; then
			logger -t unifi-mesh "the gateway does not answer through the new mesh parent, going back"
			parent to "$back"
			best=0
		fi
		return 0
	fi
	# A move already on trial must still be able to go back.
	if paused; then misses=0; return 0; fi
	path
	[ $tried = 0 ] && [ $misses = 0 ] && [ $retry = 0 ] && [ -n "$pref" ] || return 0
	[ $best = 0 ] || return 0
	[ $((since % LOOK)) = 0 ] && [ $rest -lt 10 ] && parent scan
	[ $since = 3 ] || [ $((since % LOOK)) = 10 ] || return 0
	# A parent that was just lost is still in the list
	if [ $since = 3 ] && [ $heard = 0 ] && [ $rest = 0 ]; then
		parent scan
		return 0
	fi
	how=pick
	[ $rest -gt 0 ] && how=look
	# After a start of the AP the gateway is not known yet. Without one a move cannot
	# be tried out, so that gets some time.
	if ! route && [ $late -lt 40 ]; then
		late=$((late + 1)) since=2
		return 0
	fi
	ok=0
	route && { reach || known; } && ok=1
	back=$(parent $how "$MESH_SSID" $pref)
	case $? in
	0) best=1 ;;
	3)
		logger -t unifi-mesh "moving from the mesh parent $back to a wanted one"
		since=0 rest=$span span=$((span * 2))
		[ $span -gt $((8 * LOOK)) ] && span=$((8 * LOOK))
		[ $ok = 1 ] && trial=30
		;;
	esac
	return 0
}
# inside PORT...: One of these ports is in br-lan (another bridge is no loop)
inside() {
	b=" $(echo $(ls /sys/class/net/br-lan/brif 2>/dev/null)) "
	for p in $*; do
		case "$b" in *" $p "*) return 0 ;; esac
	done
	return 1
}
stas() { ubus call network.wireless status | jsonfilter -e "@.*.interfaces[@.section='$STA'].ifname"; }
# strays: Wi-Fi ports of the bridge that the status does not name
strays() {
	k=" $(echo $(ubus call network.wireless status | jsonfilter -e '@.*.interfaces[*].ifname')) "
	for i in $(ls /sys/class/net/br-lan/brif 2>/dev/null); do
		[ -e /sys/class/net/$i/phy80211 ] || continue
		case "$k" in *" $i "*) ;; *) echo "$i" ;; esac
	done
}
# joined: The interfaces of the wireless uplink that are associated. Strays are
# asked too, as the status may stop naming an interface before it is down.
joined() {
	for i in $(stas) $(strays); do
		case "$(iw dev "$i" link 2>/dev/null)" in Connected*) echo "$i" ;; esac
	done
}
linked() { [ -n "$(joined)" ]; }
# pending: The uplink's radio (any radio, if that is not known) is being set up
radio=
pending() {
	e='@.*.pending'
	[ -n "$radio" ] && e="@['$radio'].pending"
	case "$(ubus call network.wireless status | jsonfilter -e "$e")" in *true*) return 0 ;; esac
	return 1
}
# gone: The wireless uplink, out of the config already, is not up and will not
# come up. No status is no answer.
gone() {
	[ -n "$(ubus call network.wireless status)" ] || return 1
	! pending && [ -z "$(stas)" ] && ! linked
}
# keep: Until then the ports stay out, or in, after a turn
keep() {
	if [ -z "$over" ]; then hold; elif [ -n "$held" ]; then release; fi
}
# settled: Gone, twice in a row, a second apart. Asked once per second while
# ports are held without an uplink in the config.
quiet=0
waited=0
settled() {
	waited=$((waited + 1))
	if gone; then quiet=$((quiet + 1)); else quiet=0; fi
	if [ $quiet -ge 2 ]; then
		quiet=0 waited=0 last= radio= over=
		rm -f $N
		return 0
	fi
	if [ $((waited % 30)) = 0 ]; then
		if [ -z "$over" ] && turn; then
			logger -t unifi-mesh "the Wi-Fi does not settle after the wireless uplink was removed: The cable is in use again, and the uplink stays blocked until it does"
		elif [ $waited = 30 ]; then
			logger -t unifi-mesh "the wireless uplink is not down yet: The wired ports stay out of the bridge until it is"
		fi
	fi
	for i in $over; do [ -e /sys/class/net/$i ] && ip link set "$i" down; done
	# the reload may have been lost
	[ $((waited % 30)) = 0 ] && ! pending && wifi reload
	return 1
}
# drop WHY: The wireless uplink goes. Fails when it does not leave the config
# (a full flash). last is its last interface, for a status that says nothing.
# With no cable with link in the bridge it is the one path, so it goes on. Not
# when the watcher ends: Nothing would hold a port that a reload puts back.
last=
nodrop=0
ending=0
drop() {
	d=$(echo $(stas) $last $(joined) | tr " " "\n" | sort -u)
	for i in $d; do ip link set "$i" down; done
	last=$(echo $d)
	if uci -q delete wireless.$STA && uci commit wireless; then
		nodrop=0
		wifi reload
		logger -t unifi-mesh "$1: wireless uplink removed"
		return 0
	fi
	uci -q revert wireless.$STA
	[ -n "$held" ] || unguard
	[ $ending = 0 ] && [ -n "$held" ] && ! inside $(ports) && for i in $d; do ip link set "$i" up; done
	[ $nodrop = 0 ] && logger -t unifi-mesh "$1, but the wireless uplink could not be removed from the config (is the flash full?), trying again every minute"
	nodrop=1
	return 1
}
# leave WHY: drop, and not again for a minute when that fails. The ports go back
# in when the uplink is gone (see settled).
hush=0
leave() {
	[ $hush = 0 ] || return 1
	drop "$1" && return 0
	hush=60
	return 1
}
join() {
	canjoin || return
	[ -z "$(uci -q get wireless.$STA)" ] || return
	# no other AP uplinks to this one while it has a wireless uplink itself
	[ -x /etc/oxidair/mesh-down.sh ] && /etc/oxidair/mesh-down.sh off
	guard
	uci batch <<UCI
set wireless.$STA=wifi-iface
set wireless.$STA.uow_mesh='uplink'
set wireless.$STA.device='$MESH_RADIO'
set wireless.$STA.mode='sta'
set wireless.$STA.network='lan'
set wireless.$STA.ssid='$MESH_SSID'
set wireless.$STA.encryption='psk2+ccmp'
set wireless.$STA.key='$MESH_PSK'
set wireless.$STA.wds='1'
UCI
	m=
	[ $nomac = 0 ] && read m 2>/dev/null < $M
	[ -n "$m" ] && if spare "$m" && ! clash "$m"; then uci set wireless.$STA.macaddr="$m"; else rm -f $M; fi
	uci commit wireless; wifi reload
	since=0 heard=1 misses=0 retry=0 trial=0
	logger -t unifi-mesh "$1: joining the mesh as a wireless uplink"
}
# finish N: Nothing will hold a cable any more. An uplink next to a cable with
# link goes first, and the ports go back in once it is gone. If that takes
# longer than N s they stay out, and in the list. An uplink without such a
# cable stays, as the AP needs it.
finish() {
	ending=1
	wired && meshing && drop "stopped next to a cable"
	[ -n "$held" ] || [ -e $K ] || return 0
	if meshing; then
		wired && return 1
	else
		n=0
		until settled; do
			# a new watcher goes on from the list
			alive && return 0
			keep
			[ $n -ge $1 ] && return 1
			n=$((n + 1))
			sleep 1
		done
	fi
	release || { sleep 1; release; }
}
# alive: Another watcher runs
alive() {
	w=
	read w 2>/dev/null < $R/mesh.pid
	[ -n "$w" ] && [ "$w" != $$ ] && grep -q mesh.sh /proc/$w/cmdline 2>/dev/null
}
MESH_UOW=
[ -s "$C" ] && . "$C"
# "mesh.sh release" (the init script when the service has stopped, the daemon
# when meshing is off): Puts back what a watcher that was killed, or that could
# not wait, has left out of the bridge.
if [ "$1" = release ]; then
	n=0
	while alive; do
		[ $n -ge 20 ] && exit 0
		n=$((n + 1))
		sleep 1
	done
	[ -s $H ] && held=$(echo $(cat $H))
	[ -s $K ] && over=$(cat $K)
	[ -n "$held" ] || [ -e $K ] || exit 0
	finish 60
	exit 0
fi
echo $$ > $R/mesh.pid
# What a watcher that was killed left out of the bridge. It stays out for now:
# A wireless uplink may still be there. The loop below decides.
[ -s $H ] && held=$(echo $(cat $H))
[ -s $K ] && over=$(cat $K)
# Stopped (service stop, meshing switched off in the config, a new mesh.sh).
# procd waits 15 s before it kills.
trap 'finish 9; exit 0' TERM INT
# A watcher that could not remove the uplink has left the station down. With
# the ports out it may go on at once.
if [ -n "$held" ] && meshing && hold && ! inside $(ports); then
	for i in $(stas); do ip link set "$i" up; done
fi
lost=0
down=0
wait=60
dead=0   # looks, on a cable, at a gateway that did not answer
gwait=6  # looks without an answer before the wireless uplink is tried (about 7 s each)
told=0
said=0   # the log has said that the cable stays out
tick=0   # passes since the last look (on a cable) or question (meshing next to a cable)
seen=    # the cables with link at the last pass
fresh=0  # passes left of the close watch on a cable that has just got link
mute=0   # s without an answer of the gateway through the wireless uplink, next to a cable
# the mesh is no way around a silent gateway here: Try less often
backoff() { gwait=$((gwait * 2)); [ $gwait -gt 120 ] && gwait=120; }
# nojoin: The ports could not be held
nojoin() {
	release
	[ $told = 0 ] && logger -t unifi-mesh "a wired port could not be taken out of the bridge, so no wireless uplink is added"
	told=1
}
while :; do
	if [ -e $R/mesh.recheck ]; then
		rm -f $R/mesh.recheck
		[ -e $K ] && [ -n "$over$guarded" ] && { block $over $guarded || : >$R/mesh.recheck; }
	fi
	if [ -n "$(uci -q get wireless.$STA)" ] && ! meshing; then
		sleep 5
		continue
	fi
	[ $hush -gt 0 ] && hush=$((hush - 1))
	if meshing; then
		i=$(stas)
		if [ -n "$i" ] && [ "$last" != "$(echo $i)" ]; then
			last=$(echo $i)
			echo "$last" > $N
		fi
		radio=$(uci -q get wireless.$STA.device)
		hold
		[ $? = 1 ] && leave "a wired port could not be taken out of the bridge"
		carry
		address
		# An uplink that could not be removed comes up again with each Wi-Fi
		# reload. This does not wait for the next try to remove it.
		[ $nodrop = 1 ] && inside $(ports) && for i in $last; do ip link set "$i" down; done
	elif [ -n "$held" ] || [ -e $K ]; then
		if ! settled; then
			keep
			sleep 1
			continue
		fi
		release
	fi
	# no config (-mesh-uplink off): no wireless uplink. Meshing off in the
	# UniFi keeps the config and only disarms (see armed).
	if [ ! -s "$C" ]; then
		lost=0 down=0 wait=60 dead=0 gwait=6
		meshing && leave "meshing off"
		[ -n "$held" ] || [ -e $K ] || [ $nodrop = 1 ] || sleep 4
		sleep 1
		continue
	fi
	MESH_PREFER=
	MESH_UOW=
	. "$C"   # MESH_SSID MESH_PSK MESH_RADIO MESH_PREFER MESH_UOW (written by the daemon; re-read each loop)
	now=$(ports)
	for p in $now; do
		case " $seen " in *" $p "*) ;; *) fresh=40 said=0 ;; esac
	done
	seen=$(echo $now)
	if [ -n "$now" ] && ! meshing; then
		# on a cable: look at the gateway every 5 s
		lost=0 down=0
		tick=$((tick + 1))
		if ! canjoin; then
			# nothing to add, so no look and no port held for it
			dead=0 wait=60 gwait=6 tick=0
		elif [ $tick -ge 5 ]; then
			tick=0
			# A ping can only leave by the cable here, and it is cheap. The
			# daemon's binary is started when there is no answer. A gateway
			# that answers only that is asked every 30 s.
			if reach; then
				dead=0 wait=60 gwait=6 told=0 tried=0
			elif wire && [ $W != 2 ]; then
				dead=0 wait=60 gwait=6 told=0 tick=-25 tried=0
			else
				dead=$((dead + 1))
			fi
			if [ $dead -ge $gwait ]; then
				dead=0
				if [ $W = 2 ]; then
					[ $told = 0 ] && logger -t unifi-mesh "a cable has link and the gateway does not answer, but no wireless uplink is added, as nothing can tell whether both lead to one network (the daemon is not on this AP, its probe failed, or the bridge filters VLANs)"
					told=1
				# The cable may lead to the same network as the mesh (gateway
				# down, switch up).
				elif hold; then
					# A look: 5 passes, 1 s for the ping, 1 s for the ARP answer
					join "a cable has link but the gateway has not answered $gwait times in a row (about $((gwait * 7)) s)"
					fresh=40 said=0 mute=0
				else
					nojoin
				fi
			fi
		fi
	else
		asked=0
		if [ -n "$now" ]; then
			# meshing, and a held cable has link: Is the cable the uplink?
			tick=$((tick + 1))
			if [ $fresh -gt 0 ] || [ $tick -ge 10 ]; then
				# A switch port may forward only some seconds after it has link
				# (spanning tree: up to 30 s). So a new cable is asked on each
				# of 40 passes (2 s each while nothing answers).
				[ $fresh -gt 0 ] && fresh=$((fresh - 1))
				tick=0
				if wire; then
					lost=0 down=0 wait=60 dead=0
					leave "$(why)" && [ $W != 0 ] && backoff
					sleep 1
					continue
				fi
				asked=1
			fi
		else
			tick=0 dead=0 fresh=0 mute=0
			lost=$((lost + 1))
			# Disarmed, an uplink stays until a cable comes back, also one that
			# is not associated: Nothing would add it again. (down is counted up below.)
			canjoin || lost=0 down=-1 wait=60
			if [ $lost -ge 20 ] && ! meshing; then
				lost=0
				if hold; then join "no wired uplink for 20 s"; else nojoin; fi
			fi
		fi
		# The uplink is configured but does not associate. Seen on mwl8k after a
		# boot with the uplink already in the config: the radio's first setup has
		# the AP waiting for the uplink, the uplink's scans return nothing, and
		# setting the radio up again does not help. Removing the uplink lets the
		# AP start alone; the join above then adds it back to a running radio.
		# With no parent in range this would restart the radio, and its AP,
		# every 80 s for as long as it lasts. So each failed try doubles the
		# wait, up to 10 minutes; an uplink that associates, a cable that is
		# the uplink or meshing switched off start it at 60 s again.
		# With a cable that has link the wait stays at 60 s, as the cable is
		# out of the bridge for that long. There the time between two tries
		# doubles.
		if meshing && ! linked; then
			[ $since = 0 ] || heard=0
			since=0 best=0 misses=0 # it may be another parent next
			down=$((down + 1 + asked))
			limit=$wait
			[ -n "$now" ] && limit=60
			if [ $down -ge $limit ]; then
				refused
				leave "not associated for $down s"
				down=0 lost=0
				if [ -n "$now" ]; then
					backoff
					dead=0 tick=0
				else
					wait=$((wait * 2))
					[ $wait -gt 600 ] && wait=600
				fi
			fi
		else
			down=0
			if meshing; then
				wait=60
				prefer
				if [ $asked = 1 ]; then
					if [ $said = 0 ] && [ $bad = 0 ]; then
						said=1
						logger -t unifi-mesh "the gateway does not answer through the cable: The cable stays out of the bridge while the wireless uplink is up"
					fi
					# The cables are held, so a ping can only leave by the
					# wireless uplink. An uplink that does not lead to the
					# gateway either is no better than the cable.
					hold
					[ $? = 1 ] && leave "a wired port could not be taken out of the bridge"
					if reach || known; then
						mute=0 tried=0 retry=0 misses=0
						# it lasts: The next silent gateway is a new one
						[ $fresh = 0 ] && gwait=6
					else
						mute=$((mute + 2))
					fi
				fi
				if [ -n "$now" ]; then
					mute=$((mute + 1))
				else
					gwait=6
				fi
				if [ $mute -ge 60 ]; then
					leave "the gateway does not answer through the wireless uplink either" && backoff
					mute=0 dead=0 tick=0
				fi
			fi
		fi
	fi
	sleep 1
done
"###,
);

// Puts back what a watcher that no longer runs has left out of the bridge. A
// running one does that itself, and "mesh.sh release" leaves it alone. An older
// mesh.sh does not know the word and would start to watch.
const MESH_RELEASE: &str = r###"[ -s /var/run/oxidair/mesh.held -o -e /var/run/oxidair/mesh.guard ] && grep -q '= release ]' /etc/oxidair/mesh.sh 2>/dev/null && { /etc/oxidair/mesh.sh release </dev/null >/dev/null 2>&1 & }"###;

// For the AP's own switch (mesh_uplink off). With it off the init script starts
// no watcher, so a saved uplink would stay beside a cable with nothing to drop
// it. Take the uplink out, with the config (it holds the passphrase) and the
// marker, and put back the ports that a watcher has left out of the bridge.
fn remove_mesh_script() -> String {
    [
        MESH_UPLINK_OWNED,
        r###"meshing && { uci delete wireless.unifi_mesh; uci commit wireless; wifi reload; }
rm -f /etc/oxidair/mesh.conf /etc/oxidair/mesh.disabled /etc/oxidair/mesh.mac
"###,
        MESH_RELEASE,
        "\ntrue",
    ]
    .concat()
}

// Install by rename. A running watcher keeps reading its old inode (after an
// upgrade procd has started it before this sync), and a watcher from before the
// marker knows only mesh.conf: It would still join with mesh disabled. So when
// the script changed, the running watcher is ended and procd starts the new
// file 1 s later (respawn in the init script). Never unlink mesh.conf to
// disarm: A watcher takes a missing config as an instruction to drop.
fn sync_mesh_script(enabled: bool) -> String {
    let (begin, end) = if enabled {
        (
            r###"set -e
mkdir -p /etc/oxidair
umask 077
cat > /etc/oxidair/mesh.conf.new
if cmp -s /etc/oxidair/mesh.conf.new /etc/oxidair/mesh.conf; then
	rm -f /etc/oxidair/mesh.conf.new
else
	fsync /etc/oxidair/mesh.conf.new 2>/dev/null || sync
	mv /etc/oxidair/mesh.conf.new /etc/oxidair/mesh.conf
fi
rm -f /etc/oxidair/mesh.disabled
"###,
            r###"
# procd starts the "mesh" instance only if mesh.sh exists at service start:
# on the first sync, reload so it starts (unchanged instances keep running)
if [ -z "$restarted" ] && [ "$(ubus call service list '{"name":"oxidair"}' | jsonfilter -e '@[*].instances.mesh.running')" != true ]; then
	/etc/init.d/oxidair reload
fi
echo ok"###,
        )
    } else {
        (
            r###"set -e
[ -f /etc/oxidair/mesh.sh ] || exit 0
umask 077
[ -e /etc/oxidair/mesh.disabled ] || touch /etc/oxidair/mesh.disabled
"###,
            "",
        )
    };
    [begin,r###"
cat > /etc/oxidair/mesh.sh.new <<'SCRIPT'
"###,MESH_SCRIPT,r###"SCRIPT
chmod 755 /etc/oxidair/mesh.sh.new
restarted=
if cmp -s /etc/oxidair/mesh.sh.new /etc/oxidair/mesh.sh; then
	rm -f /etc/oxidair/mesh.sh.new
else
	fsync /etc/oxidair/mesh.sh.new 2>/dev/null || sync
	mv /etc/oxidair/mesh.sh.new /etc/oxidair/mesh.sh
	pid=$(ubus call service list '{"name":"oxidair"}' 2>/dev/null | jsonfilter -e '@[*].instances.mesh.pid' 2>/dev/null) || pid=
	case "$pid" in ''|*[!0-9]*) ;; *) kill "$pid" 2>/dev/null && restarted=1 || true ;; esac
fi
"###,end].concat()
}

fn mesh_safe(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@+=:,/~!#%^*()[]{}-".contains(&b))
}

impl Client {
    /// Measure uptime on the AP even over SSH. A second pause cannot extend
    /// the first and the watcher gets at least ten minutes to recover.
    pub fn pause_mesh(&self, seconds: i64) -> Result<()> {
        if !(1..=600).contains(&seconds) {
            bail!("invalid mesh pause");
        }
        self.run(&format!(
            r###"set -e
R=/var/run/oxidair
[ -d "$R" ] && [ -s /etc/oxidair/mesh.conf ] && [ ! -e /etc/oxidair/mesh.disabled ] || exit 0
umask 077
read -r uptime idle < /proc/uptime
now=${{uptime%%.*}}
if [ -s "$R/mesh.halt" ] && read -r deadline < "$R/mesh.halt"; then
	[ "$((now - 600))" -ge "$deadline" ] || exit 0
fi
echo $((now + {seconds})) > "$R/mesh.halt.new"
mv "$R/mesh.halt.new" "$R/mesh.halt""###
        ))?;
        Ok(())
    }

    /// Only for the local mesh_uplink switch. Controller policy goes through sync_mesh.
    pub fn remove_mesh(&self) -> Result<()> {
        self.run(&remove_mesh_script())?;
        Ok(())
    }

    /// Change future joins only. Never change a station or reload Wi-Fi
    /// outside the rollback of an apply. The PSK travels on stdin to a root-only
    /// file.
    pub fn sync_mesh(
        &self,
        enabled: bool,
        ssid: &str,
        psk: &str,
        radio: &str,
        prefer: &[String],
        helper: &str,
    ) -> Result<()> {
        if !enabled {
            self.run(&sync_mesh_script(false))?;
            return Ok(());
        }
        if !mesh_safe(ssid) || !mesh_safe(psk) {
            bail!("mesh ssid/psk with characters this AP will not put in a config");
        }
        if !crate::schedule::section_ok(radio) {
            bail!("bad radio {}", quote(radio));
        }
        // With no usable local helper the watcher keeps the cable only.
        let helper = if mesh_safe(helper) { helper } else { "" };
        let prefer = mesh_serials(&prefer.iter().map(String::as_str).collect::<Vec<_>>()).join(" ");
        let conf = format!(
            "MESH_SSID='{ssid}'\nMESH_PSK='{psk}'\nMESH_RADIO='{radio}'\n\
             MESH_PREFER='{prefer}'\nMESH_UOW='{helper}'\n"
        );
        if let Err(f) =
            self.run_stdin(&format!("sh -c {}", sh_quote(&sync_mesh_script(true))), conf.as_bytes())
        {
            bail!("mesh: {f} ({})", String::from_utf8_lossy(&f.out).trim());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "mesh_run_tests.rs"]
pub(crate) mod run;

#[cfg(all(test, target_os = "linux"))]
#[path = "mesh_net_tests.rs"]
mod mesh_net_tests;
