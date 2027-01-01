#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Runs in throwaway containers of openwrt/rootfs (tools/package_test.sh starts
# them), never on a router: An OpenWrt update deletes the package and keeps the
# files that sysupgrade lists. The guest WLANs have to go off before the Wi-Fi
# starts, and everything else stays.
#   update_test.sh before <package>   on the old OpenWrt, writes /kept/kept.tgz
#   update_test.sh after <package>    on the new one, in a container of its own
[ -d /kept ] && [ -d /deps ] || { echo "only in a container of tools/package_test.sh" >&2; exit 2; }
set -eu
. /etc/openwrt_release
mkdir -p /var/lock /var/run /tmp/.uci /run-log; ubusd >/dev/null 2>&1 & sleep 1
what=$1 new=$2
step() { echo "--- $*"; }
fail() { echo "FAIL $*"; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', want '$3'"; }
if command -v apk >/dev/null; then
	add() { apk add --allow-untrusted --no-network "$@" 2>&1 | grep -v '^WARNING: opening'; }
	del() { apk del oxidair 2>&1; }
else
	add() { opkg install "$@" 2>&1; }
	del() { opkg remove oxidair 2>&1; }
fi
own=/etc/init.d/oxidair-guests link=/etc/rc.d/S19oxidair-guests
# logger and wifi only note that they were called
printf '#!/bin/sh\necho "$*" >> /run-log/log\n' > /run-log/logger; cp /run-log/logger /usr/bin/logger.new; chmod 755 /usr/bin/logger.new; mv /usr/bin/logger.new /usr/bin/logger
printf '#!/bin/sh\necho "$*" >> /run-log/wifi\n' > /sbin/wifi; chmod 755 /sbin/wifi
off() { for i in 1 2 3 4 5; do uci -q get wireless.unifi_radio0_$i.disabled || echo on; done | tr '\n' ' '; uci -q get wireless.@wifi-iface[5].disabled || echo on; }
# as rcS does, in its order, up to the network
early() { : > /run-log/log; for s in /etc/rc.d/S1[3-9]*; do case "$s" in *oxidair*) [ -e "$s" ] || fail "dead link $s"; "$s" boot || true ;; esac; done; }
packages() { add /deps/hostapd-utils* /deps/kmod-veth* /deps/kmod-nft-bridge* /deps/iw[-_][0-9]* >/dev/null; }

if [ "$what" = before ]; then
	step "the package on the old OpenWrt"
	packages; add "$new" >/dev/null
	[ -x $own ] && [ -e $link ] || fail "nothing that stays behind"
	cmp $own /usr/lib/oxidair/guests-off.sh || fail "another copy"
	uci set oxidair.main.enabled=1; uci set oxidair.main.model=U6IW; uci commit oxidair
	cat > /etc/config/wireless <<'W'
config wifi-device 'radio0'
	option type 'mac80211'
	option disabled '0'
config wifi-iface 'unifi_radio0_1'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Home'
config wifi-iface 'unifi_radio0_2'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Hotel = "Guests" $(touch /run-log/ran) `touch /run-log/ran`'
config wifi-iface 'unifi_radio0_3'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Guests at night'
	option disabled '1'
config wifi-iface 'unifi_radio0_4'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Guests at'
config wifi-iface 'unifi_radio0_5'
	option device 'radio0'
	option mode 'sta'
	option ssid '-e Guests before'
config wifi-iface
	option device 'radio0'
	option mode 'ap'
	option ssid '-e Guests before'
W
	# the settings that came last, of a change that nobody has confirmed, and the ones before
	s=/etc/oxidair/state; echo sample > $s/state.json
	cat > $s/system_cfg.txt <<'S'
aaa.1.ssid=Home
aaa.1.is_guest=false
aaa.2.ssid=Hotel = "Guests" $(touch /run-log/ran) `touch /run-log/ran`
aaa.2.is_guest=true
aaa.3.ssid=Guests at night
aaa.3.is_guest=true
S
	printf 'aaa.7.ssid=-e Guests before\naaa.7.is_guest=true\naaa.8.ssid=Home\n' > $s/system_cfg.confirmed
	echo x > /etc/oxidair/pending-0123456789abcdef
	printf 'unifi_radio0_1 off - 0 0\nunifi_radio0_2 off - 0 0\nunifi_radio0_2 off mon 0800 1200\nunifi_radio0_3 on - 0 0\n' > /etc/oxidair/schedule.conf
	cp /etc/config/wireless /run-log/wireless

	step "nothing happens while there is a program"
	quiet() { early; cmp /etc/config/wireless /run-log/wireless || fail "WLANs changed: $1"; ! grep -i 'guest wi-fi is off' /run-log/log || fail "log: $1"; }
	quiet start
	/etc/init.d/oxidair disable; quiet "service disabled"; /etc/init.d/oxidair enable
	uci set oxidair.main.enabled=0; uci commit oxidair; quiet "switched off in its settings"; uci set oxidair.main.enabled=1; uci commit oxidair
	# an update of the package was cut off: Only the program counts
	mv /usr/lib/oxidair /run-log/lib; mv /etc/init.d/oxidair /run-log/init
	$link boot; cmp /etc/config/wireless /run-log/wireless || fail "WLANs changed: half an update"
	mv /run-log/lib /usr/lib/oxidair; mv /run-log/init /etc/init.d/oxidair
	# the way to unifi-openwrt and back: The other program is there
	mv /usr/bin/oxidair /usr/bin/uow; $link boot; cmp /etc/config/wireless /run-log/wireless || fail "WLANs changed: unifi-openwrt"
	mv /usr/bin/uow /usr/bin/oxidair
	step "a program without content, or that cannot be started, is none"
	cp -p /usr/bin/oxidair /run-log/program
	for how in empty mode; do
		[ $how = mode ] || : > /usr/bin/oxidair; [ $how = empty ] || chmod 644 /usr/bin/oxidair
		$link boot; is "WLANs, $how" "$(off)" "on 1 1 on on 1"
		cp /run-log/wireless /etc/config/wireless; cp -p /run-log/program /usr/bin/oxidair
		printf 'unifi_radio0_1 off - 0 0\nunifi_radio0_2 off - 0 0\nunifi_radio0_2 off mon 0800 1200\nunifi_radio0_3 on - 0 0\n' > /etc/oxidair/schedule.conf
	done
	sysupgrade -l | sort > /run-log/list
	for f in $own $link /etc/config/oxidair /etc/config/wireless /etc/oxidair/state/state.json; do grep -qx "$f" /run-log/list || fail "sysupgrade does not keep $f"; done
	# Docker has /etc/hosts in use
	grep -vx /etc/hosts /run-log/list | sed 's,^/,,' > /run-log/tar; tar -cz -C / -T /run-log/tar -f /kept/kept.tgz
	echo "PASS before $DISTRIB_RELEASE"
	exit 0
fi

step "an update without the settings (sysupgrade -n) has nothing to do"
[ ! -e $own ] && [ ! -L $link ] || fail "not a clean OpenWrt"
packages
step "the kept settings on a new OpenWrt"
tar -xz -C / -f /kept/kept.tgz
[ ! -e /usr/bin/oxidair ] && [ ! -e /usr/lib/oxidair ] && [ ! -e /etc/init.d/oxidair ] || fail "the program is there"
mkdir -p /etc/oxidair
# a mesh uplink, a parent for others, and a station of the user's own
for s in mesh:sta:uplink meshdown:ap:downlink own:sta:; do
	n=unifi_${s%%:*}; uci set wireless.$n=wifi-iface; uci set wireless.$n.device=radio0; m=${s#*:}; uci set wireless.$n.mode=${m%:*}
	[ -z "${m#*:}" ] || uci set wireless.$n.uow_mesh=${m#*:}
done; uci commit wireless
early
is "WLANs" "$(off)" "on 1 1 on on 1"; [ ! -e /run-log/ran ] || fail "an SSID was run as a command"
is "mesh" "$(uci -q get wireless.unifi_mesh) $(uci -q get wireless.unifi_meshdown) $(uci -q get wireless.unifi_own)" "  wifi-iface"
is "timetable" "$(cat /etc/oxidair/schedule.conf)" "unifi_radio0_1 off - 0 0"
is "log" "$(grep -c 'guest Wi-Fi is off' /run-log/log) $(grep -c 'meshing is off' /run-log/log)" "1 1"; sed 's/^/   /' /run-log/log
[ ! -e /run-log/wifi ] || fail "a Wi-Fi reload before the Wi-Fi starts"
is "changes that wait" "$(uci changes)" ""
step "the next start"
cp /etc/config/wireless /run-log/wireless; early; cmp /etc/config/wireless /run-log/wireless || fail "changed again"
is "log" "$(grep -c 'guest Wi-Fi is off' /run-log/log) $(grep -c 'meshing is off' /run-log/log || true)" "1 0"
step "a second update keeps the guests off"
sysupgrade -l | grep -qx /etc/config/wireless || fail "wireless is not kept"
step "no guest WLAN, nothing to say"
mkdir /run-log/s; mv /etc/oxidair/state/system_cfg.* /run-log/s/; early; is log "$(cat /run-log/log)" ""; mv /run-log/s/* /etc/oxidair/state/

step "Oxidair again, over the file that stayed"
echo "# older" >> $own
add "$new" | sed 's/^/   /' | grep -v 'wpad\|hostapd' | tail -3
cmp $own /usr/lib/oxidair/guests-off.sh || fail "the old copy is left"
is "files" "$(ls /etc/init.d /etc/rc.d | grep oxidair | sort | tr '\n' ' ')" "K10oxidair S19oxidair-early S19oxidair-guests S99oxidair oxidair oxidair-early oxidair-guests "
is settings "$(uci get oxidair.main.model)" U6IW; is state "$(cat /etc/oxidair/state/state.json)" sample
# what the daemon does then
for i in 2 3; do uci set wireless.unifi_radio0_$i.disabled=0; done; uci commit wireless; cp /etc/config/wireless /run-log/wireless
early; cmp /etc/config/wireless /run-log/wireless || fail "WLANs changed with the program back"
step "and removed"
del | grep guest | sed 's/^/   /'
is "WLANs" "$(off)" "on 1 1 on on 1"
is "files" "$(ls /etc/init.d /etc/rc.d | grep oxidair | tr '\n' ' ')" ""
[ -z "$(find /etc -name '*oxidair-guests*')" ] || fail "left: $(find /etc -name '*oxidair-guests*')"
echo "PASS after $DISTRIB_RELEASE"
