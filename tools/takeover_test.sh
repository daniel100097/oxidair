#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Runs in a throwaway container of openwrt/rootfs (tools/package_test.sh starts
# it), never on a router: Take it from unifi-openwrt to Oxidair and back.
# Then upgrade Oxidair and remove it.
#   takeover_test.sh <file in /released> <new package> <a newer one>
[ -d /released ] && [ -d /deps ] || { echo "only in a container of tools/package_test.sh" >&2; exit 2; }
set -eu
. /etc/openwrt_release
mkdir -p /var/lock /var/run /tmp/.uci; ubusd >/dev/null 2>&1 & sleep 1
if command -v apk >/dev/null; then
	add() { apk add --allow-untrusted --no-network "$@" 2>&1 | grep -v '^WARNING: opening'; }
	to_new() { add "$new" '!unifi-openwrt'; }; to_old() { add "$old" '!oxidair'; }
else
	add() { opkg install "$@" 2>&1; }
	to_new() { add "$new"; }; to_old() { opkg remove oxidair; add "$old"; }
fi
old=/released/$1 new=$2 next=$3
step() { echo "--- $*"; }
fail() { echo "FAIL $*"; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', want '$3'"; }
mode() { ls -ldn "$1" | awk '{print $3":"$4":"$1}'; }
mkdir -p /run-log
step "old package"; add /deps/hostapd-utils* /deps/kmod-veth* /deps/kmod-nft-bridge* /deps/iw[-_][0-9]* >/dev/null
add "$old" >/dev/null
mkdir /run-log/by-hand && cp -p /usr/bin/uow /etc/init.d/unifi-openwrt /etc/init.d/unifi-openwrt-early /run-log/by-hand/
uci set unifi-openwrt.main.inform_url=http://192.0.2.1:8080/inform; uci set unifi-openwrt.main.enabled=1; uci set unifi-openwrt.main.model=U6IW; uci commit unifi-openwrt
s=/etc/unifi-openwrt/state; echo sample > $s/state.json; chmod 600 $s/state.json
echo "MESH_UOW='/usr/bin/uow'" > /etc/unifi-openwrt/mesh.conf
printf '#!/bin/sh\nUOW=/usr/bin/uow\n[ "$1" = release ] || sleep 300\n' > /etc/unifi-openwrt/mesh.sh; chmod 755 /etc/unifi-openwrt/mesh.sh
mkdir -p /var/run/unifi-openwrt; echo lan1 > /var/run/unifi-openwrt/mesh.held
cfg=$(uci export unifi-openwrt | sed 1d)
# An old daemon and an old watcher that take a moment to end
/etc/unifi-openwrt/mesh.sh & watcher=$!
(sleep 3; kill $watcher) &
# Two timers of 0.6.1: one of a change that was confirmed, one that still waits
touch /etc/config/wireless; cp /etc/config/wireless /run-log/before-change; echo "# the change" >> /etc/config/wireless
for id in 20270101-000001 20270101-000002; do
	printf '#!/bin/sh\nsleep 300\nif [ -f /var/run/unifi-openwrt/ok-%s ]; then\nexit 0\nfi\necho %s >> /run-log/timers\ncp /run-log/before-change /etc/config/wireless\n' $id $id > /var/run/unifi-openwrt/rollback-$id.sh
	sh /var/run/unifi-openwrt/rollback-$id.sh &
done
touch /var/run/unifi-openwrt/ok-20270101-000001
step "to Oxidair"; start=$(date +%s); to_new | sed 's/^/   /'; echo "   took $(($(date +%s)-start)) s"
kill -0 $watcher 2>/dev/null && ps | grep -v 'grep' | grep "$watcher.*mesh.sh" && fail "the old watcher still runs"
[ ! -e /usr/bin/uow ] && [ ! -e /etc/init.d/unifi-openwrt ] || fail "old files are left"
is "timers that ran" "$(cat /run-log/timers)" 20270101-000002; cmp /etc/config/wireless /run-log/before-change || fail "the change of 0.6.1 is still there"
is "timers left" "$(pgrep -fa 'rollback-20270101' | cut -d' ' -f2- | tr '\n' ';')" 'sh /var/run/unifi-openwrt/rollback-20270101-000001.sh;'
[ -z "$(ls /etc/rc.d | grep unifi)" ] || fail "old links in rc.d"
is settings "$(uci export oxidair | sed 1d)" "$cfg"
[ ! -e /etc/config/unifi-openwrt ] || fail "two configs"
is state "$(cat /etc/oxidair/state/state.json)" sample; is mode "$(mode /etc/oxidair/state/state.json)" "0:0:-rw-------"
is "old path" "$(cat /etc/unifi-openwrt/state/state.json)" sample
is run "$(cat /var/run/oxidair/mesh.held)" lan1
is conf "$(cat /etc/oxidair/mesh.conf)" "MESH_UOW='/usr/bin/oxidair'"; grep -qx 'UOW=/usr/bin/oxidair' /etc/oxidair/mesh.sh || fail "mesh.sh"
[ -L /etc/rc.d/S99oxidair ] && [ -L /etc/rc.d/S19oxidair-early ] || fail "not enabled at boot"
kept() { find $(cat /lib/upgrade/keep.d/$1) \( -type f -o -type l \) 2>/dev/null | sort; }
is "kept before the boot" "$(kept oxidair | tr '\n' ' ')" "/etc/init.d/oxidair-guests /etc/oxidair /etc/rc.d/S19oxidair-guests /etc/unifi-openwrt/mesh.conf /etc/unifi-openwrt/mesh.sh /etc/unifi-openwrt/state/state.json "
step "the package again"; to_new | sed 's/^/   /' | tail -3; /usr/lib/oxidair/takeover.sh run && fail "taken over twice"; is settings "$(uci export oxidair | sed 1d)" "$cfg"
step "boot, cut off after each step"
early() { /etc/init.d/oxidair-early boot 2>/dev/null || true; }
cp -a /etc /run-log/etc
for cut in rm mv link none; do
	find /etc -maxdepth 1 \( -name 'oxidair*' -o -name 'unifi-openwrt*' \) -exec rm -rf {} +
	cp -a /run-log/etc/oxidair /run-log/etc/unifi-openwrt /etc/
	case $cut in
	rm) ln -s oxidair /etc/unifi-openwrt.link; rm /etc/oxidair ;;
	mv) ln -s oxidair /etc/unifi-openwrt.link; rm /etc/oxidair; mv /etc/unifi-openwrt /etc/oxidair ;;
	link) ln -s oxidair /etc/unifi-openwrt.link ;;
	esac
	early
	[ -d /etc/oxidair ] && [ ! -L /etc/oxidair ] && [ -L /etc/unifi-openwrt ] && [ ! -e /etc/unifi-openwrt.link ] && [ ! -L /etc/unifi-openwrt.link ] || { ls -la /etc | grep -E 'oxid|unifi'; fail "directories after $cut"; }
	is "state after $cut" "$(cat /etc/oxidair/state/state.json /etc/unifi-openwrt/state/state.json | tr '\n' ' ')" "sample sample "
done
is "kept after the boot" "$(kept oxidair | tr '\n' ' ')" "/etc/init.d/oxidair-guests /etc/oxidair/mesh.conf /etc/oxidair/mesh.sh /etc/oxidair/state/state.json /etc/rc.d/S19oxidair-guests /etc/unifi-openwrt "
step "boot with a restored backup of unifi-openwrt"
find /etc -maxdepth 1 \( -name 'oxidair*' -o -name 'unifi-openwrt*' \) -exec rm -rf {} +
mkdir -p /etc/oxidair/state /etc/unifi-openwrt/state; echo restored > /etc/unifi-openwrt/state/state.json
printf "config unifi 'main'\n\toption enabled '0'\n" > /etc/config/oxidair; echo "$cfg" > /etc/config/unifi-openwrt
early
is settings "$(uci export oxidair | sed 1d)" "$cfg"; is state "$(cat /etc/oxidair/state/state.json)" restored
echo sample > /etc/oxidair/state/state.json; echo "MESH_UOW='/usr/bin/oxidair'" > /etc/oxidair/mesh.conf
# as after a boot with Oxidair: one runtime directory, with its name
mv /var/run/oxidair /run-log/link; mv /var/run/unifi-openwrt /var/run/oxidair
step "back"; uci set oxidair.main.model=U7PRO; uci commit oxidair; cfg=$(uci export oxidair | sed 1d)
to_old | sed 's/^/   /'
is "settings back" "$(uci export unifi-openwrt | sed 1d)" "$cfg"; [ ! -e /usr/bin/oxidair ] || fail "the program is left"
none_left() { [ -z "$(ls /etc/init.d /etc/rc.d | grep oxidair)" ] || fail "left: $(ls /etc/init.d /etc/rc.d | grep oxidair | tr '\n' ' ')"; }
none_left
is "state back" "$(cat /etc/unifi-openwrt/state/state.json)" sample; is conf "$(cat /etc/unifi-openwrt/mesh.conf)" "MESH_UOW='/usr/bin/uow'"
is run "$(cat /var/run/unifi-openwrt/mesh.held)" lan1
step "and to Oxidair again, next to a watcher that does not end"
printf '#!/bin/sh\ntrap "" TERM\nwhile :; do sleep 1; done\n' > /etc/unifi-openwrt/mesh-down.sh; chmod 755 /etc/unifi-openwrt/mesh-down.sh; /etc/unifi-openwrt/mesh-down.sh &
echo lan2 > /var/run/unifi-openwrt/mesh.held; uci set unifi-openwrt.main.model=U7PG2; uci commit unifi-openwrt; to_new >/dev/null
is model "$(uci get oxidair.main.model)" U7PG2; is state "$(cat /etc/oxidair/state/state.json)" sample
is run "$(cat /var/run/oxidair/mesh.held)" lan2
is "watchers left" "$(pgrep -f '^/bin/sh /etc/.*/mesh' | wc -l)" 0
step "unifi-openwrt installed by hand (install.sh)"
if command -v apk >/dev/null; then apk del oxidair >/dev/null 2>&1; else opkg remove oxidair >/dev/null 2>&1; fi
is settings "$(uci get unifi-openwrt.main.model)" U7PG2
# two of them: that of the version that ran last counts
mv /var/run/unifi-openwrt /run-log/link2; mkdir /var/run/unifi-openwrt; echo lan3 > /var/run/unifi-openwrt/mesh.held
cp -p /run-log/by-hand/uow /usr/bin/; cp -p /run-log/by-hand/unifi-openwrt* /etc/init.d/
/etc/init.d/unifi-openwrt-early enable; /etc/init.d/unifi-openwrt enable
to_new >/dev/null
[ ! -e /usr/bin/uow ] && [ -z "$(ls /etc/init.d /etc/rc.d | grep unifi)" ] || fail "files of the manual install are left"
is model "$(uci get oxidair.main.model)" U7PG2; is state "$(cat /etc/oxidair/state/state.json)" sample
is run "$(cat /var/run/oxidair/mesh.held)" lan3
step "guest WLANs: an upgrade leaves them on, a removal switches them off"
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
	option ssid 'Hotel = "Guests" $1'
config wifi-iface 'unifi_radio0_3'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Guests at night'
	option disabled '1'
config wifi-iface 'unifi_radio0_4'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Only in the rules'
W
cp /etc/config/wireless /run-log/wireless
# a login that UniFi made, and one of the user's own with nearly the same name
echo 'unifixadmin:x:0:0:Me:/root:/bin/ash' >> /etc/passwd; echo 'unifixadmin:$6$salt$own:19000:0:99999:7:::' >> /etc/shadow
cp -p /etc/passwd /etc/shadow /run-log/
echo 'unifi.admin:x:0:0:UniFi device admin:/root:/bin/ash' >> /etc/passwd; echo 'unifi.admin:$6$salt$hash:19000:0:99999:7:::' >> /etc/shadow
echo unifi.admin > /etc/oxidair/users
cat > /etc/oxidair/state/system_cfg.txt <<'S'
aaa.1.ssid=Home
aaa.1.is_guest=false
aaa.2.ssid=Hotel = "Guests" $1
aaa.2.is_guest=true
S
printf 'aaa.7.ssid=Guests at night\naaa.7.is_guest=true\n' > /etc/oxidair/state/system_cfg.confirmed
printf 'table bridge unifi_guest {\n\tset guest_ifs { type ifname; elements = { "phy0-ap2", "phy0-ap3" }; }\n}\n' > /etc/oxidair/guest-boot.nft
printf 'unifi_radio0_1 off - 0 0\nunifi_radio0_3 off - 0 0\nunifi_radio0_3 off mon 0800 1200\n' > /etc/oxidair/schedule.conf
printf '#!/bin/sh\necho "$*" >> /run-log/wifi\n' > /sbin/wifi; chmod 755 /sbin/wifi
mv /bin/ubus /bin/ubus.real
cat > /bin/ubus <<'U'
#!/bin/sh
[ "$*" != "call network.wireless status" ] || { echo '{"radio0":{"up":true,"interfaces":[{"section":"unifi_radio0_1","ifname":"phy0-ap0"},{"section":"unifi_radio0_4","ifname":"phy0-ap3"}]}}'; exit 0; }
exec /bin/ubus.real "$@"
U
chmod 755 /bin/ubus
if command -v apk >/dev/null; then add "$next" '!unifi-openwrt' > /run-log/upgrade; add "$new" >/dev/null
else add "$next" > /run-log/upgrade; opkg --force-downgrade install "$new" >/dev/null 2>&1; fi
! grep 'to forget it' /run-log/upgrade || fail "an upgrade tells how to forget the adoption"
grep -q '^unifi.admin:' /etc/passwd && grep -q '^unifi.admin:' /etc/shadow || fail "an upgrade took the login away"
cmp /run-log/wireless /etc/config/wireless || fail "an upgrade changed the WLANs"
[ -x /usr/bin/oxidair ] || fail "no program after the upgrade"
[ ! -e /etc/oxidair/config.upgrade ] || fail "the copy of the settings is left"
if command -v opkg >/dev/null; then
	cfg=$(uci export oxidair)
	printf "config unifi 'main'\n\toption enabled '0'\n" > /run-log/default
	for cut in gone default start; do
		step "an upgrade that a power cut ended, as seen with opkg: $cut"
		PKG_UPGRADE=1 sh /usr/lib/opkg/info/oxidair.prerm-pkg
		if [ $cut = gone ]; then mv /etc/config/oxidair /run-log/gone; else cp /run-log/default /etc/config/oxidair; fi
		for f in /etc/config/oxidair-opkg /etc/config/oxidair-opkg.backup /usr/bin/oxidair; do : > $f; done
		# at the next start the settings are right again, if there is still a script for it
		if [ $cut = start ]; then early; is "settings at the start" "$(uci export oxidair)" "$cfg"
		else : > /etc/init.d/oxidair; : > /etc/init.d/oxidair-early; fi
		add "$next" >/dev/null; is settings "$(uci export oxidair)" "$cfg"; [ -s /usr/bin/oxidair ] || fail "no program"
		[ ! -e /etc/oxidair/config.upgrade ] || fail "the copy of the settings is left"
		opkg --force-downgrade install "$new" >/dev/null 2>&1; is settings "$(uci export oxidair)" "$cfg"
	done
fi
# An unconfirmed change: its timer is still to come, and would bring all back
id=0123456789abcdef
echo x > /etc/oxidair/pending-$id
mkdir -p /var/run/oxidair
printf '#!/bin/sh\nsleep 300\nmv /etc/oxidair/pending-%s /run-log/ || exit 0\ncp /run-log/wireless /etc/config/wireless\n' $id > /var/run/oxidair/rollback-$id.sh
echo broken > /etc/config/wireless
if command -v apk >/dev/null; then apk del oxidair 2>&1; else opkg remove oxidair 2>&1; fi > /run-log/remove
grep -E 'guest|confirmed|login' /run-log/remove | sed 's/^/   /'
grep -q 'to forget it' /run-log/remove || fail "nothing about the state that stays"
for f in passwd shadow; do
	cmp /run-log/$f /etc/$f || fail "the logins in $f"
	is "mode of $f" "$(ls -l /etc/$f | cut -c1-10)" "$(ls -l /run-log/$f | cut -c1-10)"
done
[ ! -s /etc/oxidair/users ] && [ -z "$(ls /etc | grep '\.oxidair$')" ] || fail "the list of the logins is left"
[ ! -e /etc/oxidair/pending-$id ] || fail "the unconfirmed change is still pending"
none_left
is "WLANs off" "$(for i in 1 2 3 4; do uci -q get wireless.unifi_radio0_$i.disabled || echo on; done | tr '\n' ' ')" "on 1 1 1 "
is "timetable" "$(cat /etc/oxidair/schedule.conf)" "unifi_radio0_1 off - 0 0"
is "Wi-Fi reloads" "$(cat /run-log/wifi)" reload
step "the installation again, after a power cut that left the config empty"
rm -rf /etc/config/oxidair* /etc/config/unifi-openwrt* /etc/oxidair /etc/unifi-openwrt; : > /etc/config/oxidair
add "$next" >/dev/null
is "empty config" "$(uci get oxidair.main.enabled) $(ls /etc/config | grep oxidair)" "0 oxidair"
echo "PASS $DISTRIB_RELEASE"
