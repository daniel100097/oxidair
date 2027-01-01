#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Runs in throwaway containers of openwrt/rootfs (tools/package_test.sh starts
# them), never on a router: full-wpad.sh with OpenWrt's own packages and signed
# lists (/mirror), served inside the container, so the network can break off.
#   full_wpad_test.sh <package> <case>...
[ -d /mirror/releases ] && [ -d /deps ] || { echo "only in a container of tools/package_test.sh" >&2; exit 2; }
set -eu
. /etc/openwrt_release
new=$1; shift
step() { echo "--- $*"; }
fail() { echo "FAIL $*"; cat /run-log/out $R/details 2>/dev/null | tail -n 40; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', want '$3'"; }
F=/usr/lib/oxidair/full-wpad.sh R=/var/run/oxidair-wpad BACK=/usr/lib/oxidair/wpad-back
own=127.0.0.1:8080/cgi-bin/feed/releases/$DISTRIB_RELEASE
mkdir -p /var/lock /var/run /tmp/.uci /run-log /web/cgi-bin; ubusd >/dev/null 2>&1 &
ip link set lo up
# The feed. It notes who asks when nothing should be needed any more. A path that
# matches /web/cut gets half of its file, then there is no server any more
cat > /web/cgi-bin/feed <<'S'
#!/bin/sh
[ ! -d /usr/lib/oxidair/wpad-back ] || [ -e /web/silent ] || echo "$PATH_INFO" >> /run-log/late
f=/mirror$PATH_INFO
[ -f "$f" ] || { printf 'Status: 404 Not Found\r\n\r\n'; exit; }
size=$(wc -c < "$f")
printf 'Status: 200 OK\r\nContent-Length: %s\r\n\r\n' "$size"
grep -qs "${f##*/}" /web/cut || exec cat "$f"
head -c $((size / 2)) "$f"; echo "$f" >> /run-log/was-cut
[ ! -e /web/silent ] || exec sleep 1000
sleep 1; kill -9 $(pidof uhttpd)
S
chmod 755 /web/cgi-bin/feed
net_off() { killall -9 uhttpd 2>/dev/null || true; while pidof uhttpd >/dev/null; do sleep 1; done; }
net_on() { net_off; rm -f /web/cut; uhttpd -p 127.0.0.1:8080 -h /web -x /cgi-bin; sleep 1; }
net_on
printf '#!/bin/sh\necho "$*" >> /run-log/log\n' > /run-log/logger; cp /run-log/logger /usr/bin/logger.new; chmod 755 /usr/bin/logger.new; mv /usr/bin/logger.new /usr/bin/logger
# What the services were told
printf '#!/bin/sh\necho "wifi $*" >> /run-log/wifi\n' > /sbin/wifi; chmod 755 /sbin/wifi
if command -v apk >/dev/null; then
	ext=apk
	printf 'http://%s/targets/x86/64/packages/packages.adb\nhttp://%s/packages/x86_64/base/packages.adb\n' $own $own > /etc/apk/repositories.d/distfeeds.list
	add() { apk update >/dev/null 2>&1; apk add "$@" >/dev/null 2>&1; }
	local_add() { apk add --allow-untrusted --no-network "$@" >/dev/null 2>&1; }
	del() { apk del "$@" >/dev/null 2>&1; }
	all() { apk info -v 2>/dev/null | sort; }
	# nothing of ours is left in the list of wanted packages
	wanted() { ! grep -E '^!|^(wpad|hostapd-common).*><' /etc/apk/world || fail "world"; grep -qx "$1" /etc/apk/world || fail "world without $1"; }
	lost_on_boot() { rm -rf /var/cache/apk/*; }
	# as if the image had older ones: version and checksum
	older() {
		awk -v RS= -v ORS='\n\n' '/\nP:(hostapd-common|wpad-basic-mbedtls)\n/ { match($0, /\nV:[^\n]*-r/); v = substr($0, RSTART + 3, RLENGTH - 3); n = v; sub(/-r$/, "-r0.", n)
			while ((i = index($0, v)) > 0) $0 = substr($0, 1, i - 1) "@" substr($0, i + length(v)); gsub(/@[0-9]+/, v "1")
			c = substr($0, 5, 1); sub(/C:Q1./, "C:Q1" (c == "A" ? "B" : "A")) } { print }' /lib/apk/db/installed > /run-log/db
		cat /run-log/db > /lib/apk/db/installed
	}
else
	ext=ipk
	printf 'src/gz core http://%s/targets/x86/64/packages\nsrc/gz base http://%s/packages/x86_64/base\n' $own $own > /etc/opkg/distfeeds.conf
	add() { rm -rf /var/opkg-lists/*; opkg update >/dev/null 2>&1; opkg install "$@" >/dev/null 2>&1; }
	local_add() { opkg install "$@" >/dev/null 2>&1; }
	del() { opkg remove --force-depends "$@" >/dev/null 2>&1; }
	all() { opkg list-installed | sort; }
	wanted() { opkg status "$1" | grep -q '^Status: install user installed' || fail "status of $1: $(opkg status "$1" | grep ^Status)"; }
	lost_on_boot() { rm -rf /var/opkg-lists/*; }
	older() {
		v=$(opkg status hostapd-common | sed -n 's/^Version: //p')
		sed -i "s/${v%?}[0-9]*/${v%?}1/" /usr/lib/opkg/status /usr/lib/opkg/info/hostapd-common.control /usr/lib/opkg/info/wpad-basic-mbedtls.control
	}
fi
# wait_for SECONDS CONDITION: without a pause, OpenWrt's sleep knows whole seconds only
wait_for() { local end=$(($(date +%s) + $1)); until eval "$2"; do [ "$(date +%s)" -lt $end ] || return 1; done; }
runs() { hostapd -v 2>&1 | grep -q 'hostapd v'; }
which_wpad() { all | grep -oE '^(wpad|hostapd)(-basic)?-(mbedtls|wolfssl|openssl)' | tr '\n' ' '; }
# swap CODE: the script, with the result it must have. Once the exchange begins the network is gone
swap() {
	: > /run-log/log; rm -rf $R
	( until grep -qs '2. Exchange' $R/log; do sleep 1; done; [ -e /web/silent ] || net_off ) & watch=$!
	sh $F > /run-log/out 2>&1 && code=0 || code=$?
	kill $watch 2>/dev/null || true
	sed 's/^/   /' /run-log/out
	is "exit code" $code "$1"
	[ ! -e /run-log/late ] || fail "it wanted the network: $(cat /run-log/late)"
	[ ! -e $BACK ] && [ ! -e $BACK.new ] && [ ! -e $R/files ] || fail "something is left"
}
untouched() { [ "$(all)" = "$before" ] && runs && [ "$(md5sum < /usr/sbin/wpad)" = "$sum" ] && [ ! -e /run-log/wifi ] || fail "$1: not as before: $(which_wpad)"; }
note() { before=$(all); sum=$(md5sum < /usr/sbin/wpad); rm -f /run-log/wifi; }
# the power goes when CONDITION is true. Then a start of the router without a network
cut() {
	: > /run-log/log
	rm -rf $R; mkdir -p $R
	sh $F > /run-log/out 2>&1 &
	wait_for 60 "$1" || fail "never: $1"
	# first the script, so it does not go on with an error
	kill -9 $(pgrep -f "$F") || true; killall -9 opkg apk 2>/dev/null || true; net_off
	sed 's/^/   /' /run-log/out
	echo "   cut with: $(which_wpad) $(cat /usr/sbin/wpad 2>/dev/null | wc -c)"
	[ -z "${2-}" ] || eval "$2"
	rm -rf $R; lost_on_boot; : > /run-log/log
	/etc/rc.d/S19oxidair-early boot
	sed 's/^/   /' /run-log/log
	runs || fail "no wpad after a power cut"
	[ ! -e $BACK ] && [ ! -e $BACK.new ] || fail "the copies are left"
}
basic() { add wpad-basic-$1; runs || fail "no basic wpad"; note; }

basic mbedtls
local_add /deps/hostapd-utils* /deps/kmod-veth* /deps/kmod-nft-bridge* /deps/iw[-_][0-9]* || fail "the packages that ours needs"
case $ext in
	apk) apk add --allow-untrusted --no-network "$new" > /run-log/install 2>&1 || fail "$(cat /run-log/install)" ;;
	ipk) opkg install "$new" > /run-log/install 2>&1 || fail "$(cat /run-log/install)" ;;
esac
grep -q "oxidair:   sh $F" /run-log/install || fail "the package does not name the script"
[ -x $F ] || fail "$F cannot be run"
note

for case; do step "$case"; net_on; case $case in
	mbedtls|wolfssl|openssl)
		[ $case = mbedtls ] || { del "$(which_wpad | tr -d ' ')" || true; basic $case; }
		swap 0
		is packages "$(which_wpad)" "wpad-$case "; runs || fail "it does not run"; wanted wpad-$case
		is wifi "$(cat /run-log/wifi)" "wifi up"
		net_on; rm -f /run-log/wifi; swap 0; grep -q 'nothing to do' /run-log/out || fail "again"
		[ ! -e /run-log/wifi ] || fail "the Wi-Fi was restarted for nothing" ;;
	offline)
		net_off; swap 1; untouched "no network"; grep -q 'Nothing was changed' /run-log/out || fail text
		net_on; echo Packages.gz > /web/cut; echo packages.adb >> /web/cut; swap 1; untouched "half a list" ;;
	first)
		ls /mirror/releases/*/packages/*/base | grep '^wpad-mbedtls' > /web/cut; swap 1
		[ -e /run-log/was-cut ] || fail "nothing was cut"; untouched "the full one is cut off"; grep -q 'Nothing was changed' /run-log/out || fail text ;;
	second)
		ls /mirror/releases/*/packages/*/base | grep '^wpad-basic-mbedtls' > /web/cut; swap 1
		[ -e /run-log/was-cut ] || fail "nothing was cut"; untouched "the way back is cut off" ;;
	silent)
		# The connection stays and nothing comes any more. Then the rest arrives after all
		ls /mirror/releases/*/packages/*/base | grep '^wpad-mbedtls' > /web/cut; : > /web/silent
		( while [ ! -e /run-log/was-cut ]; do sleep 1; done; rm /web/cut /web/silent ) &
		swap 0; is packages "$(which_wpad)" "wpad-mbedtls "; wanted wpad-mbedtls ;;
	again)
		# The server dies in the middle of the file and comes back
		ls /mirror/releases/*/packages/*/base | grep '^wpad-mbedtls' > /web/cut
		( while [ ! -e /run-log/was-cut ]; do sleep 1; done; while pidof uhttpd >/dev/null; do sleep 1; done; rm /web/cut; uhttpd -p 127.0.0.1:8080 -h /web -x /cgi-bin ) &
		swap 0; is packages "$(which_wpad)" "wpad-mbedtls "; wanted wpad-mbedtls ;;
	feed)
		# one more feed, and nobody is there
		if [ $ext = apk ]; then echo http://127.0.0.1:8080/none/packages.adb >> /etc/apk/repositories.d/distfeeds.list
		else echo 'src/gz none http://127.0.0.1:8080/none' >> /etc/opkg/distfeeds.conf; fi
		swap 0; grep -q 'It goes on with the others' /run-log/out || fail text; is packages "$(which_wpad)" "wpad-mbedtls " ;;
	missing)
		# a module that both need is not there
		if [ $ext = ipk ]; then del ucode-mod-rtnl; else del wpad-basic-mbedtls || true; add wpad-basic-mbedtls; fi; note
		swap 0; all | grep -q ucode-mod-rtnl || fail "the module is missing"; is packages "$(which_wpad)" "wpad-mbedtls " ;;
	older)
		older; note
		echo "   $(all | grep '^hostapd-common')"; swap 0; echo "   $(all | grep '^hostapd-common')"
		[ "$(all | grep '^hostapd-common')" != "$(echo "$before" | grep '^hostapd-common')" ] || fail "hostapd-common was not updated"
		is packages "$(which_wpad)" "wpad-mbedtls "; wanted wpad-mbedtls ;;
	full)
		# Room for the basic one, not for the full one, and df does not tell
		cp -a /usr/sbin /run-log/sbin; size=$(find /run-log/sbin -type f -exec cat {} + | wc -c)
		mount -t tmpfs -o size=$((size / 1024 + 300))k none /usr/sbin; cp -a /run-log/sbin/. /usr/sbin/
		swap 1; runs || fail "the basic one is not back"; is packages "$(which_wpad)" "wpad-basic-mbedtls "; wanted wpad-basic-mbedtls
		umount /usr/sbin; ;;
	busy)
		# Another package manager has the lock when the exchange begins, and keeps it for a while
		cat > /run-log/other.sh <<'S'
if [ -e /etc/apk/world ]; then
	while :; do
		apk --no-network add & for i in 1 2 3 4 5 6 7 8 9 10; do ! grep -q " $! " /proc/locks || { kill -STOP $!; break 2; }; done
	done
	sleep 15; : > /run-log/other-done; kill -CONT $!
else # opkg keeps the lock while it waits for a server that says nothing
	ls /mirror/releases/*/packages/*/base | grep '^wpad-openssl' > /web/cut; : > /web/silent
	cd /tmp; opkg download wpad-openssl & sleep 15; : > /run-log/other-done; kill $!
fi
S
		# time for it, between the copies and the exchange
		printf '#!/bin/sh\nsleep 2\n' > /usr/sbin/sync; chmod 755 /usr/sbin/sync
		( wait_for 100 "[ -d $BACK.new ]"; sh /run-log/other.sh >/dev/null 2>&1 ) & swap 0
		[ -e /run-log/other-done ] || fail "it did not wait"; is packages "$(which_wpad)" "wpad-mbedtls "; wanted wpad-mbedtls ;;
	broken)
		head -c 300000 /usr/sbin/wpad > /run-log/half; cat /run-log/half > /usr/sbin/wpad; ! runs || fail "it runs"
		swap 0; is packages "$(which_wpad)" "wpad-mbedtls "; runs || fail "the basic one was broken"; wanted wpad-mbedtls
		net_on; cat /run-log/half > /usr/sbin/wpad; swap 0; grep -q 'installed again' /run-log/out || fail text
		runs || fail "the full one was broken"; is packages "$(which_wpad)" "wpad-mbedtls "; wanted wpad-mbedtls
		net_on; del wpad-mbedtls; ! runs || fail "it runs"
		swap 0; runs || fail "there was none"; is packages "$(which_wpad)" "wpad-mbedtls "; wanted wpad-mbedtls ;;
	power)
		step "power cut after the copies"; cut "[ -d $BACK ]"; is packages "$(which_wpad)" "wpad-basic-mbedtls "; wanted wpad-basic-mbedtls
		net_on; step "power cut without any wpad"; cut "[ ! -e /usr/sbin/wpad ]"; is packages "$(which_wpad)" "wpad-basic-mbedtls "; wanted wpad-basic-mbedtls
		net_on; step "power cut with half of the new one"; cut "[ -d $BACK ] && [ \$(cat /usr/sbin/wpad 2>/dev/null | wc -c) -gt 1200000 ]" "head -c 400000 /usr/sbin/wpad > /run-log/half; cat /run-log/half > /usr/sbin/wpad"
		is packages "$(which_wpad)" "wpad-basic-mbedtls "; wanted wpad-basic-mbedtls
		net_on; step "and it works after that"; note; swap 0; is packages "$(which_wpad)" "wpad-mbedtls "
		step "a start with nothing to do"; : > /run-log/log; /etc/rc.d/S19oxidair-early boot; ! grep -i wpad /run-log/log || fail "log" ;;
	database)
		# the list of installed packages is gone as well
		db=/usr/lib/opkg/status; [ $ext = ipk ] || db=/lib/apk/db/installed
		for size in 0 20000; do
			net_on; [ $size = 0 ] || [ $ext = ipk ] || break
			step "$size bytes of it are left"; cut "[ ! -e /usr/sbin/wpad ]" "head -c $size $db > /run-log/db; cat /run-log/db > $db"
			[ $ext = apk ] || { is packages "$(which_wpad)" "wpad-basic-mbedtls "; is "number of packages" "$(all | wc -l)" "$(echo "$before" | wc -l)"; }
		done ;;
	session)
		# The window closes as soon as the download starts
		rm -rf $R; start-stop-daemon -S -b -m -p /run-log/pid -x /bin/sh -- $F
		wait_for 20 "grep -qs '1. Download' $R/log" || fail "no start"
		shell=$(cat /run-log/pid); kill -HUP -$shell 2>/dev/null || true; kill -9 -$shell $shell 2>/dev/null || true
		[ ! -e $R/end ] || fail "too late"
		( sh $F > /run-log/second 2>&1; echo "code $?" >> /run-log/second ) & wait $!
		sed 's/^/   /' /run-log/second; grep -q 'It runs already' /run-log/second && grep -q 'code 0' /run-log/second || fail "the second one"
		is packages "$(which_wpad)" "wpad-mbedtls "; runs || fail "it does not run" ;;
	*) fail "no case $case" ;;
esac; rm -f /run-log/late /run-log/was-cut; done
echo "PASS full-wpad $DISTRIB_RELEASE: $*"
