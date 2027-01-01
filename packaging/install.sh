#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Oxidair installer: run on the OpenWrt AP, from a folder that holds
# this script, architectures, bin/oxidair-<arch> and files/.  sh install.sh [--no-packages]
set -e
cd "$(dirname "$0")"

say() { echo "oxidair: $*"; }
die() { say "$*"; exit 1; }

[ -f /etc/openwrt_release ] || die "this is not OpenWrt"
# uname cannot distinguish MIPS byte orders, or 32-bit OpenWrt on a
# 64-bit ARM processor. Read the package architecture without sourcing it.
package_arch=$(sed -n "s/^DISTRIB_ARCH=['\"]\{0,1\}\([a-zA-Z0-9_-]*\)['\"]\{0,1\}\$/\1/p" /etc/openwrt_release)
arch=$(awk -v a="$package_arch" '$1 == a { print $2 }' architectures)
[ -n "$arch" ] || die "unsupported package architecture: $package_arch"
[ -x "bin/oxidair-$arch" ] || [ -f "bin/oxidair-$arch" ] || die "missing bin/oxidair-$arch"
need=$(( $(wc -c < "bin/oxidair-$arch") / 1024 + 2048 ))
free=$(df -k /overlay 2>/dev/null | awk 'NR==2 {print $4}')
[ -z "$free" ] || [ "$free" -ge "$need" ] || die "not enough flash: ${free} KB free in /overlay, ${need} KB needed"

if command -v apk >/dev/null; then
	pm_has() { apk info -e "$1" >/dev/null 2>&1; }
	pm_add() { apk add "$@"; }
	pm_update() { apk update >/dev/null; }
else
	pm_has() { opkg list-installed | grep -q "^$1 "; }
	pm_add() { opkg install "$@"; }
	pm_update() { opkg update >/dev/null; }
fi

if pm_has unifi-openwrt; then
	die "remove the package unifi-openwrt first: Its settings and its adoption stay"
fi
if [ "$1" != "--no-packages" ]; then
	say "updating package lists"; pm_update
	# full hostapd (802.11k/v, EAP, runtime deny list): Replace a basic wpad.
	# The basic one comes back when the full one cannot be installed
	basic=$(for p in wpad-basic-mbedtls wpad-basic-wolfssl wpad-basic-openssl wpad-basic; do pm_has $p && echo $p; done | head -1)
	if [ -n "$basic" ]; then
		full=$(echo "$basic" | sed 's/-basic//')
		say "replacing $basic with $full (Wi-Fi restarts once)"
		# from the repo only (apk refuses locally fetched files); the AP keeps
		# its cable connection while Wi-Fi is down for a moment
		# the same text as in the doctor (crates/oxidair/src/doctor.rs, swap_wpad)
		if command -v apk >/dev/null; then
			if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { exit (f+0 < 3072) }'; then apk update && { apk del $basic && apk add $full || { apk del $full; apk add $basic; }; } && /etc/init.d/wpad enable && /etc/init.d/wpad start; else echo 'Not started: The swap needs 3072 kB of free flash space'; false; fi || die "no swap, or it failed: Check that $basic is installed and that Wi-Fi works"
		else
			if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { exit (f+0 < 3072) }'; then opkg update && { opkg remove $basic && opkg install $full && hostapd -v 2>&1 | grep -q 'hostapd v' || { opkg remove $full; opkg install $basic; }; } && /etc/init.d/wpad enable && /etc/init.d/wpad start; else echo 'Not started: The swap needs 3072 kB of free flash space'; false; fi || die "no swap, or it failed: Check that $basic is installed and that Wi-Fi works"
		fi
		pm_has "$full" || die "$full could not be installed, $basic restored"
	fi
	for p in hostapd-utils kmod-nft-bridge kmod-veth; do pm_has $p || pm_add $p; done
	for p in usteer alsa-utils; do pm_has $p || pm_add $p || say "optional $p not installed"; done
	if [ -x /etc/init.d/usteer ]; then
		/etc/init.d/usteer stop
		/etc/init.d/usteer disable
	fi
fi

say "installing /usr/bin/oxidair ($arch)"
cp "bin/oxidair-$arch" /usr/bin/oxidair.new && chmod 755 /usr/bin/oxidair.new && mv /usr/bin/oxidair.new /usr/bin/oxidair
mkdir -p /usr/lib/oxidair && cp files/usr/lib/oxidair/*.sh /usr/lib/oxidair/ && chmod 755 /usr/lib/oxidair/*.sh
mkdir -p /lib/upgrade/keep.d && cp files/lib/upgrade/keep.d/oxidair /lib/upgrade/keep.d/
for f in usr/share/luci/menu.d/oxidair.json usr/share/rpcd/acl.d/oxidair.json www/luci-static/resources/view/oxidair/status.js; do
	mkdir -p "/${f%/*}" && cp "files/$f" "/$f"
done
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache; killall -HUP rpcd 2>/dev/null || true
cp files/etc/init.d/oxidair /etc/init.d/oxidair && chmod 755 /etc/init.d/oxidair
cp files/etc/init.d/oxidair-early /etc/init.d/oxidair-early && chmod 755 /etc/init.d/oxidair-early
/etc/init.d/oxidair-early enable
cp files/usr/lib/oxidair/guests-off.sh /etc/init.d/oxidair-guests && chmod 755 /etc/init.d/oxidair-guests
/etc/init.d/oxidair-guests enable
# the settings, the state and the files of an unifi-openwrt installed by hand
if /usr/lib/oxidair/takeover.sh run; then
	/etc/init.d/oxidair enable
	/etc/init.d/oxidair start
elif [ -f /etc/config/oxidair ]; then
	say "keeping the existing /etc/config/oxidair"
else
	cp files/etc/config/oxidair /etc/config/oxidair
	uci set oxidair.main.hostname="$(uci -q get system.@system[0].hostname || echo OpenWrt)"
	uci commit oxidair
fi
mkdir -p /etc/oxidair/state && chmod 700 /etc/oxidair /etc/oxidair/state

say "closest UniFi models for this AP:"
/usr/bin/oxidair -ap local -mac "$(cat /sys/class/net/br-lan/address)" -suggest 2>/dev/null | sed 's/^/  /'
cat <<MSG

Next:
  uci set oxidair.main.model='<code from the list above>'
  uci set oxidair.main.inform_url='http://<your UniFi console IP>:8080/inform'
  uci set oxidair.main.enabled='1'; uci commit oxidair
  /etc/init.d/oxidair enable; /etc/init.d/oxidair start
Then click Adopt in the UniFi. Logs: logread -e oxidair
MSG
