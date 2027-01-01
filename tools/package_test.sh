#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Test both package formats without compiling or touching a router.
# Set APK to apk-tools 3 and IPKG_BUILD to OpenWrt's scripts/ipkg-build.
#
# With TAKEOVER=<directory> it also takes containers of openwrt/rootfs from
# unifi-openwrt to Oxidair and back (tools/takeover_test.sh, needs Docker), and
# from one OpenWrt to the next (tools/update_test.sh). The
# directory has released/unifi-openwrt_*_x86_64.{apk,ipk} and, per image tag,
# deps/x86-64-<release>/ with the packages that unifi-openwrt depends on.
# With wpad/x86-64-<release>/releases/ next to them, a part of downloads.openwrt.org
# (the lists of the feeds core and base with their signatures, each wpad and what it
# depends on), it also changes the basic wpad to the full one (tools/full_wpad_test.sh).
set -eu
cd "$(dirname "$0")/.."
top=$(pwd)
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
export APK=${APK:-$HOME/.local/opt/apk-tools/bin/apk}
export SOURCE_DATE_EPOCH=1770000000 VERSION=0.6.1-r90
unset OUT
mkdir -p "$w/tools" "$w/dist/openwrt/bin"
cp tools/mkapk.sh "$w/tools/"
cp -R packaging "$w/"
cd "$w"
for cpu in aarch64 armv7 mips mipsel x86_64; do
	echo "$cpu" > "dist/openwrt/bin/oxidair-$cpu"
done
tools/mkapk.sh
tools/mkapk.sh --ipk
[ "$(ls dist/apk | wc -l)" = 20 ]
[ "$(ls dist/ipk | wc -l)" = 20 ]
# the page in LuCI, its place in the menu and what it may do
page='usr/share/luci/menu.d/oxidair.json usr/share/rpcd/acl.d/oxidair.json www/luci-static/resources/view/oxidair/status.js'
while read -r arch cpu; do
	name=oxidair_${VERSION}_$arch
	bin=dist/openwrt/bin/oxidair-$cpu
	"$APK" adbdump "dist/apk/$name.apk" > dump
	grep -qx "  arch: $arch" dump
	grep -q "hash: $(sha256sum < "$bin" | cut -d' ' -f1)" dump
	grep -q 'name: oxidair-early' dump
	for f in takeover.sh remove.sh guests-off.sh full-wpad.sh; do grep -q "name: $f" dump; done
	grep -qF '!unifi-openwrt' dump
	tar -xOzf "dist/ipk/$name.ipk" ./control.tar.gz > control.tar.gz
	tar -xOzf control.tar.gz ./control | grep -qx "Architecture: $arch"
	for field in Provides Conflicts Replaces; do
		tar -xOzf control.tar.gz ./control | grep -qx "$field: unifi-openwrt"
	done
	tar -xOzf control.tar.gz ./conffiles | grep -qx /etc/config/oxidair
	tar -xOzf "dist/ipk/$name.ipk" ./data.tar.gz > data.tar.gz
	tar -xOzf data.tar.gz ./usr/bin/oxidair | cmp - "$bin"
	tar -xOzf data.tar.gz ./etc/init.d/oxidair-early | grep -qx START=19
	for f in takeover.sh remove.sh guests-off.sh full-wpad.sh; do
		tar -xOzf data.tar.gz ./usr/lib/oxidair/$f | cmp - packaging/files/usr/lib/oxidair/$f
	done
	grep -q 'name: status.js' dump && [ "$(grep -c 'name: oxidair.json' dump)" = 2 ]
	for f in $page; do tar -xOzf data.tar.gz ./$f | cmp - packaging/files/$f; done
	tar -xOzf data.tar.gz ./lib/upgrade/keep.d/oxidair > keep
	for f in /etc/oxidair /etc/init.d/oxidair-guests /etc/rc.d/S19oxidair-guests; do grep -qx $f keep; done
	# a copy that the package makes, no file of it
	! tar -tzf data.tar.gz | grep oxidair-guests
	! grep 'name: oxidair-guests' dump
done < packaging/architectures
[ -n "${TAKEOVER-}" ] || exit 0
OUT=dist/next VERSION=0.6.1-r91 tools/mkapk.sh x86_64
OUT=dist/next VERSION=0.6.1-r91 tools/mkapk.sh --ipk x86_64
kept=none
# run LOG SCRIPT TAG DEPS ARGUMENT...
run() {
	log=$w/$1.log script=$2 tag=$3 deps=$4; shift 4
	docker run --rm --network none -v "$top/tools/$script:/test:ro" -v "$w/dist:/new:ro" -v "$w/kept-$kept:/kept" \
		-v "$TAKEOVER/released:/released:ro" -v "$deps:/deps:ro" "openwrt/rootfs:$tag" sh /test "$@" > "$log" 2>&1
}
ext() { case "$1" in x86-64-2[34].*) echo ipk ;; *) echo apk ;; esac; }
# from TAG: the update to the same release and to the next one, both from the files this one keeps
from() {
	kept=$1; mkdir "$w/kept-$kept"
	run "before-from-$1" update_test.sh "$1" "$TAKEOVER/deps/$1" before "/new/$(ext $1)/oxidair_${VERSION}_x86_64.$(ext $1)" || return
	next=
	case "$1" in x86-64-23.*) next=x86-64-24.10.8 ;; x86-64-24.*) next=x86-64-25.12.7 ;; esac
	for to in "$1" $next; do
		[ -d "$TAKEOVER/deps/$to" ] || continue
		run "after-$to-from-$1" update_test.sh "$to" "$TAKEOVER/deps/$to" after "/new/next/oxidair_0.6.1-r91_x86_64.$(ext $to)" || return
	done
}
# wpad TAG CASE: a container for each. Mounting and a network of its own inside need rights
wpad() {
	docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
		-v "$top/tools/full_wpad_test.sh:/test:ro" -v "$w/dist:/new:ro" -v "$TAKEOVER/wpad/$1:/mirror:ro" -v "$TAKEOVER/deps/$1:/deps:ro" \
		"openwrt/rootfs:$1" sh /test "/new/$(ext "$1")/oxidair_${VERSION}_x86_64.$(ext "$1")" "$2" > "$w/wpad-$1-$2.log" 2>&1
}
jobs=
for deps in "$TAKEOVER"/deps/*/; do
	tag=$(basename "$deps")
	case "$tag" in x86-64-*) ext=$(ext "$tag") ;; *) continue ;; esac
	run "takeover-$tag" takeover_test.sh "$tag" "$deps" "$(cd "$TAKEOVER/released" && ls unifi-openwrt_*_x86_64.$ext | sort | tail -1)" \
		"/new/$ext/oxidair_${VERSION}_x86_64.$ext" "/new/next/oxidair_0.6.1-r91_x86_64.$ext" & jobs="$jobs $!:takeover-$tag"
	from "$tag" & jobs="$jobs $!:*-from-$tag"
done
[ -n "$jobs" ] || { echo "nothing in $TAKEOVER/deps" >&2; exit 1; }
failed=0
for job in $jobs; do
	wait "${job%%:*}" && tail -qn 1 "$w"/${job#*:}.log || { echo "FAIL ${job#*:}"; cat "$w"/${job#*:}.log; failed=1; }
done
# Three at a time for each OpenWrt
for deps in "$TAKEOVER"/wpad/*/; do
	[ -d "$deps" ] || break
	tag=$(basename "$deps")
	for cases in "mbedtls wolfssl openssl offline database" "first second again feed missing older" "silent full busy broken power session"; do
		for case in $cases; do
			wpad "$tag" $case || { echo "FAIL wpad-$tag-$case"; cat "$w/wpad-$tag-$case.log"; : > "$w/wpad-failed"; continue; }
			tail -n 1 "$w/wpad-$tag-$case.log"
		done &
	done
done
wait
[ ! -e "$w/wpad-failed" ] || failed=1
exit $failed
