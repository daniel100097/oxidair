#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Test tools/mkfeed.sh with small made-up packages and a throwaway key.
# Needs openssl and an apk-tools v3 with mkpkg (tools/mkapk.sh --get-apk).
#
#   tools/mkfeed_test.sh
set -e
cd "$(dirname "$0")/.."
export APK="${APK:-$HOME/.local/opt/apk-tools/bin/apk}"
[ -x "$APK" ] || { echo "no apk-tools v3; run tools/mkapk.sh --get-apk, or set APK=" >&2; exit 1; }
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
failed=0
check() { # what, command...
	what=$1; shift
	if "$@" >"$w/log" 2>&1; then echo "ok    $what"; else echo "FAIL  $what"; cat "$w/log"; failed=1; fi
}
refuses() { # what, expected message, command...
	what=$1 want=$2; shift 2
	if "$@" >"$w/log" 2>&1 || ! grep -q -- "$want" "$w/log"; then
		echo "FAIL  $what"; cat "$w/log"; failed=1
	else echo "ok    $what"; fi
}

# a copy of what mkfeed.sh reads, with the test's own public key
mk=packaging/openwrt/oxidair/Makefile pub=packaging/files/etc/apk/keys/oxidair.pem
mkdir -p "$w/tree/tools" "$w/tree/${mk%/*}" "$w/tree/${pub%/*}"
cp tools/mkfeed.sh "$w/tree/tools/"; cp "$mk" "$w/tree/$mk"
for k in good other; do openssl ecparam -name prime256v1 -genkey -noout -out "$w/$k.key"; done
openssl ec -in "$w/good.key" -pubout -out "$w/tree/$pub" 2>/dev/null
feed=$w/tree/tools/mkfeed.sh

for v in 0.1.0-r1 0.2.0_rc1-r2; do
	for arch in x86_64 arm_cortex-a15_neon-vfpv4; do
		mkdir -p "$w/$v" "$w/root/usr"; echo "$v $arch" > "$w/root/usr/file"
		"$APK" mkpkg --info name:oxidair --info "version:$v" --info "arch:$arch" \
			--files "$w/root" --output "$w/$v/oxidair_${v}_$arch.apk"
	done
done

export FEED_SIGNING_KEY="$w/good.key"
refuses "no feed address" "no feed address" "$feed" "$w/o0" "$w/0.1.0-r1"
export FEED_URL=https://example.invalid/feed
refuses "no public key" "no public key" env FEED_PUBLIC_KEY="$w/none.pem" "$feed" "$w/o0" "$w/0.1.0-r1"
check "builds a feed of two versions" "$feed" "$w/out" "$w/0.1.0-r1" "$w/0.2.0_rc1-r2"
for arch in x86_64 arm_cortex-a15_neon-vfpv4; do
	"$APK" adbdump "$w/out/$arch/packages.adb" > "$w/dump" || true
	check "$arch: the index is signed with the key" "$APK" verify --keys-dir "$w/out/keys" "$w/out/$arch/packages.adb"
	for v in 0.1.0-r1 0.2.0_rc1-r2; do
		check "$arch: package $v is there" cmp "$w/$v/oxidair_${v}_$arch.apk" "$w/out/$arch/oxidair_${v}_$arch.apk"
		check "$arch: the index lists $v" grep -q "version: $v\$" "$w/dump"
	done
	check "$arch: the index lists nothing else" test "$(grep -c ' version: ' "$w/dump")" = 2
	check "$arch: the index names the files as they are" grep -qF 'pkgname-spec: ${name}_${version}_${arch}.apk' "$w/dump"
done
check "the public key is in the feed" cmp "$w/tree/$pub" "$w/out/keys/oxidair.pem"
check "index.html has the install command" grep -q '^apk add oxidair$' "$w/out/index.html"
check ".nojekyll is there" test -f "$w/out/.nojekyll"
check "no private key in the feed" sh -c '! grep -rl "PRIVATE KEY" "$1"' - "$w/out"

mkdir "$w/full"; echo x > "$w/full/x"
refuses "a folder that is not empty" "is not empty" "$feed" "$w/full" "$w/0.1.0-r1"
check "and leaves it alone" test "$(ls -A "$w/full")" = x
refuses "no signing key" "FEED_SIGNING_KEY is not set" env -u FEED_SIGNING_KEY "$feed" "$w/o1" "$w/0.1.0-r1"
check "and makes no folder" test ! -e "$w/o1"
refuses "a signing key that is not the public key's" "does not belong" env FEED_SIGNING_KEY="$w/other.key" "$feed" "$w/o2" "$w/0.1.0-r1"
refuses "an apk dir without packages" "no oxidair_" "$feed" "$w/o3" "$w/full"
refuses "the same package twice" "in two apk dirs" "$feed" "$w/o4" "$w/0.1.0-r1" "$w/0.1.0-r1"
[ "$failed" = 0 ] && echo "all passed"
exit "$failed"
