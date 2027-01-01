#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# The installer must select the right binary before it touches any packages.
set -eu
cd "$(dirname "$0")/.."
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
# An empty bundle stops at the missing binary check.
sed 's|/etc/openwrt_release|./openwrt_release|g' packaging/install.sh > "$w/install.sh"
cp packaging/architectures "$w/"
check() {
	echo "DISTRIB_ARCH='$1'" > "$w/openwrt_release"
	out=$(PATH="$w:$PATH" sh "$w/install.sh" 2>&1) && exit 1
	[ "$out" = "oxidair: $2" ] || { echo "$1: $out" >&2; exit 1; }
}
check mips_24kc "missing bin/oxidair-mips"
check mipsel_24kc "missing bin/oxidair-mipsel"
check mips_mips32 "missing bin/oxidair-mips"
check mipsel_74kc "missing bin/oxidair-mipsel"
check arm_cortex-a9_vfpv3-d16 "missing bin/oxidair-armv7"
check arm_cortex-a5_vfpv4 "missing bin/oxidair-armv7"
check aarch64_generic "missing bin/oxidair-aarch64"
check x86_64 "missing bin/oxidair-x86_64"
check unknown "unsupported package architecture: unknown"
check arm_arm926ej-s "unsupported package architecture: arm_arm926ej-s"
check mips64_octeon "unsupported package architecture: mips64_octeon"

# Missing optional packages must not abort the install before it copies oxidair.
sed -e 's|/etc/init.d/usteer|./usteer|g' -e '/^say "installing /,$d' "$w/install.sh" > "$w/packages.sh"
mkdir "$w/bin"
touch "$w/bin/oxidair-mipsel"
echo "DISTRIB_ARCH='mipsel_24kc'" > "$w/openwrt_release"
cat > "$w/apk" <<'APK'
#!/bin/sh
case "$1" in
	update) exit 0 ;;
	info) exit 1 ;;
	add) [ "$2" != "$missing" ] ;;
esac
APK
chmod +x "$w/apk"
missing=usteer PATH="$w:$PATH" sh "$w/packages.sh" > "$w/log"
grep -q 'optional usteer not installed' "$w/log"
if missing=kmod-nft-bridge PATH="$w:$PATH" sh "$w/packages.sh" > "$w/log"; then
	echo "installer continued without kmod-nft-bridge" >&2
	exit 1
fi
