#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the signed apk feed, a folder of static files, from the packages of
# tools/mkapk.sh.
#
#   FEED_SIGNING_KEY=<private key> tools/mkfeed.sh <outdir> <apk-dir>...
#
# Every apk dir holds the packages of one version (or more). All of them stay
# in the feed. <outdir> must be new or empty and gets:
#   <arch>/oxidair_<version>_<arch>.apk
#   <arch>/packages.adb       the signed index, with the hash of every package
#   keys/oxidair.pem    the public key
#   index.html, .nojekyll
#
# Environment: FEED_SIGNING_KEY (required, PEM), APK (apk-tools v3 binary,
# default the one of tools/mkapk.sh), FEED_URL (default from
# packaging/openwrt/oxidair/Makefile, as in tools/mkapk.sh), FEED_PUBLIC_KEY
# (default packaging/files/etc/apk/keys/oxidair.pem). Oxidair has neither an
# address nor a key of its own yet.
set -e
top=$(cd "$(dirname "$0")/.." && pwd)
pkg=oxidair
pub=${FEED_PUBLIC_KEY:-$top/packaging/files/etc/apk/keys/$pkg.pem}

die() { echo "mkfeed: $*" >&2; exit 1; }

[ $# -ge 2 ] || die "usage: FEED_SIGNING_KEY=<private key> tools/mkfeed.sh <outdir> <apk-dir>..."
[ -n "$FEED_SIGNING_KEY" ] || die "FEED_SIGNING_KEY is not set"
[ -r "$FEED_SIGNING_KEY" ] || die "cannot read the key in FEED_SIGNING_KEY"
key=$(cd "$(dirname "$FEED_SIGNING_KEY")" && pwd)/$(basename "$FEED_SIGNING_KEY")
APK=${APK:-$HOME/.local/opt/apk-tools/bin/apk}
[ -x "$APK" ] || APK=$(command -v apk) || die "no apk-tools v3; run tools/mkapk.sh --get-apk, or set APK="
url=${FEED_URL:-$(sed -n 's/^OXIDAIR_FEED_URL:=//p' "$top/packaging/openwrt/$pkg/Makefile")}

[ -n "$url" ] || die "no feed address: Set OXIDAIR_FEED_URL in the Makefile, or FEED_URL="
[ -r "$pub" ] || die "no public key $pub: Make a key pair, or set FEED_PUBLIC_KEY="

out=$1; shift
[ ! -e "$out" ] || [ -d "$out" ] || die "$out is not a folder"
[ ! -d "$out" ] || [ -z "$(ls -A "$out")" ] || die "$out is not empty"
umask 022
mkdir -p "$out"; out=$(cd "$out" && pwd)

for dir; do
	set -- "$dir"/${pkg}_*.apk
	[ -f "$1" ] || die "no ${pkg}_*.apk in $dir"
	for f; do
		n=$(basename "$f" .apk)
		arch=${n#"${pkg}"_*-r[0-9]*_}   # the version ends in -r<number>
		[ "$arch" != "$n" ] || die "no arch in the name of $f"
		[ ! -e "$out/$arch/${f##*/}" ] || die "${f##*/} is in two apk dirs"
		mkdir -p "$out/$arch"
		install -m 644 "$f" "$out/$arch/"
	done
done

mkdir "$out/keys"
install -m 644 "$pub" "$out/keys/$pkg.pem"
for d in "$out"/*/; do
	d=${d%/}; arch=${d##*/}
	[ "$arch" != keys ] || continue
	# --allow-untrusted: the packages are unsigned, the index is what is signed.
	# apk's default file name is ${name}-${version}.apk, so the index says ours
	(cd "$d" && "$APK" mkndx --allow-untrusted --pkgname-spec '${name}_${version}_${arch}.apk' \
		--output packages.adb --sign-key "$key" ./*.apk) || die "no index for $arch"
	# The key must belong to the public one, or no AP accepts the feed.
	# --keys-dir is looked up from the root folder, so it must be absolute
	"$APK" verify --keys-dir "$out/keys" "$d/packages.adb" >/dev/null ||
		die "FEED_SIGNING_KEY does not belong to $pub"
done

: > "$out/.nojekyll"   # GitHub Pages: serve the files as they are
cat > "$out/index.html" <<EOF
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Oxidair package feed</title>
<h1>oxidair package feed</h1>
<p>For OpenWrt 25.12 or later. Run on the access point:</p>
<pre>
wget -O /etc/apk/keys/$pkg.pem $url/keys/$pkg.pem
echo "$url/\$(cat /etc/apk/arch)/packages.adb" &gt; /etc/apk/repositories.d/$pkg.list
apk update
apk add $pkg
</pre>
<p>Upgrade:</p>
<pre>
apk update
apk upgrade $pkg
</pre>
</html>
EOF
echo "feed in $out: $(ls "$out"/*/*.apk | wc -l) packages"
