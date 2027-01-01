#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the installer bundle. By default build every supported CPU.
set -eu
cd "$(dirname "$0")/.."
[ "$#" -gt 0 ] || set -- x86_64 aarch64 armv7 mips mipsel
for cpu; do
	tools/cross.sh "$cpu"
	echo "built oxidair-$cpu"
done
cp packaging/install.sh packaging/architectures dist/openwrt/
rm -rf dist/openwrt/files && cp -R packaging/files dist/openwrt/files
echo "installer bundle: dist/openwrt/"
