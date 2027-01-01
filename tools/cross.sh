#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# One musl target. Release and QEMU tests must agree on CPU, ABI and libc.
set -eu
export LC_ALL=C
cd "$(dirname "$0")/.."
cpu=${1:?expected a CPU}
mode=${2:-build}
toolchain=${OXIDAIR_TOOLCHAIN:-nightly-2026-12-31}
[ "$(rustc +"$toolchain" -V)" = 'rustc 1.103.0-nightly (528ecff3e 2026-12-30)' ] &&
[ "$(cargo-zigbuild --version)" = 'cargo-zigbuild 0.25.1' ] &&
[ "$(zig version)" = 0.14.1 ] || {
	echo 'Wrong build tools. See docs/packaging.md.' >&2
	exit 1
}

# Have Zig supply musl even for targets with precompiled Rust libraries.
# Build std with the application's CPU flags (the distributed MIPS std
# would require release 2 instructions).
export RUSTFLAGS='-Ctarget-feature=+crt-static -Clink-self-contained=no -Crelocation-model=static'
case "$cpu" in
	mips|mipsel)
		target=$cpu-unknown-linux-musl
		# LLVM enables r2 in the target spec even with -Ctarget-cpu=mips32.
		# The linker flag covers Zig's libc, CFLAGS covers ring.
		RUSTFLAGS="$RUSTFLAGS -Ctarget-cpu=mips32 -Ctarget-feature=-mips32r2 -Clink-arg=-mcpu=mips32"
		export "CFLAGS_${cpu}_unknown_linux_musl=-mcpu=mips32"
		runner="qemu-$cpu -cpu 4Kc" ;;
	armv7)
		target=armv7-unknown-linux-musleabi
		# Base EABI, no NEON requirement. ring checks HWCAP before
		# calling its NEON assembly. Test without that capability.
		export CFLAGS_armv7_unknown_linux_musleabi=-march=armv7a
		runner='qemu-arm -cpu cortex-a9,neon=off' ;;
	aarch64) target=aarch64-unknown-linux-musl; runner=qemu-aarch64 ;;
	x86_64) target=x86_64-unknown-linux-musl; runner= ;;
	*) echo "Unknown CPU: $cpu" >&2; exit 1 ;;
esac
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/target"}
export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-"$CARGO_TARGET_DIR/zig"}
case "$mode" in
	test)
		# Newer QEMU pairs NEON with the second VFP register bank.
		# Disable both to exercise the VFPv3-D16 baseline.
		if [ "$cpu" = armv7 ]; then
			case "$(qemu-arm --version | head -1)" in
				"qemu-arm version "[0-9].*) ;;
				*) runner="$runner,vfp-d32=off" ;;
			esac
		fi
		var=$(echo "$target" | tr 'a-z-' 'A-Z_')
		[ -z "$runner" ] || export "CARGO_TARGET_${var}_RUNNER=$runner" "OXIDAIR_TEST_RUNNER=$runner"
		# The portal test scans a bounded map 200,000 times. Optimise
		# this path under emulation, keeping test assertions enabled.
		exec rustup run "$toolchain" cargo-zigbuild test --workspace --lib --bins --tests --locked --no-fail-fast \
			--config profile.test.package.oxidair.opt-level=1 --config profile.test.package.oxidair-base.opt-level=1 \
			--target-dir "$CARGO_TARGET_DIR/test-$cpu" --target "$target" -Zbuild-std=std,panic_unwind,test ;;
	build)
		# The release panic hook reports file and line before aborting.
		# Omit the build machine's directory names from the report.
		export CARGO_PROFILE_RELEASE_TRIM_PATHS=all
		RUSTFLAGS="$RUSTFLAGS -Zlocation-detail=file,line"
		cargo +"$toolchain" zigbuild --release --locked --bin oxidair --target "$target" \
			-Zbuild-std=std,panic_abort -Zbuild-std-features=
		bin=$CARGO_TARGET_DIR/$target/release/oxidair
		elf=$(readelf -hlAd "$bin")
		if echo "$elf" | grep -Eq 'INTERP|NEEDED'; then
			echo "Dynamic executable: $bin" >&2
			exit 1
		fi
		case "$cpu" in
			mips*) echo "$elf" | grep -qx 'ISA: MIPS32'
				echo "$elf" | grep -qx 'FP ABI: Soft float' ;;
			armv7) echo "$elf" | grep -q 'Version5 EABI, soft-float ABI'
				echo "$elf" | grep -q 'Tag_FP_arch: VFPv3-D16' ;;
		esac
		install -Dm755 "$bin" "dist/openwrt/bin/oxidair-$cpu" ;;
	*) echo 'Expected build or test' >&2; exit 1 ;;
esac
