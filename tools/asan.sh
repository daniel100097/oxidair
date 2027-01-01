#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Exercise parsers, wire formats and the recorded cases with AddressSanitizer.
# Passing --target explicitly keeps the instrumentation out of proc macros.
set -eu
cd "$(dirname "$0")/.."
export RUSTFLAGS='-Zsanitizer=address'
exec cargo +"${OXIDAIR_TOOLCHAIN:-nightly-2026-12-31}" test \
	--workspace --lib --locked --no-fail-fast --target x86_64-unknown-linux-gnu \
	--target-dir "${CARGO_TARGET_DIR:-target}/asan" -Zbuild-std -- \
	parse decode golden packet:: url:: malformed hostile
