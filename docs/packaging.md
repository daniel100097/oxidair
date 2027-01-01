## Packages for OpenWrt

OpenWrt 25.12 and later use apk-tools 3 and `.apk` packages. OpenWrt 23.05
and 24.10 use opkg and `.ipk` packages. Check `cat /etc/apk/arch` or
`opkg print-architecture` on the AP before choosing a file. The firmware
can be 32-bit even on a 64-bit processor.

### No feed yet

Oxidair has no package feed, no address for one and no signing key. The feed
of unifi-openwrt is not ours: Remove its line and its key when you come from
there ([how](upgrading.md#coming-from-unifi-openwrt)). `tools/mkfeed.sh`
builds a feed once there are [a key and an address](#build-the-feed).

apk pins a package installed from a file to that file: `apk upgrade` then says
OK and changes nothing. Install the next file in the same way.

A system upgrade removes every added package. Install Oxidair again after it.
The settings and the adoption are on sysupgrade's keep list.
[Until then the guest WLANs are off](#an-openwrt-update).

### Cross-compile the static binaries

On an x86-64 Linux workstation, from the top of the source tree, build
the toolchain image once. The second command builds all five binaries,
the installer and its files under `dist/openwrt/`. Keep the whole directory
together, including the `architectures` table.

```sh
docker build -t oxidair-build - < tools/build.Dockerfile
docker run --rm -v "$PWD:/src" oxidair-build
```

The bind mount lets the container write `target/` and `dist/` as root. To run
as your own user, add `--user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/tmp/cargo`
before the image name. Cargo needs network access to fetch the locked crates.
For repeated builds, mount a writable cache at `CARGO_HOME`.

With Rust nightly-2026-12-31 (including rust-src), cargo-zigbuild 0.25.1,
Zig 0.14.1 and GNU binutils already installed, run `tools/build.sh` directly.
For a single family use e.g. `tools/build.sh mipsel`. Cargo uses `Cargo.lock`.
The release build compiles the standard library and omits backtraces.
On panic the daemon logs the source file and line, then aborts. The log
omits the panic message, which could contain private data. Tests retain
panic diagnostics.

[The architecture table](../packaging/architectures) maps 20 OpenWrt package
architectures to these binaries. Every package contains just one.

| Binary suffix | Minimum used by the static build |
| --- | --- |
| `mips`, `mipsel` | MIPS32 release 1, big or little endian respectively, o32 soft float. Rust, ring and Zig's musl must all target release 1. |
| `armv7` | ARMv7-A, base EABI, VFPv3-D16 or better. The Rust target does not require NEON. ring checks the kernel's hardware capabilities before using NEON assembly. |
| `aarch64` | 64-bit ARMv8-A |
| `x86_64` | 64-bit x86 |

With qemu-user 10.0.13 alongside the build tools, run the workspace tests
on the 32-bit targets with `tools/cross.sh mips test`, `tools/cross.sh mipsel test`
and `tools/cross.sh armv7 test`. These use QEMU's 4Kc and Cortex-A9 with NEON
disabled. Older QEMU versions can hang during interface enumeration on
big-endian MIPS. A CPU model exercises the instruction set and ABI. It cannot test
a router's drivers, free flash or guest isolation.

### Check a release build

From the repository root on x86-64 Linux, run the workspace checks and
the parser tests under AddressSanitizer. The sanitizer uses the nightly
toolchain above. The dependency check uses cargo-deny 0.22.3 and a current
RustSec advisory database.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo deny --config tools/deny.toml --locked --workspace check
tools/asan.sh
```

Check the duplicate dependency warnings as well. A single crate at two
versions can cost space on the router. Review licensing for the whole
distribution, including the standard library and C code.

### Size and memory

At revision `47e66e1`, `wc -c` on the static release binaries built with
`tools/build.sh` gave 5,239,464 bytes for `oxidair-mips` and 4,803,336 bytes
for `oxidair-x86_64`. These counts exclude the installer, configuration and
dependencies.

On the D-Link DAP-X1860 A1 (MIPS, both radios in use) the daemon used about 5 MB
of resident memory.

In an isolated x86-64 Linux container the daemon used 1,472 KiB of
resident memory at startup. This was the median of three readings of
`VmRSS` in `/proc/<pid>/status` two seconds after starting that build.
The SSH adoption listener ran on loopback. Periodic health checks were
off and the device was unadopted. This measurement gives no minimum RAM size
for a router running Wi-Fi and serving clients.

### Package the binaries

```sh
tools/mkapk.sh --get-apk   # once on x86-64, if apk-tools 3 is missing
tools/mkapk.sh             # all 20 APKs in dist/apk/
tools/mkapk.sh arm_cortex-a15_neon-vfpv4   # or just this architecture
IPKG_BUILD=/path/to/openwrt/scripts/ipkg-build tools/mkapk.sh --ipk
```

`tools/mkapk.sh` needs apk-tools 3 with `mkpkg` (the `apk` on OpenWrt devices
lacks it). It looks at `$APK`, then `~/.local/opt/apk-tools/bin/apk`, then `apk`
in `PATH`. `--get-apk` downloads Alpine's `apk-tools-static` and checks it against
the Alpine package index before installing it.

For IPKs, use GNU tar and OpenWrt's `scripts/ipkg-build` from the buildroot
or ImageBuilder. The same optional architecture arguments follow `--ipk`.
These packages go to `dist/ipk/`. The standalone builds are unsigned.
Set `OUT` to change the destination, `SOURCE_DATE_EPOCH` to fix file times,
and `VERSION` to override the version from the package Makefile for testing.
With both tools available, run `tools/package_test.sh` to check the package
contents and `tools/install_test.sh` to check manual binary selection.

### Install a package file

Copy the package for your arch to the device. On 23.05 and 24.10, run
`opkg update` and `opkg install ./oxidair_*.ipk`. On 25.12 and later:

```sh
apk update
apk add --allow-untrusted ./oxidair_*.apk
```

`--allow-untrusted` is needed because the package is not signed with a key in
`/etc/apk/keys`. apk installs the dependencies (`hostapd-utils`, `kmod-nft-bridge`, `kmod-veth`,
`iw`, `nftables`) from the OpenWrt repositories, so run `apk update` first.

For a test build with the **same version** as the installed package, keep
a copy of the previous package file as well. On 23.05 and 24.10, use
`opkg --force-reinstall install ./oxidair_*.ipk` for each replacement.
On 25.12, `apk add --allow-untrusted ./oxidair_*.apk` also replaces
a different build of the same version. Keep just the intended file in the
current directory. Both builds use the same UCI config and state directory.

**Installing offline.** The package file alone will fail if any dependency is
missing. Install the dependencies while the AP is online, or bring the missing
packages and their dependencies on a computer connected by cable. Use the
AP's architecture and exact OpenWrt build, including the kernel build for
`kmod-*`. Put only the verified files for this AP in one directory and run
`apk add --no-network --allow-untrusted ./*.apk` there. On OpenWrt 23.05 and
24.10, use `opkg install ./*.ipk` with packages built for that release.
Leave the installed `wpad` in place until the AP can reach the feeds again.

After installing, the service is installed but does nothing: `option enabled '0'` in
`/etc/config/oxidair` is the default. To see which UniFi models suit the AP, run:

```sh
oxidair -ap local -mac "$(cat /sys/class/net/br-lan/address)" -suggest
```

Then turn it on:

```sh
uci set oxidair.main.model='<code from the list>'
uci set oxidair.main.inform_url='http://192.168.1.1:8080/inform'   # your controller
uci set oxidair.main.enabled='1'; uci commit oxidair
/etc/init.d/oxidair start
```

and click Adopt in the UniFi controller. Logs: `logread -e oxidair`. If something is
missing, `oxidair -doctor` checks the setup ([Check your setup](setup.md#check-your-setup)).

A full hostapd is recommended (802.11k/v, runtime deny list), but the
package does not require one. Every wpad/hostapd variant, basic or full, provides the
same virtual names, so a dependency could only name one concrete variant. That would
choose the TLS library for you and would conflict with the `wpad-basic-*` that images
ship. If a basic variant is installed, the install script says so and names
[the command](#the-full-wpad).

Optional extras include `usteer` (band steering), `alsa-utils` (Locate beep),
`snmpd` and `ethtool` (additional Ethernet port counters). For traffic shaping
see [Requirements](setup.md#requirements-in-detail). Without working `tc` and IFB,
rate limits use nftables policing.

The package keeps `/etc/config/oxidair` as a conffile. It adds
`/etc/oxidair` (adoption state, including the device key) and the link
`/etc/unifi-openwrt` to sysupgrade's keep list, so an upgraded AP stays adopted,
and the script that [switches the guest WLANs off](#an-openwrt-update) when the program is missing.

### The full wpad

```sh
sh /usr/lib/oxidair/full-wpad.sh
```

[This script](../packaging/files/usr/lib/oxidair/full-wpad.sh) puts `wpad-mbedtls` in the
place of `wpad-basic-mbedtls`, and the same for wolfssl, openssl and the `hostapd-basic-*`
packages. It also installs one again that does not run, and a missing one. Use a cable: The
Wi-Fi is off for a minute or two. It runs in the background, so it goes on when the SSH session
ends. Type it again to watch it, or look at `logread -e oxidair`.

1. **Download.** The package lists, the new package, what it needs and the router does not
   have, and the old package for the way back. Each file is checked against the signed
   lists. A download that stands still for a minute is ended and tried again. A feed that
   does not answer does no harm when none of these files is in it. Up to here nothing has
   changed.
2. **Copy for the way back.** The old package goes to the flash, in
   `/usr/lib/oxidair/wpad-back`.
3. **Exchange.** From here on no network is needed. The script starts `hostapd`, runs `wifi up`
   and waits up to two minutes until as many radios are up as before. Otherwise the old
   package comes back.
4. Oxidair restarts and uses what the new one can do. The copy is deleted.

| | apk (25.12 and later) | opkg (23.05, 24.10) |
|---|---|---|
| Download | `apk fetch` into a cache directory of its own, with the names that `apk add --simulate` lists, then `apk verify` for each | `opkg --cache` with `install --download-only`, and `opkg download`. A second pass must find all files there and correct |
| Exchange | One transaction, `apk --no-network add wpad-mbedtls '!wpad-basic-mbedtls'`. The download has to come first: apk removes the old package before it loads the new one | `opkg remove`, then `opkg install` with the same cache. `opkg install ./file.ipk` is no way without a network: With the same version in its lists opkg downloads it again |

What can go wrong:

| What | What happens |
|---|---|
| The download fails, or the router has no internet | Nothing is changed. Exit code 1 |
| Less than 3072 kB of flash space or 16 MB of memory are free | It does not start |
| UniFi has just sent new settings and they are not confirmed yet | It does not start |
| Another `opkg` or `apk` runs, for example of the page in LuCI | It waits up to a minute for it |
| The flash gets full in the middle, the new one does not start, or a radio stays off with it | The old package comes back from the files. Exit code 1 |
| A power cut in the middle | At the next start, before the network and the Wi-Fi, `oxidair-early` puts the old package back from its copy on the flash, without a network. When the package manager cannot do it, because the cut has damaged its list of packages, the files are unpacked without it. Then run the script again |
| Neither of them starts | Exit code 2. The copy stays, and each start of the router tries it again |

### The package unifi-openwrt

Oxidair replaces the package `unifi-openwrt` and cannot be installed next to it.
[What to type](guide.md#coming-from-unifi-openwrt). This is what happens:

| | apk (25.12 and later) | opkg (23.05, 24.10) |
|---|---|---|
| In the package | `depends: !unifi-openwrt` | `Conflicts`, `Replaces` and `Provides: unifi-openwrt` |
| To type | `'!unifi-openwrt'` after the file. Without it apk stops and changes nothing, because the old package is on its list of wanted packages | Nothing more |
| Order | The old package is stopped and removed first, then the new one installed, in one call | The same |
| To go back | `apk add --allow-untrusted ./unifi-openwrt_*.apk '!oxidair'` | `opkg remove oxidair`, then install the old file. The old package does not know ours: Installed next to it, it starts disabled, with default settings |

[takeover.sh](../packaging/files/usr/lib/oxidair/takeover.sh) does the rest (and
[remove.sh](../packaging/files/usr/lib/oxidair/remove.sh) switches the guest WLANs off
before a removal, with [guests-off.sh](../packaging/files/usr/lib/oxidair/guests-off.sh)). It
runs after installing (`run`), at boot before the network starts (`boot`) and
before removal (`back`). Each step can be repeated, so a power cut in between
is made good at the next boot.

- **One daemon at a time.** It waits until the old daemon and the old mesh
  watchers have ended, 20 seconds at most, and then ends them itself. The
  service also refuses to start while a service `unifi-openwrt` runs.
- **Settings.** `/etc/config/unifi-openwrt` is moved to `/etc/config/oxidair`.
  A copy would start the old daemon at once on the way back, next to ours.
- **State.** The timer of a change that is not confirmed yet, its files and
  the login page for guests go on through the update and use the old paths.
  So `/etc/oxidair` and `/var/run/oxidair` are links to the old directories at first.
  At the next boot, before anything runs, `/etc/unifi-openwrt` is moved to
  `/etc/oxidair` and remains as a link.
- **An unconfirmed change.** The daemon takes the running timer over as after
  any restart: The change is confirmed, or the timer puts the saved files back.
  Nobody can confirm a change to the timer of release 0.6.1 or earlier. `takeover.sh`
  puts the saved files back at once, and the daemon plans the change again.
- **Guests.** The rules stay in the kernel while no daemon runs. Nobody can
  log in for these seconds.
- **Restored backups.** A backup of an AP with unifi-openwrt is taken over
  at the next boot.

On the way back the old version does not know a timer of Oxidair. It restores
the files from before an unconfirmed change at once, and Wi-Fi restarts.

### Upgrade from a file, and remove

Read [Upgrading](upgrading.md) first. Reboot after removal.

```sh
apk add --allow-untrusted ./oxidair_<newer>.apk   # upgrade; a running daemon restarts
apk del oxidair                                    # stops and disables the service
rm -rf /etc/oxidair                                # optional: forget the adoption state
```

Installing the same revision can do nothing. For a test upgrade use
a higher local revision, for example `VERSION=0.6.1-r2 tools/mkapk.sh x86_64`.
To go back, keep a verified copy of the previous package and a backup of
the config and state. On opkg use `opkg --force-downgrade install ./old.ipk`.
On apk use `apk add --allow-untrusted ./old.apk` with that local file.
Check the installed version and daemon after either change. The service can
restart and apply saved settings, which can interrupt Wi-Fi.

An upgrade keeps an edited `/etc/config/oxidair`, also when a power cut ends it
halfway: Install the same file again then. Look for new defaults
in `oxidair.apk-new` (`oxidair-opkg` on older OpenWrt). Without
entries for `mesh_downlink` and `scan_neighbors`, the service uses `0` and `1`
respectively. Removal keeps an edited config and the adoption state. Check
the config before reinstalling, as an enabled service can start again.

Removing the package leaves the Wi-Fi settings the controller applied in
`/etc/config/wireless` as they are, with one exception: It switches the guest
WLANs off and reloads Wi-Fi once. Nobody would load their rules after the next
start, and guests would have your network. The output says how to switch them on
all the same. A change that nobody has confirmed yet is taken back before that.
Oxidair switches the guest WLANs on again when it is installed and applies the
settings. An upgrade leaves them on, and so does `--force-downgrade`. The way
back to unifi-openwrt is a removal too, and so is `opkg --force-reinstall`: The
guest WLANs are off for a minute or two then. Forget the device in the UniFi controller when it does not come back.

A removal also takes away the logins that UniFi made on the router (Device SSH
Authentication). They have all rights, and nobody would change them any more.
`root` and your own accounts stay. Oxidair makes them again when it is back.

**A service that is only stopped or disabled leaves the guest WLANs on.** Their
rules stay until the AP restarts. After a restart without the daemon guests are
not kept out of your network any more. Switch the guest WLANs off in UniFi first.

### An OpenWrt update

`sysupgrade` deletes the package and keeps the files on its list. Without the
program nobody loads the rules for the guests, and their WLANs would be on the
air as ordinary ones. So the package leaves a copy of
[guests-off.sh](../packaging/files/usr/lib/oxidair/guests-off.sh) as
`/etc/init.d/oxidair-guests` (START=19, before the network). The copy and its
link in `/etc/rc.d` are on the keep list. At each start it looks for
`/usr/bin/oxidair` and `/usr/bin/uow`:

- **One of them is there:** It does nothing, whether the service runs or not.
  A file that is empty or not executable does not count, as after a power cut
  in the middle of an installation.
- **None is there:** It switches the guest WLANs off in `/etc/config/wireless`,
  as a removal does, and takes their lines out of the timetable. Other WLANs
  stay as they are. It also removes the wireless uplink and the WLAN for mesh
  children, because their watchers are gone too: An AP without a cable
  needs one until the package is back. The system log says at each start why
  the guest Wi-Fi is off.

When Oxidair is installed again it applies its settings and the guest WLANs come
back with their rules. A backup restored on another router works the same way.

- No package owns the copy. It lies there when the package comes back, and apk
  would leave an old one in place and put the new one beside it as `.apk-new`.
  The package writes it after each installation and upgrade, and deletes it
  with its link before a removal.
- The keep list belongs to the package, so it is gone after the update. With a second OpenWrt
  update before Oxidair is installed again, the adoption is lost. The guest
  WLANs stay off.
- An update in the middle of a change that nobody has confirmed: The new settings
  stay, without their guest WLANs. Switching these off is a later edit, so the
  daemon does not put the files from before the change back. It checks the present
  settings instead, and `oxidair -doctor` reports `FAIL  rollback` until
  `/etc/oxidair/failed-rollback` is removed.
- `sysupgrade -n` keeps nothing, so there is nothing to do.
- To switch the guest WLANs on without Oxidair, first run
  `/etc/init.d/oxidair-guests disable`. They are then ordinary WLANs of their network.

If oxidair was installed earlier with `dist/openwrt/install.sh`, the package
takes over `/usr/bin/oxidair`, `/etc/init.d/oxidair` and
`/etc/init.d/oxidair-early`. apk protects files under
`/etc`, so an existing `/etc/config/oxidair` that differs from the packaged one is
kept, and the package's version is saved next to it as `.apk-new`.

### Build the feed

```sh
tools/build.sh && tools/mkapk.sh
FEED_SIGNING_KEY=<private key> tools/mkfeed.sh <outdir> dist/apk [<older apk dir>...]
tools/mkfeed_test.sh      # tests mkfeed.sh with made-up packages and a throwaway key
```

`tools/mkfeed.sh` writes a folder of static files: Per arch the packages and a signed
index `packages.adb`, the public key in `keys/`, and an `index.html`. Every apk dir given
stays in the feed, so older versions can be kept. The output folder must be new or empty.

Only the index is signed. It carries the hash of every package, so apk refuses a package
that was changed after signing, and an index signed with another key. The signing key is
a private key kept off the repository. The public key goes into the package as
`/etc/apk/keys/oxidair.pem`, below `packaging/files`, or in `FEED_PUBLIC_KEY=`. `mkfeed.sh`
stops when there is none, and when the two do not belong together.

Put the feed's address into `OXIDAIR_FEED_URL` in the package Makefile, or set
`FEED_URL=` to try a feed elsewhere.

### OpenWrt SDK

`packaging/openwrt/oxidair/Makefile` is the recipe for OpenWrt's own build
system. It builds only `--bin oxidair` from `crates/oxidair` with the workspace
lockfile, with OpenWrt's Rust compiler, target libraries and linker.

**The SDKs of 24.10 and 25.12 cannot build it: their Rust is too old.** Oxidair
needs Rust 1.98.0 or later. 24.10.8 has 1.90.0 and 25.12.7 has 1.96.0, and the
build ends with `use of unstable library feature`. Use the
[static builds](#cross-compile-the-static-binaries) for these releases.
OpenWrt's development version has 1.99.1, in the build system instead of
the packages feed. The recipe knows both places.

In a buildroot or SDK with a new enough Rust:

```sh
echo "src-link oxidair $PWD/../oxidair/packaging/openwrt" >> feeds.conf.default
./scripts/feeds update base packages oxidair
./scripts/feeds install oxidair
cat > .config <<'CONFIG'
CONFIG_PACKAGE_oxidair=m
CONFIG_PACKAGE_wpad-mbedtls=m
# CONFIG_ALL is not set
CONFIG
make defconfig
grep -x CONFIG_PACKAGE_oxidair=m .config   # no output: nothing would be built
make package/oxidair/compile V=s
# result: bin/packages/<arch>/oxidair/oxidair-<version>.apk
```

- The feed `base` has `hostapd-utils`. Without it the SDK only warns that this
  package does not exist, and goes on.
- `hostapd-utils` can only be selected next to a `wpad` or `hostapd` variant,
  so one is selected here. It does not become a dependency of Oxidair.
  Without a variant `make` reports success and builds nothing.
- Without the line `CONFIG_ALL` the SDK also builds the 20 other variants of
  hostapd. It packs all kernel modules the first time in any case, which
  takes longer than Oxidair itself.
- The program is linked to OpenWrt's C library, not static. Install it only on the
  release whose SDK built it.
- For MIPS32 release 1 use the static builds, since the default Rust MIPS
  target assumes release 2.
- The development version builds Rust's library so that a panic ends the program at once
  (`RUST_PANIC_IMMEDIATE_ABORT`). Then the log does not say where it happened.

By default the Makefile builds the source tree it sits in. Set `OXIDAIR_SRC_DIR=` to build
another checkout. For a published feed, switch to the commented `PKG_SOURCE_*` lines.
Its dependencies are `hostapd-utils`, `kmod-nft-bridge` and `kmod-veth`. `iw` and `nftables` come
with default images and are left out, because Kconfig cannot express "iw or iw-full".

## Tested

On real hardware (D-Link DAP-X1860 A1, OpenWrt 23.05.3 and 24.10.8): installing the package, updating it
four times, and an OpenWrt update with the package installed again after it.

In containers and virtual machines with OpenWrt 25.12.7,
24.10.8 and 23.05.6 (x86/64), with unifi-openwrt 0.6.1 as the old package:
Taking it over, a boot cut off after each step of it, the package once more,
the way back with changed settings, Oxidair again, an upgrade and a removal with
guest WLANs (`tools/package_test.sh`). In virtual machines also the change with
simulated phones, one of them a guest who had logged in: No Wi-Fi restart, and the
settings stayed the same. Guests had no internet while the new daemon started.
An OpenWrt update was run with `sysupgrade` in virtual machines, with simulated
radios and phones: 23.05.6, 24.10.8 and 25.12.7 each to the same version, and
24.10.8 to 25.12.7. `tools/update_test.sh` repeats its steps in containers.
The same packages were installed, upgraded, taken over and removed on root
file systems of the three releases for ARM64, ARMv7 and both MIPS byte orders, with
the processor emulated.

The SDK recipe was built on x86/64 in the SDKs of 25.12.7 and 24.10.8, without a
network and with Rust 1.101.0 in place of their own. The packages were installed and
started there. The SDK of OpenWrt's development version of 2026-12-31 built it with its
own Rust 1.99.1. That package was only unpacked and its program started on 25.12.7.
A feed was tested with unifi-openwrt only.
