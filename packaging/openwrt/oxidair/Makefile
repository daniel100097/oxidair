# SPDX-License-Identifier: GPL-2.0-or-later
#
# OpenWrt package for Oxidair: adopt an OpenWrt access point into a
# UniFi Network controller as a UniFi AP model.
#
# Build it in the OpenWrt SDK (or a buildroot) with the feeds base and
# packages and Rust 1.98 or later; see docs/packaging.md.
#
# Source: by default the source tree this Makefile sits in (three levels up:
# packaging/openwrt/oxidair/ -> repository root), so a feed line
#   src-link oxidair /path/to/oxidair/packaging/openwrt
# builds the checkout as it is. Override with OXIDAIR_SRC_DIR=/path/to/tree.
# Once there is a public release, switch to the PKG_SOURCE_* lines below.

include $(TOPDIR)/rules.mk

PKG_NAME:=oxidair
PKG_VERSION:=0.6.1
PKG_RELEASE:=1

# PKG_SOURCE_PROTO:=git
# PKG_SOURCE_URL:=<address of the repository>
# PKG_SOURCE_VERSION:=v$(PKG_VERSION)
# PKG_MIRROR_HASH:=skip

PKG_MAINTAINER:=
PKG_LICENSE:=GPL-2.0-or-later
PKG_LICENSE_FILES:=LICENSE

# OpenWrt's development version has Rust in the build system. 24.10 and 25.12
# have it in the packages feed
OXIDAIR_RUST_MK:=$(wildcard $(INCLUDE_DIR)/rust-package.mk)
PKG_BUILD_DEPENDS:=$(if $(OXIDAIR_RUST_MK),,rust/host)
# The program brings Rust's library along instead of needing the package libstd-rust
RUST_PREFER_DYNAMIC:=0
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

# The address of the signed feed (tools/mkfeed.sh reads it). There is none yet
OXIDAIR_FEED_URL:=

OXIDAIR_SRC_DIR?=$(realpath $(CURDIR)/../../..)

include $(INCLUDE_DIR)/package.mk
include $(or $(OXIDAIR_RUST_MK),$(TOPDIR)/feeds/packages/lang/rust/rust-package.mk)

define Package/oxidair
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  TITLE:=Adopt this access point into a UniFi controller
  # Runtime needs (besides base: uci, ubus, jsonfilter, iw, nftables):
  #  hostapd-utils   hostapd_cli for the runtime client deny list
  #  kmod-nft-bridge per-client rate limits (nftables on the bridge)
  #  kmod-veth       802.11r key exchange with UniFi APs (the relay's bridge port)
  # A *full* hostapd/wpad (wpad-mbedtls, wpad-wolfssl, wpad-openssl, or the
  # hostapd-* equivalents) is recommended but deliberately not a dependency:
  # every variant, basic and full, provides the same virtual names (hostapd,
  # wpad-*-any), so there is no name that means "full"; naming one concrete
  # variant would pick the TLS library for the user and conflict with the
  # wpad-basic-* that images ship by default. The daemon works with a basic
  # wpad (falling back to ubus del_client for blocking) and the post-install
  # script says when a basic variant is installed and how to swap it.
  # iw and nftables are not listed because iw-full and nftables-json are
  # alternatives a Kconfig select cannot express; both come with default
  # images (tools/mkapk.sh lists them, apk resolves virtual names).
  DEPENDS:=$(RUST_ARCH_DEPENDS) +hostapd-utils +kmod-nft-bridge +kmod-veth
  # The package's former name. opkg and apk refuse to install next to it. OpenWrt
  # writes CONFLICTS for opkg only, and takes an extra dependency for apk only
  # with a version. Packages of tools/mkapk.sh also replace it
  CONFLICTS:=unifi-openwrt
  EXTRA_DEPENDS:=$(if $(CONFIG_USE_APK),!unifi-openwrt (>0))
endef

define Package/oxidair/description
  A daemon that makes an OpenWrt access point adopt into a UniFi Network
  controller as a UniFi AP model and applies the controller's Wi-Fi settings
  through UCI. Disabled until enabled in /etc/config/oxidair.
  Optional: usteer (band steering), alsa-utils (Locate beep), snmpd.
endef

define Package/oxidair/conffiles
/etc/config/oxidair
endef

ifeq ($(PKG_SOURCE_PROTO),)
define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/packaging
	$(CP) $(OXIDAIR_SRC_DIR)/Cargo.toml $(OXIDAIR_SRC_DIR)/Cargo.lock \
		$(OXIDAIR_SRC_DIR)/crates $(PKG_BUILD_DIR)/
	$(CP) $(OXIDAIR_SRC_DIR)/packaging/files $(PKG_BUILD_DIR)/packaging/
	-$(CP) $(OXIDAIR_SRC_DIR)/LICENSE $(PKG_BUILD_DIR)/
endef
endif

# The feed defaults to unwind and cargo install would also build the
# workstation tools. Use the daemon's release profile and binary alone.
CARGO_PKG_VARS+= CARGO_PROFILE_RELEASE_PANIC=abort
# The development version adds --offline, for crates in a source archive
CARGO_PKG_ARGS:=--locked

define Build/Compile
	$(call Build/Compile/Cargo,crates/oxidair,--bin oxidair)
endef

define Package/oxidair/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib/oxidair $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/oxidair $(1)/usr/bin/oxidair
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packaging/files/etc/init.d/oxidair $(1)/etc/init.d/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packaging/files/etc/init.d/oxidair-early $(1)/etc/init.d/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packaging/files/usr/lib/oxidair/*.sh $(1)/usr/lib/oxidair/
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/packaging/files/etc/config/oxidair $(1)/etc/config/
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packaging/files/lib/upgrade/keep.d/oxidair $(1)/lib/upgrade/keep.d/
	# The page in LuCI. Without LuCI nobody reads these files
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d $(1)/usr/share/rpcd/acl.d $(1)/www/luci-static/resources/view/oxidair
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packaging/files/usr/share/luci/menu.d/oxidair.json $(1)/usr/share/luci/menu.d/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packaging/files/usr/share/rpcd/acl.d/oxidair.json $(1)/usr/share/rpcd/acl.d/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packaging/files/www/luci-static/resources/view/oxidair/status.js $(1)/www/luci-static/resources/view/oxidair/
endef

# Runs after OpenWrt's default_postinst (which enables the init script at
# boot and starts it; with option enabled '0', the default, start does
# nothing). tools/mkapk.sh copies this block into its packages, so keep it
# plain sh ($$ is make's escape for $).
define Package/oxidair/postinst
#!/bin/sh
# What the package unifi-openwrt left, before there is a directory of our own
taken=
[ -n "$${IPKG_INSTROOT}" ] || ! /usr/lib/oxidair/takeover.sh run || taken=1
mkdir -p "$${IPKG_INSTROOT}/etc/oxidair/state"
chmod 700 "$${IPKG_INSTROOT}/etc/oxidair" "$${IPKG_INSTROOT}/etc/oxidair/state"
# The settings from before an upgrade with opkg, see prerm. Usually nothing changes
[ -n "$${IPKG_INSTROOT}" ] || [ ! -s /etc/oxidair/config.upgrade ] || mv /etc/oxidair/config.upgrade /etc/config/oxidair
# What an OpenWrt update leaves behind when it deletes the package. It lies there
# when the package comes back, so it is a copy and no file of the package: apk
# would keep the old one and put the new one beside it
g="$${IPKG_INSTROOT}/etc/init.d/oxidair-guests"
cp "$${IPKG_INSTROOT}/usr/lib/oxidair/guests-off.sh" "$$g.new" && chmod 755 "$$g.new" && sync && mv "$$g.new" "$$g" && \
	ln -sf ../init.d/oxidair-guests "$${IPKG_INSTROOT}/etc/rc.d/S19oxidair-guests" || \
	echo "oxidair: $$g could not be written. Is the flash full?"
[ -z "$${IPKG_INSTROOT}" ] || exit 0
# A power cut during the installation can leave the config empty. opkg and apk
# keep such a file the next time and put the new one beside it
[ -s /etc/config/oxidair ] || for f in /etc/config/oxidair-opkg /etc/config/oxidair.apk-new; do
	[ ! -s "$$f" ] || mv "$$f" /etc/config/oxidair
done
# OpenWrt enables the init scripts of a new package, not those an upgrade adds
/etc/init.d/oxidair-early enable
# The page in LuCI, as LuCI's own packages do it
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
killall -HUP rpcd 2>/dev/null
# an already running daemon (upgrade, or a former manual install) picks up
# the new binary
if /etc/init.d/oxidair running 2>/dev/null; then /etc/init.d/oxidair restart
elif [ -n "$$taken" ]; then /etc/init.d/oxidair start
fi
for f in /lib/apk/packages/wpad-basic*.list /lib/apk/packages/hostapd-basic*.list \
	/usr/lib/opkg/info/wpad-basic*.list /usr/lib/opkg/info/hostapd-basic*.list; do
	[ -f "$$f" ] || continue
	b=$${f##*/}; b=$${b%.list}
	echo "oxidair: $$b is a basic hostapd; a full one is recommended (802.11k/v, WPA-Enterprise, deny list):"
	n=$$(echo $$b | sed 's/-basic//')
	case "$$f" in
	/lib/apk/*) echo "oxidair:   if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = \$$(NF-2) } END { exit (f+0 < 3072) }'; then apk update && { apk del $$b && apk add $$n || { apk del $$n; apk add $$b; }; } && /etc/init.d/wpad enable && /etc/init.d/wpad start; else echo 'Not started: The swap needs 3072 kB of free flash space'; false; fi" ;;
	*) echo "oxidair:   if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = \$$(NF-2) } END { exit (f+0 < 3072) }'; then opkg update && { opkg remove $$b && opkg install $$n && hostapd -v 2>&1 | grep -q 'hostapd v' || { opkg remove $$n; opkg install $$b; }; } && /etc/init.d/wpad enable && /etc/init.d/wpad start; else echo 'Not started: The swap needs 3072 kB of free flash space'; false; fi" ;;
	esac
	echo "oxidair:   (Wi-Fi restarts: Do it over a cable)"
done
[ "$$(uci -q get oxidair.main.enabled)" = 1 ] || {
	echo "oxidair: installed, disabled. Suggested UniFi models for this AP:"
	echo "oxidair:   oxidair -ap local -mac \$$(cat /sys/class/net/br-lan/address) -suggest"
	echo "oxidair: then set model, inform_url and enabled=1 in /etc/config/oxidair and run"
	echo "oxidair:   /etc/init.d/oxidair start"
}
exit 0
endef

# Guest WLANs go off the air, and the way back to the package unifi-openwrt.
# With opkg this runs before the service is stopped, so they stop it themselves
define Package/oxidair/prerm
#!/bin/sh
# opkg moves the settings aside for the time of an upgrade and does not wait until
# they are on the flash. A power cut then can leave none, or the defaults. So there
# is a copy, which oxidair-early puts back at the next start. When the cut took that
# script as well, the copy is still there and counts
[ -n "$${IPKG_INSTROOT}" ] || [ "$$PKG_UPGRADE" != 1 ] || [ ! -s /etc/config/oxidair ] ||
	{ [ -s /etc/oxidair/config.upgrade ] && [ ! -s /etc/init.d/oxidair-early ]; } ||
	{ cp -p /etc/config/oxidair /etc/oxidair/config.upgrade && sync; }
[ -n "$${IPKG_INSTROOT}" ] || [ "$$PKG_UPGRADE" = 1 ] || {
	/usr/lib/oxidair/remove.sh
	/usr/lib/oxidair/takeover.sh back
	rm -f /etc/init.d/oxidair-guests /etc/rc.d/S19oxidair-guests
}
exit 0
endef

define Package/oxidair/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || { rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache; killall -HUP rpcd 2>/dev/null; }
[ -n "$${IPKG_INSTROOT}" ] || [ "$$PKG_UPGRADE" = 1 ] || [ ! -d /etc/oxidair ] || \
	echo "oxidair: kept /etc/oxidair (adoption state); rm -rf /etc/oxidair to forget it"
exit 0
endef

$(eval $(call RustBinPackage,oxidair))
$(eval $(call BuildPackage,oxidair))
