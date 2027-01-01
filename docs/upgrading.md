# Upgrading

The commands are in the guide: [a newer Oxidair or OpenWrt](guide.md#8-updates),
[coming from unifi-openwrt](guide.md#coming-from-unifi-openwrt) and
[the way back](guide.md#9-back-to-unifi-openwrt). This page says what happens, and what to check.

## Before and after

Use a cable and allow for a Wi-Fi restart. Back up the OpenWrt
configuration first. If you use VLANs, check that `kmod-nft-bridge` is
installed. After the upgrade, run `oxidair -doctor` and `oxidair -plan` on the AP.

An OpenWrt update deletes every added package, Oxidair too. What happens to the guest WLANs until it is
installed again is in [the packaging notes](packaging.md#an-openwrt-update).

## Coming from unifi-openwrt

Oxidair takes the place of the package `unifi-openwrt`, whether its program
was the Go or the Rust one. The settings and the adoption stay, and UniFi
keeps showing the same access point.

- The old service stops before the new one starts. With `option enabled '1'`
  the new one starts at once, also when you had switched the old service off
  with `/etc/init.d/unifi-openwrt disable`.
- `/etc/config/unifi-openwrt` becomes `/etc/config/oxidair`, with every option.
- `/etc/unifi-openwrt` becomes `/etc/oxidair`. A link with the old name stays,
  so both paths are valid.
- Commands and log lines are now called `oxidair`: `oxidair -doctor`,
  `logread -e oxidair`, `/etc/init.d/oxidair restart`.
- The names in the network and wireless settings (`br-uow20`, `uow_mesh`,
  `unifi_radio0_1`) stay. They mark what belongs to the daemon.
- If you had added the feed of unifi-openwrt, remove
  `/etc/apk/repositories.d/unifi-openwrt.list` and
  `/etc/apk/keys/unifi-openwrt.pem`. Oxidair does not come from there.
- If flash is too small for both programs on 23.05 or 24.10, run
  `opkg remove unifi-openwrt` first. The settings and the adoption stay.

How the packages do this is in [the packaging notes](packaging.md#the-package-unifi-openwrt).

## Coming from unifi-openwrt 0.6.1 or earlier

On the first start with changes enabled, the daemon applies the settings
already saved on the AP. Check these settings in UniFi before upgrading.

- Client isolation now covers isolated bridge ports across bands on the
  same AP. Adding that setting restarts Wi-Fi once.
- Low power starts at 6 dBm or the radio's minimum if higher. Medium is
  halfway to maximum. Automatic channel selection now observes excluded
  channels and the 5 GHz DFS setting.
- The AP now applies the WPA group key interval when UniFi sends one.
  Zero turns off periodic rotation.
- Check WLAN schedules before upgrading. Earlier versions reversed the
  hours. WiFi Blackout Schedule now turns Wi-Fi off during the selected
  times. A scheduled WLAN can come back on when you upgrade.
- Enhanced Open (OWE) networks that were skipped can come on air with
  compatible hostapd. Check the [supported modes](features.md).
- Guests on the shared LAN (not on a VLAN of their own) are disconnected once,
  so that their phones ask for an address again. They have to log in again.
- The old settings file has `experience_checks` at `0`, and your settings stay. Set it to `1` if you want
  [what it does](setup.md#options).

A radio disabled by an older release can look locally disabled. Only if
you want UniFi to manage it again, replace `radioX` with that radio's UCI
section and run these commands once on the AP.

```sh
uci delete wireless.radioX.disabled
uci commit wireless
wifi reload
/etc/init.d/oxidair restart
```

## Going back to an older version, or removing the package

Turn off guest WLANs in UniFi first and check that they have gone off
air. Removing the package switches them off as well. Reboot the AP after changing the package. Restarting the daemon
alone can leave the [portal VLAN services and rules](internals.md#portal-on-a-vlan)
in place. Check the saved OpenWrt settings against your backup. A reboot
keeps those settings.

Switch Network Override off in UniFi first too, and wait until the AP has its address
in the untagged network again. Older versions do not know the
[bridge for the AP's own VLAN](internals.md#management-vlan-network-override): They would put the
untagged WLANs into that VLAN. Without the package the AP stays in the VLAN.

After a way back to unifi-openwrt the old version switches the guest WLANs on again when it applies the
settings. Check them before you let guests in.
