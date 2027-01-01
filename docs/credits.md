# Credits

This project builds on the work of others:

- [unifi-openwrt](https://github.com/antoniocosta/unifi-openwrt) by
  [@antoniocosta](https://github.com/antoniocosta) (GPL-2.0-or-later): The
  origin of Oxidair. The design, the measurements, the safety rules, the
  documentation and most of the tests come from it.
- [open-unifi](https://github.com/lucavb/open-unifi) by Luca Becker (MIT): Its
  protocol documentation is the basis of the inform packet format, the
  controller replies and the system_cfg keys, and its recorded UAP-AC-Pro
  capability words are the `U7PG2` profile.
- [unifi-emu](https://github.com/jamesbraid/unifi-emu) by James Braid (MIT):
  The UniFi model catalogue (`crates/models/catalog.json`) is generated from
  its model profiles, and its protocol notes informed the inform payload.
- [unifi-inform-protocol](https://github.com/jk-5/unifi-inform-protocol) and
  [ubntmfi's inform protocol notes](https://github.com/mcrute/ubntmfi/blob/master/inform_protocol.md):
  Early descriptions of the inform protocol and `set-adopt`.
- [OpenWrt](https://openwrt.org), with hostapd, iw, usteer and apk-tools, does
  the actual work on the access point.

Contributors to unifi-openwrt, whose work is in Oxidair:

- [@dohun0310](https://github.com/dohun0310): Wired clients on the AP's LAN
  ports, the uplink port setting and in-wall port numbering, tested on a
  Linksys LN1301; radio reporting and the Wi-Fi 6, 802.11v and 160 MHz
  fixes.
- [@rbferreira](https://github.com/rbferreira): The rollback timer without
  `setsid`, adoption from the inform address, the mesh parent lookup and a
  mesh uplink that recovers after a reboot, radios the wireless status names
  late, the 802.11b rates and channels 1, 6 and 11 on 2.4 GHz, and a channel
  from the daemon when hostapd's own selection fails, and the mesh watcher
  taking a cable as the uplink only when the gateway answers through it,
  tested on a Linksys E4200 v2.
- [@Kelon5212001](https://github.com/Kelon5212001): Radios that share one
  phy (`ath12k`) and the mesh watcher's cable check, tested on a TP-Link
  Archer BE800.
- [@Lukas-Heiligenbrunner](https://github.com/Lukas-Heiligenbrunner): Adoption
  over SSH from a controller whose inform address changed, informing to a
  host name the AP cannot resolve, genuine UniFi APs recognised as
  neighbours, Roaming Assistant, and MAC list changes without a Wi-Fi
  restart, tested on a D-Link DIR-878.
- [@girthub](https://github.com/girthub): The uplink port for VLAN bridges,
  the port settings of in-wall models (a VLAN per Ethernet port, port off),
  the health check on a radio with several WLANs during channel selection
  and radar checks, and the apk-tools version of the package build, tested
  on a Google Wifi.
- [@Firefishy](https://github.com/Firefishy): Reported and tested the port
  detection on a Cisco Meraki MR52.
- [@krystofkrticka](https://github.com/krystofkrticka): Reported and tested
  a TP-Link Deco M5. Reported a renamed WLAN being left off.
- [@luciust](https://github.com/luciust): Reported and tested a Cisco
  Meraki MR42.
- [@lujimin](https://github.com/lujimin): Reported that 802.11k stayed
  off, which led to the `force_11k` option.
- [@auzair](https://github.com/auzair): The AP's measured memory and
  radio statistics after adoption, and transmit power limits on `ath12k`
  6 GHz radios. Wrote the `wlan_ids` option. Tested on two Askey SBE1V1K.
- [@D-Pyro](https://github.com/D-Pyro): Found that OpenWrt's own `snmpd`
  service answered in place of the daemon's, and tested the fix on a Linksys
  Velop WHW01.
- [@ricardopadilha](https://github.com/ricardopadilha): Found that the
  controller adopts a discovered device on the port it announces, with the
  packet format, which made the `discovery` option possible.
- [@No0ne](https://github.com/No0ne): Reported that a controller with only an
  IPv6 address could not be reached, and tested the fix on a Buffalo
  WZR-HP-AG300H.
- [@mucnet](https://github.com/mucnet): The Ethernet jacks of `swconfig`
  switches (link, speed, counters, wired clients, LLDP neighbour), tested on
  a TP-Link Archer C7 v5.
- [@Darkwiiyou](https://github.com/Darkwiiyou): Found and fixed the missing
  Wi-Fi 6E capability that made UniFi prohibit 6 GHz, and fixed a wired
  AP being shown as meshing when a Wi-Fi client interface on it was
  connected. Fixed a renamed WLAN being left off. Tested private
  pre-shared keys on the MX8500. Reported the adoption and file handling
  flaws fixed in 0.5.2 (GHSA-crjg-cg6v-j653), and reviewed and tested the
  fixes. Found the bridge loops in the mesh watcher, tested the fix on
  hardware, and found a held port being moved to the wrong bridge.
  Reviewed WPA-Enterprise and wrote regression tests for it. Found and
  fixed every WLAN being switched off after a read of the AP that showed
  no radios, a failing apply that did not end after its retries, and
  wired settings that were not applied on a device without radios. Reported
  scans that fail on a busy radio. Reported the console certificate and
  SNMP flaws fixed in 0.6.1 (GHSA-p899-gx46-6p86), and wrote the fixes.
  Tested on Linksys MX8500.
- [@bi119aTe5hXk](https://github.com/bi119aTe5hXk): Built WPA2 private
  pre-shared keys with per-key VLANs, and found the key management
  override that stopped the radio on OpenWrt 23.05 and 24.10. Built
  WPA-Enterprise with RADIUS and VLANs assigned per client. Tested on
  ELECOM WAB-I1750-PS.
- [@deWethouder](https://github.com/deWethouder): Found and fixed the mesh
  parent missing in UniFi when the uplink station is on a separate bridge,
  and the LAN switched to DHCP on an AP with a separate management
  interface. Both tested by [@Darkwiiyou](https://github.com/Darkwiiyou) on
  a Linksys MX8500.
- [@joopmartens](https://github.com/joopmartens): Reported and tested a
  TP-Link Archer C7 v2.

Similar projects:

- [openUF](https://github.com/yesrab/openUF) (Lua, runs on the AP; continues
  [jonasevcik/openUF](https://github.com/jonasevcik/openUF) and the original
  [trueserve/openUF](https://github.com/trueserve/openUF)): The same goal,
  with a guided installer and a LuCI app.
- [rrb-unifi](https://github.com/d-malinowski/unifi-openwrt-roaming): 802.11r
  fast roaming between OpenWrt and genuine UniFi access points, for an
  OpenWrt AP that is not managed by the UniFi. It found and documented the
  frame formats this project's own relay is built on.
- [@rbferreira's fork](https://github.com/rbferreira/unifi-openwrt/tree/airport):
  An Apple AirPort base station managed from the UniFi. Not supported here.

Details and license texts are in [NOTICE](../NOTICE).
