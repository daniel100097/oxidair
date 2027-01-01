# Features

What UniFi can do with an access point that runs Oxidair, feature by feature.

<img src="images/yes.svg" alt="✓" width="16" height="16"> Works &nbsp; <img src="images/partial.svg" alt="△" width="16" height="16"> Partial, limited or not tested live &nbsp; <img src="images/no.svg" alt="✕" width="16" height="16"> Not built

**What the marks mean.** Nearly all of them come from the Go version, unifi-openwrt: It did this, tested
live on a Google OnHub by its author unless marked otherwise. Names in the table are of the people who
tested or built it there. Oxidair does the same, compared with the Go version case by case. Oxidair itself
runs on [real hardware](../README.md#tested-devices), where the basics were tested, and
[in virtual machines](#how-it-is-tested).

| UniFi feature | Status |
|---|---|
| Adoption, Remove, adopt again | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works (SSH and inform-reply adoption) |
| Firmware update | <img src="images/yes.svg" alt="✓" width="16" height="16"> Never applied. Nothing is downloaded. The AP reports the offered version so the controller stops asking. A manual update with no known target version keeps the previous version |
| Wireless clients, signal, rates, width, spatial streams, power and retries | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works. The AP learns IPv4 addresses from ARP or DHCP. DHCP names need a matching request and reply, tested in the emulator only |
| Radio and VAP stats, channel use, interference, history graphs, CPU and memory | <img src="images/yes.svg" alt="✓" width="16" height="16"> Channel use needs two advancing survey samples. Interference is estimated from receive and transmit time. On `mwl8k` the counters stall after a channel change (reported by [@rbferreira](https://github.com/rbferreira)). Updated CPU and memory reports tested in the emulator only |
| Live updates (1 s informs while the panel is open) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works |
| Wi-Fi experience (satisfaction) | <img src="images/partial.svg" alt="△" width="16" height="16"> [PHY rate and disconnects](internals.md#unifi-ap-satisfaction--wifi-experience-score-how-it-is-computed). Roaming does not count as a disconnect. Retries affect the score only on profiles other than U7PG2, from 180 attempts in 61 s. DHCP, ARP, DNS and ping checks count too (untested on hardware), unless `experience_checks` is 0. No TCP latency or drop penalty |
| Ethernet ports in the device panel | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works in Port Manager. An AC Pro has no port squares. Optional `ethtool` reads hardware counters on [supported DSA chips](internals.md#ports-if_table-port_table) (fixtures only) |
| Wired clients on the AP's LAN ports | <img src="images/yes.svg" alt="✓" width="16" height="16"> In-wall models only. Tested by [@dohun0310](https://github.com/dohun0310) on the LN1301 and [@mucnet](https://github.com/mucnet) on the Archer C7 v5. [Archer C7 v2 counters need polling](internals.md#ports-if_table-port_table). IPv4 addresses and DHCP names on individual Linux ports tested in the emulator only. No per-client traffic counters |
| Radios: Channel, width, transmit power, country | <img src="images/yes.svg" alt="✓" width="16" height="16"> Auto, High, Custom, Low (6 dBm clamped to the radio's range) and Medium (halfway from Low to maximum). Auto observes exclusions and uses 1, 6 or 11 on 2.4 GHz. The daemon retries failed channel selection. 6 GHz radios advertise Wi-Fi 6E. Low and Medium untested on the OnHub. By [@Lukas-Heiligenbrunner](https://github.com/Lukas-Heiligenbrunner) and [@Darkwiiyou](https://github.com/Darkwiiyou) |
| Indoor / Outdoor | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works (Country IE environment) |
| Minimum RSSI, load balancing (max clients) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works |
| WLANs: SSID, password, WPA2, WPA3, WPA2/WPA3, PMF, hidden, client isolation within and across bands on one AP, U-APSD, DTIM | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works (WPA3-only untested live). Isolation across bands tested in the emulator only |
| WPA2 private pre-shared keys (PPSK), with a VLAN per key | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works on OpenWrt 24.10 and later, on radios whose driver supports AP/VLAN interfaces. Left off on a guest WLAN and on a WLAN with its own VLAN. Fast roaming with a private key was tested between this AP and a UniFi Express 7 on WPA2 with 802.11r: 32 of 32 roams were fast. Not tested: Fast roaming with a key that has its own VLAN. By [@bi119aTe5hXk](https://github.com/bi119aTe5hXk) |
| WPA2-Enterprise, WPA3-Enterprise, WPA2/WPA3-Enterprise (RADIUS) | <img src="images/partial.svg" alt="△" width="16" height="16"> Experimental. Needs the full `wpad` or `hostapd`. Optional `iw-full` lets the daemon check radio ciphers. Tested on OpenWrt 25.12.7 with a UDM SE. Per-client VLANs use [existing WLAN or PPSK VLANs](internals.md#enterprise-wlans). No FT-EAP. Upgrading with apply enabled can bring a previously skipped WLAN on air. |
| Enhanced Open (OWE) | <img src="images/partial.svg" alt="△" width="16" height="16"> Pure OWE requires compatible hostapd and protected management frames. OpenWrt 25.12 can run simple transition pairs. Guest, isolated, MAC-filtered and scheduled pairs stay off. Tested in the emulator only |
| WEP | <img src="images/no.svg" alt="✕" width="16" height="16"> Not built: Such a WLAN is left off, never opened with other security |
| Multicast enhancement | <img src="images/partial.svg" alt="△" width="16" height="16"> [Bridge snooping](internals.md#multicast-enhancement) when all active WLANs agree. Skipped on a VLAN-filtering LAN bridge and with mesh. Includes IPv6 and SSDP. Tested in the emulator only |
| Multicast and Broadcast Control | <img src="images/partial.svg" alt="△" width="16" height="16"> [Source filter](internals.md#multicast-and-broadcast-control) with `kmod-nft-bridge`. Include the gateway in the list. An empty list leaves filtering off. Tested in the emulator only |
| MAC filter (allow / deny) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works |
| 802.11k, 802.11v | <img src="images/yes.svg" alt="✓" width="16" height="16"> Needs full `wpad`. Set `force_11k` to enable 802.11k on every WLAN. The [neighbour list](internals.md#80211k-neighbour-list) includes configured peers and local radios. Hints from existing scans are on by default (`scan_neighbors`), tested in the emulator only |
| 802.11r (fast transition) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works, also between this AP and genuine UniFi APs, in both directions: The daemon relays the key exchange between the two and speaks UniFi's roam announcements. Tested with a WPA3 client against a UniFi Express 7 (120 to 150 ms per roam). The Wi-Fi configuration stays stock, so the Wi-Fi also starts without the daemon. Mixed sites can specify peer capabilities in `roaming_peers.json`. On OpenWrt 23.05 and 24.10, excluding either FT key type on a mixed WPA2/WPA3 WLAN turns off fast roaming for that WLAN. Details are in the [internals](internals.md#80211r-fast-roaming-with-unifi-aps) |
| Band steering | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works (usteer, local mode) |
| Roaming Assistant | <img src="images/yes.svg" alt="✓" width="16" height="16"> Sends an [802.11v request](internals.md#roaming-assistant) after five fresh weak readings when another AP is listed. The client may stay. Needs the full `wpad`. The timing depends on the inform interval. Tested in the emulator only |
| Minimum data rates | <img src="images/partial.svg" alt="△" width="16" height="16"> Clamped: Applied per radio, only when every WLAN on that radio asks for it. A 2.4 GHz radio with a WLAN on the default rates keeps the 802.11b rates, as a UniFi AP does |
| WLAN schedules | <img src="images/yes.svg" alt="✓" width="16" height="16"> The AP enforces WiFi Blackout Schedule in its local time |
| Rate limits (user groups, single clients, vouchers) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works across WLAN schedule changes. The limit of a single client replaces the WLAN's. Traffic forwarded directly between two clients of the same BSS bypasses the limit. Uses tc shaping or nftables policing when tc or IFB is unavailable. If upgrading with old `ifb-phy*` limits active, reboot once to clear those queues. Schedule changes tested in the emulator only |
| Guest WLAN: Isolation, guest DNS | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works |
| Guest portal (hotspot) | <img src="images/partial.svg" alt="△" width="16" height="16"> Requires the local daemon and Linux socket filtering. Reserve packet mark `0x10000001` for intercepted IPv4 callbacks. On a [guest VLAN](internals.md#portal-on-a-vlan), guests wait for the AP to get a DHCP lease. Portal and pre-login DNS names tested in the emulator only |
| VLANs (WLAN on a tagged network) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Requires `kmod-nft-bridge`. Without it, existing VLAN WLANs can stay up without local protection and new ones wait. Wi-Fi-only VLANs use `uplink_port` or the first port of `br-lan`. If that port is switched off, the AP uses the detected uplink. Local protection tested in the emulator only |
| [In-wall port settings](internals.md#in-wall-ethernet-ports) (native network, tagged networks, port off) | <img src="images/yes.svg" alt="✓" width="16" height="16"> DSA ports in `br-lan`. A native VLAN change or tag exclusion can enable bridge VLAN filtering. Set `uplink_port` to fix numbering without a `wan` port. `swconfig` jacks are read-only. New profile handling tested in the emulator only |
| Block, Unblock, Reconnect | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works (immediate with `hostapd-utils`) |
| Locate, LED on/off, Restart | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works. Locate beeps on APs with a speaker |
| LED colour and brightness | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works on APs with LEDs that can show it (tested on an RGB LED ring). The UniFi only offers it when the AP claims the ability: Set `hw_caps` (the AC Pro itself has none). With `led_idle 'rainbow'` the colour shows only until the rainbow takes over |
| Disable device | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works |
| IP settings (DHCP / static) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works. A static address other than the current one is refused, unless the AP moves to another VLAN with it |
| Management VLAN (Network Override) | <img src="images/partial.svg" alt="△" width="16" height="16"> The AP [gets its address in the chosen VLAN](internals.md#management-vlan-network-override), by DHCP or fixed, and returns by itself when the controller does not answer to it there. Left off with mesh switched on, on `swconfig` switches, and when `br-lan` has VLAN settings of your own. No portal for guests on the untagged network meanwhile. Tested in the emulator only |
| Device SSH authentication | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works (extra login, root untouched) |
| NTP server, timezone | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works. The AP's clock is also compared with the controller's and repaired when it is off |
| Remote syslog, including UniFi's encrypted syslog | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works |
| SNMP v1/v2c | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works. Requires an explicit version and community. Tested by [@D-Pyro](https://github.com/D-Pyro) on a Linksys Velop WHW01. OpenWrt's own `snmpd` service is switched off, because it would answer in its place. SNMPv3 not built (OpenWrt's snmpd is built without SSL) |
| RF scan, neighbour scan, rogue AP list | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works (a spare radio is used when there is one) |
| Mesh: Wireless uplink when the cable is out or leads nowhere | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works. A device plugged into a meshing AP has no network (on a bridge that filters VLANs it ends the mesh uplink instead). On `mwl8k` radios (Marvell 88W8366) the uplink passes traffic only while the 5 GHz radio also carries a WLAN. On `ath12k` (reported on a TP-Link Archer BE800, OpenWrt snapshot) the uplink joins but almost no data gets through |
| Mesh Parent (choose the uplink AP) | <img src="images/partial.svg" alt="△" width="16" height="16"> [Preferred parents](internals.md#mesh-parent) come first. Any parent of the site can take over. Tested in the emulator only. Network 10.6 showed no chooser on a site with one other AP |
| VLANs over the mesh uplink, the guest portal included | <img src="images/partial.svg" alt="△" width="16" height="16"> [Managed VLANs](internals.md#vlans-over-the-wireless-uplink) travel tagged. A missing tag affects only that VLAN. Tested in the emulator only, without a UniFi parent |
| Serving mesh children (other APs uplink to this one) | <img src="images/partial.svg" alt="△" width="16" height="16"> Off by default (`mesh_downlink`). [Serves adopted children](internals.md#serving-mesh-children) over 5 GHz while this AP has a wired uplink. LAN, VLANs and guest VLANs tested in the emulator only, without a UniFi child |
| Debug terminal | <img src="images/no.svg" alt="✕" width="16" height="16"> Not built, on purpose: It would be a root shell on the AP, opened through a third party's relay servers. OpenWrt has SSH and LuCI. The UniFi's window stays on "Connecting" until you close it |
| Support file | <img src="images/no.svg" alt="✕" width="16" height="16"> Not built, on purpose: The bundle is meant for Ubiquiti's support, which does not cover this AP. For a report to this project use `oxidair -dump`. The UniFi shows "Generating" for three minutes and then gives up (refresh the page) |
| LLDP neighbours (what is on the other end of each cable) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works with the optional `lldpd` package, which also announces the AP to the switch: The controller then takes the AP's uplink from LLDP. lldpd must listen on the Ethernet ports themselves: `uci add_list lldpd.config.interface=lan1` (your port names), `uci commit lldpd`, `/etc/init.d/lldpd restart` |
| Discovery broadcast (the AP showing up by itself, before it has the controller's address) | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works when switched on with `discovery '1'`; off by default. The AP announces itself for 15 minutes while it is not adopted, and in that time any host of its own subnet can adopt it, as with a factory new UniFi AP (`discovery_from` narrows that to the addresses or networks it lists). Found and specified by [@ricardopadilha](https://github.com/ricardopadilha). Tested with a stand-in device up to the controller's adoption login (Network 10.6), not yet with a real AP adopted from scratch |
| DFS radar events | <img src="images/yes.svg" alt="✓" width="16" height="16"> Works. When hostapd detects radar, the AP sends the event a UniFi AP sends, and the system log shows "DFS Radar Detected" with the channel that had the radar. The channel the radio is on afterwards shows as always. Tested with a simulated radar hit on `ath10k`. Needs the daemon on the AP |

## How it is tested

- **Unit tests** (`cargo test --locked --workspace`) cover the protocol, settings translation
  and readings of real devices kept as test data. A dump of your device
  (`oxidair -dump`, see [Reporting a problem](../CONTRIBUTING.md#reporting-a-problem)) adds it to them.
- **Comparison with the Go version.** The tests
  [compare Oxidair with what the Go version did](internals.md#recorded-results)
  on the same input.
- **Emulators.** The daemon runs on OpenWrt x86/64 (25.12.7, 24.10.8 and
  23.05.6) with simulated radios (`mac80211_hwsim`) and simulated phones,
  behind a simulated router. It was adopted and configured by a genuine,
  self-hosted UniFi Network controller and by a stand-in for one. The unit
  tests also run for MIPS, ARMv7 and ARM64 under QEMU.
- **Real hardware.** What ran there, and what did not yet, is in the
  [table of tested devices](../README.md#tested-devices).

What the emulators do not show: A simulated radio behaves like one well-behaved
driver, so what a real Wi-Fi driver cannot do (see the mesh notes above)
and how a real radio performs only show on hardware. The emulator runs are
started by hand, and their set-up is not part of this repository.

### With the genuine UniFi Network application

Network 10.6.111, self-hosted, with OpenWrt 24.10.8 and 25.12.7 in emulators and the program of
version 0.6.1:

- Adopt and remove, a WLAN for 2.4 and 5 GHz, a new password, another channel, restart from UniFi.
- Block and unblock a client, a speed limit for one client.
- A guest WLAN with the hotspot login, on a VLAN and without one. In every sample the guest reached the
  internet only after the login, and never the home network.
- Mesh between two access points that both run Oxidair, when the cable of one is pulled.
- A package update, and the removal of the package.

## Devices tested with unifi-openwrt

**These are not tests of Oxidair.** The Go version, unifi-openwrt, was tested by these people on these
devices. Their reports say that such a device can work. They do not say that Oxidair was tried on it.
The reports themselves, with what was tested in each case, are in the
[README of unifi-openwrt](https://github.com/antoniocosta/unifi-openwrt).

- [Google OnHub (TP-Link TGR1900)](https://openwrt.org/inbox/toh/google/onhub_tp-link_tgr1900), OpenWrt 25.12.6, 25.12.7: [@antoniocosta](https://github.com/antoniocosta)
- [Linksys LN1301 (MX4300)](https://openwrt.org/toh/linksys/mx4300), OpenWrt 25.12.6: [@dohun0310](https://github.com/dohun0310)
- [Linksys E4200 v2](https://openwrt.org/toh/hwdata/linksys/linksys_e4200_v2), OpenWrt 23.05.6: [@rbferreira](https://github.com/rbferreira)
- [TP-Link Archer BE800](https://forum.openwrt.org/t/openwrt-for-tp-link-be800/227055), OpenWrt snapshot: [@Kelon5212001](https://github.com/Kelon5212001)
- [Askey SBE1V1K](https://github.com/openwrt/openwrt/commit/31c49dd07660a8c9a3b8a34f6fb66ec37244c948), OpenWrt custom snapshot, kernel 6.18.66: [@auzair](https://github.com/auzair)
- [TP-Link Archer C7 v2](https://openwrt.org/toh/tp-link/archer_c7), OpenWrt 25.12.7: [@joopmartens](https://github.com/joopmartens)
- [TP-Link Archer C7 v5](https://openwrt.org/toh/tp-link/archer_c7), OpenWrt 25.12.6: [@mucnet](https://github.com/mucnet)
- [Buffalo WZR-HP-AG300H](https://openwrt.org/toh/buffalo/wzr-hp-ag300h), OpenWrt 25.12.5: [@No0ne](https://github.com/No0ne)
- [Linksys Velop WHW01](https://openwrt.org/toh/linksys/whw01_v1), OpenWrt 25.12.5: [@D-Pyro](https://github.com/D-Pyro)
- [D-Link DIR-878 A1](https://openwrt.org/toh/d-link/dir-878_a1), OpenWrt 25.12.6: [@Lukas-Heiligenbrunner](https://github.com/Lukas-Heiligenbrunner)
- [Google Wifi (Gale / Breeze GJ2CQ)](https://openwrt.org/toh/google/wifi), OpenWrt 25.12.6: [@girthub](https://github.com/girthub)
- [Cisco Meraki MR42](https://openwrt.org/toh/meraki/mr42), OpenWrt snapshot: [@luciust](https://github.com/luciust)
- [Cisco Meraki MR52](https://openwrt.org/toh/meraki/mr52), OpenWrt 25.12.6: [@Firefishy](https://github.com/Firefishy)
- [TP-Link Deco M5](https://forum.openwrt.org/t/ipq4019-adding-support-for-tp-link-deco-m5/85061), OpenWrt snapshot: [@krystofkrticka](https://github.com/krystofkrticka)
- [Linksys MX8500](https://openwrt.org/toh/linksys/mx8500), OpenWrt 25.12.7: [@Darkwiiyou](https://github.com/Darkwiiyou)
- [ELECOM WAB-I1750-PS](https://openwrt.org/toh/hwdata/elecom/elecom_wab-i1750-ps), OpenWrt 24.10.8: [@bi119aTe5hXk](https://github.com/bi119aTe5hXk)
