<p align="center"><img src="docs/images/logo.svg" alt="Oxidair" width="420"></p>

# OpenWrt access points in UniFi

Oxidair is a small program for an **OpenWrt** router or access point that makes it show up in **UniFi** as a
UniFi access point, so you manage its Wi-Fi there together with your other devices.

<p align="center"><img src="docs/images/how-it-works.svg" alt="UniFi sends settings to Oxidair on the OpenWrt router and gets clients and stats back. Phones and laptops use the router's Wi-Fi." width="640"></p>

> **It runs on real hardware**, tested on a [D-Link DAP-X1860](#tested-devices). Is your router another one? Then
> keep a way to reach it by cable for the first try, and [tell us how it went](CONTRIBUTING.md#reporting-a-device).

- [What works](#what-works)
- [What does not work](#what-does-not-work)
- [Requirements](#requirements)
- [Install](#install)
- [Update, go back, remove](#update-go-back-remove)
- [Tested devices](#tested-devices)
- [When something goes wrong](#when-something-goes-wrong)
- [Read more](#read-more)
- [Where it comes from](#where-it-comes-from)
- [Licence and trademarks](#licence-and-trademarks)

## What works

**Tested on real hardware:**

- Adopt the router in UniFi with a click
- Wi-Fi networks with WPA2 on 2.4 and 5 GHz, set up in UniFi, next to other UniFi access points
- The connected devices with their names, the Wi-Fi experience and the stats of the router, in UniFi
- A network of its own (VLAN) for a Wi-Fi, set up on the router and through the cable
- Updating Oxidair without an interruption of the Wi-Fi, and updating OpenWrt
- The page for Oxidair in OpenWrt's web interface: the state, the settings, and what does not work and why

**Tested with the genuine UniFi Network application, with OpenWrt in virtual machines:**

- Change the password or the channel, block a device, limit its speed, restart the router
- Guest Wi-Fi with the login page (hotspot), on a VLAN of its own or without one
- Mesh: a second Oxidair router without a network cable
- A network of its own (VLAN) for managing the router, called Network Override in UniFi

**Built, and tested in virtual machines or with the program it comes from:** WPA3, private keys per user,
WPA-Enterprise, fast roaming, band steering, Wi-Fi schedules, the Ethernet sockets of the router, LED, SNMP
and more. The [full list of features](docs/features.md) says for each one what it can do and how it was
tested.

## What does not work

- **Management VLAN** (Network Override) together with mesh, or on a router with a switch of the older kind
  (`swconfig`). The router stays in its network then.
- **PoE and port isolation** on the Ethernet sockets.
- **WEP:** such a Wi-Fi stays off.
- **Debug terminal and support file** in UniFi. Use SSH, and `oxidair -doctor`.
- **UniFi firmware updates.** Oxidair refuses them, always. UniFi firmware would break the router.
- **What your hardware can't do.** UniFi may offer it all the same. Oxidair then uses the nearest value and
  says so in its log.

Three things differ from an original UniFi access point: a new one needs the network cable once, mesh is
switched on [on the router itself](docs/guide.md#7-when-that-works), and wrong Wi-Fi passwords are not
counted in "WiFi Connectivity".

## Requirements

- A router with **OpenWrt 23.05, 24.10 or 25.12**, 128 MB of memory and 10 MB of free storage.
- It works as an **access point**: the cable from your network is in one of its **LAN** sockets (a port of
  `br-lan`), and your main router gives out the addresses.
- **All radios are switched on** in OpenWrt before you adopt it.
- A **UniFi controller** in the same network: a UniFi gateway or console, or the Network application on a
  computer.
- For some features a **full `wpad`** package instead of the basic one. You can
  [change that later](docs/guide.md#the-full-wi-fi-package).

The exact list, also for guest Wi-Fi, is in [Setup in detail](docs/setup.md#requirements-in-detail).

## Install

This is the short version. **Is it your first time? Follow the [guide](docs/guide.md).** It explains each
step and starts with the backup.

**1. Get the file for your router.** On the router, `cat /etc/apk/arch` (OpenWrt 25.12) or
`opkg print-architecture` (older versions) shows which one. The files are on the
[Releases page](https://github.com/daniel100097/oxidair/releases/latest). You can also
[build them yourself](docs/packaging.md#package-the-binaries).

**2. Install it.** Copy the file to `/tmp` on the router, then type there:

```sh
# OpenWrt 25.12
apk update && apk add --allow-untrusted /tmp/oxidair_*.apk
# OpenWrt 23.05 and 24.10
opkg update && opkg install /tmp/oxidair_*.ipk
```

Is the package `unifi-openwrt` on it? Then follow
[these steps](docs/guide.md#coming-from-unifi-openwrt) instead.

**3. Tell it where UniFi is.** Replace `CONTROLLER` with the IP address of your UniFi:

```sh
uci set oxidair.main.inform_url='http://CONTROLLER:8080/inform'
uci set oxidair.main.apply=0
uci set oxidair.main.enabled=1
uci commit oxidair
/etc/init.d/oxidair enable
/etc/init.d/oxidair start
```

**4. Click Adopt** in UniFi under **Devices**. The router is there as an "AC Pro"
([other models](docs/setup.md#pick-a-model)).

**5. Look, then switch it on.** So far nothing has changed on the router. `oxidair -doctor` checks the setup,
`oxidair -plan` shows what would change. Is it what you want?

```sh
uci set oxidair.main.apply=1
uci commit oxidair
/etc/init.d/oxidair restart
```

Wi-Fi restarts, and the networks from UniFi replace the ones the router had.

## Update, go back, remove

- **Update Oxidair:** install the new file like the first one. Settings and adoption stay.
- **Update OpenWrt:** this deletes Oxidair, and guest Wi-Fi stays off until you
  [install it again](docs/guide.md#8-updates). Settings and adoption stay if you tick "Keep settings".
- **Go back to unifi-openwrt:** [one line](docs/guide.md#9-back-to-unifi-openwrt). Settings and adoption
  stay.
- **Remove it:** switch off guest Wi-Fi and mesh in UniFi, remove the router there, then
  `apk del oxidair` or `opkg remove oxidair`. The [guide](docs/guide.md#10-remove-everything) says how to
  get the old settings back.

## Tested devices

With Oxidair, on real hardware:

| Device | Hardware | OpenWrt | Adopted as | UniFi | Tested |
|---|---|---|---|---|---|
| [D-Link DAP-X1860 A1](https://forum.openwrt.org/t/openwrt-support-for-d-link-dap-x1860/141538) | MediaTek MT7621 + MT7915 (`mt7915e`), Wi-Fi 6 | 23.05.3, 24.10.8 | UAP-AC-Pro (`U7PG2`) | Network 11.1.69 | Adoption, WPA2 WLANs on 2.4 and 5 GHz, clients and stats in UniFi, a guest WLAN on a VLAN on the air, 802.11v with the full `wpad`, updates of Oxidair and OpenWrt, the page in LuCI. Not tested yet: A guest's login, mesh, WPA3, speed limits |

Did you run it on another one? Good or bad, please [report it](CONTRIBUTING.md#reporting-a-device).

Sixteen more devices were tested with **unifi-openwrt**, the program Oxidair comes from. That is a hint that
they can work, not a test of Oxidair. They have [a list of their own](docs/features.md#devices-tested-with-unifi-openwrt).

## When something goes wrong

- **The router saves itself.** Before each change it keeps the old settings. If Wi-Fi does not come up or
  UniFi can't be reached, it goes back to them, at the latest after about five minutes. How this works is in
  [Safety](docs/safety.md).
- **Look at the page first:** OpenWrt's web page has one for Oxidair under **Services → Oxidair**. It shows
  the connection to UniFi, your Wi-Fi networks, what this router can't do and why, and has the settings.
- **Or in the terminal:** `oxidair -doctor` checks everything, changes nothing and says how to fix what it finds.
  `logread -e oxidair` shows the log.
- **Ask:** open an issue with the output of `oxidair -doctor -anon`. Read it before you post it.
- **A security hole:** please report it in private, see [SECURITY.md](SECURITY.md).

## Read more

| | |
|---|---|
| [Guide](docs/guide.md) | Step by step, from the backup to the removal |
| [Setup in detail](docs/setup.md) | Requirements, models, all options, checks |
| [Features](docs/features.md) | Every UniFi feature, its state and how it was tested |
| [Safety](docs/safety.md) | How the router stays reachable, and what Oxidair never does |
| [Upgrading](docs/upgrading.md) | What changes when you come from unifi-openwrt |
| [Packaging](docs/packaging.md) | Build it, make packages, sizes |
| [Internals](docs/internals.md) | The protocol and how everything works, for developers |
| [Contributing](CONTRIBUTING.md) | Reports, code, and rules for both. Coding agents: read [AGENTS.md](AGENTS.md) too |

## Where it comes from

Oxidair is written in Rust. It began as [unifi-openwrt](https://github.com/antoniocosta/unifi-openwrt) by
[@antoniocosta](https://github.com/antoniocosta), written in Go, and is a project of its own now. That
program brought OpenWrt access points into UniFi and found out how the protocol, the settings and the stats
work. Without it there would be no Oxidair.

These people contributed to unifi-openwrt, and their work is in Oxidair:
[@dohun0310](https://github.com/dohun0310), [@rbferreira](https://github.com/rbferreira),
[@Kelon5212001](https://github.com/Kelon5212001),
[@Lukas-Heiligenbrunner](https://github.com/Lukas-Heiligenbrunner), [@girthub](https://github.com/girthub),
[@Firefishy](https://github.com/Firefishy), [@krystofkrticka](https://github.com/krystofkrticka),
[@luciust](https://github.com/luciust), [@lujimin](https://github.com/lujimin),
[@auzair](https://github.com/auzair), [@D-Pyro](https://github.com/D-Pyro),
[@ricardopadilha](https://github.com/ricardopadilha), [@No0ne](https://github.com/No0ne),
[@mucnet](https://github.com/mucnet), [@Darkwiiyou](https://github.com/Darkwiiyou),
[@bi119aTe5hXk](https://github.com/bi119aTe5hXk), [@deWethouder](https://github.com/deWethouder) and
[@joopmartens](https://github.com/joopmartens).

It also builds on [open-unifi](https://github.com/lucavb/open-unifi) by Luca Becker,
[unifi-emu](https://github.com/jamesbraid/unifi-emu) by James Braid and other projects.
[Credits](docs/credits.md) says who did what. [NOTICE](NOTICE) has the licence texts.

## Licence and trademarks

GPL-2.0-or-later, see [LICENSE](LICENSE). Third-party attributions are in [NOTICE](NOTICE).

Not affiliated with, endorsed by or supported by Ubiquiti or the OpenWrt project. Oxidair relies on
unofficial UniFi controller behaviour that Ubiquiti can change in any update. No Ubiquiti software, firmware
or code is included, and it never installs Ubiquiti firmware. UniFi and Ubiquiti are trademarks of Ubiquiti
Inc. OpenWrt is a trademark of its holder. The names are used only to say what this software works with.
