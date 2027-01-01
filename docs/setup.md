# Setup in detail

The [guide](guide.md) leads through an installation step by step. This page has what it leaves out: the
requirements in detail, the installer script, the choice of a model, every option, and the two commands
that check your setup.

- [Requirements in detail](#requirements-in-detail)
- [The installer script](#the-installer-script)
- [Pick a model](#pick-a-model)
- [Let the AP find the controller](#let-the-ap-find-the-controller)
- [Options](#options)
- [Check your setup](#check-your-setup)
- [Stop, or move to another controller](#stop-or-move-to-another-controller)

## Requirements in detail

- **OpenWrt** with `apk` or `opkg` (25.12, 24.10 and 23.05). The daemon is a
  static Rust binary. Check the free space on `/overlay` (or `/` without
  an overlay) and allow room for the packages below. See
  [size and memory measurements](packaging.md#size-and-memory).
- **The Wi-Fi radios switched on in OpenWrt.** Up to OpenWrt 24.10 a fresh
  install has them off (`uci set wireless.radio0.disabled=0`, the same for
  the other radios, then `uci commit wireless; wifi`). A radio that is
  switched off locally stays out of UniFi. One that you switch on after the
  adoption gets its settings when Oxidair starts the next time
  (`/etc/init.d/oxidair restart`). A radio switched off in UniFi
  keeps its name there and can be switched on again, even after a reboot.
- **A UniFi controller** on the same network that the AP can reach on port
  8080, and that can reach the AP's adoption SSH port (default 2222). Over
  IPv4, or over IPv6 when the controller has no IPv4 address. A link-local
  IPv6 address needs its interface: `http://[fe80::1%25br-lan]:8080/inform`.
- **The network cable in a port of `br-lan`.** The daemon leaves the wired
  ports as they are. On a router whose `wan` port is outside `br-lan`
  (OpenWrt's default), use a LAN port, or add `wan` to `br-lan` and delete
  the `wan` and `wan6` interfaces. Otherwise Wi-Fi clients get no address.
- **Full wpad** (`wpad-mbedtls`, `wpad-wolfssl` or `wpad-openssl`) instead of
  `wpad-basic-*`: Needed for 802.11k/v and the runtime deny
  list. Swap it over a cable with `sh /usr/lib/oxidair/full-wpad.sh` (the
  installer does this for you, the package only names the command). It downloads
  everything first, and the basic one comes back when the full one does not
  start ([how it works](packaging.md#the-full-wpad)). With less than 3072 kB of
  free flash space or 16 MB of free memory it does not start.
- **Installed with the package:** `hostapd-utils` (immediate block/unblock),
  `kmod-nft-bridge` (guest isolation with bridge connection tracking and
  ordinary VLAN protection) and `kmod-veth` (fast roaming with UniFi APs).
- **Optional:** `usteer` (band steering), `tc-tiny`, `kmod-sched-core`,
  `kmod-sched`, `kmod-ifb` (rate-limit shaping), `snmpd` (SNMP: After
  installing it run `/etc/init.d/oxidair reload`. The daemon runs it
  with the UniFi's settings and switches OpenWrt's own `snmpd` service off),
  `alsa-utils` (Locate beep), `lldpd` (LLDP neighbours).

**For guest WLANs** prefer a separate guest VLAN. With the guest portal
it needs a DHCP server, and the router must let guests reach the
portal's TCP ports (including 8444 for the HTTPS redirect). On the shared LAN
guests must get their address by DHCP. They stay cut off when `br-lan`
has no address in the gateway's subnet (management on another interface,
on a `br-lan.<vid>` other than 1, or over IPv6 only), and the log says
`GUEST: Guests on the shared LAN are cut off: The gateway of br-lan is not
known`. See [guest filtering](internals.md#isolation) for the
requirements.

## The installer script

Instead of a package you can [build](packaging.md#cross-compile-the-static-binaries)
the directory `dist/openwrt/` and copy the whole of it to the AP, for example
to `/tmp/oxidair`. Keep `architectures`, `bin/`, `files/` and `install.sh`
together. This works with both package managers.

```sh
cd /tmp/oxidair && sh install.sh
```

The installer checks free flash, adds `hostapd-utils`,
`kmod-nft-bridge`, `kmod-veth`, `usteer` and `alsa-utils`, installs `/usr/bin/oxidair`,
`/etc/init.d/oxidair`, `/etc/init.d/oxidair-early`, `/etc/init.d/oxidair-guests` and
`/etc/config/oxidair` (an existing config is kept), replaces a basic `wpad` with the
full one ([how](packaging.md#the-full-wpad), a failure leaves the basic one), and
prints the closest UniFi models.

## Pick a model

The AP shows up in UniFi as the model you choose, and UniFi offers the
settings of that model. Choose it before the adoption. `oxidair -models`
lists all of them. `oxidair -ap local -suggest` ranks them for this AP (same
bands, then Wi-Fi generation, then streams). The default `U7PG2`
(UAP-AC-Pro) is the only one with measured capability data.

For a router with four LAN ports, choose an in-wall model such as
**U6-IW** (`U6IW`) to see the ports and their wired clients in UniFi. Set
`uplink_port` to the jack that leads to the controller.
[Port settings](internals.md#in-wall-ethernet-ports) work on DSA ports in
`br-lan`. On `swconfig` the jacks are read-only.

## Let the AP find the controller

Normally you put the address of the controller into `inform_url`. Use an IP
address: A host name only works if the AP can resolve it. Don't know the
address? Let the AP announce itself:

```sh
uci set oxidair.main.discovery='1'
uci commit oxidair
/etc/init.d/oxidair restart
```

The UniFi then lists the AP as pending for 15 minutes, and on Adopt it
tells the AP where the controller is. In that time any host in the AP's own subnet
can adopt it, so set `discovery_from` to the controller's address where
the LAN is shared with others.

## Options

All options are in `/etc/config/oxidair`, in the section `main`. Set one with
`uci set oxidair.main.<option>='<value>'`, then `uci commit oxidair` and
`/etc/init.d/oxidair restart`.

| Option | Default | What it does |
|---|---|---|
| `enabled` | `0` | `1` runs the daemon |
| `model` | `U7PG2` | The UniFi model to be adopted as ([Pick a model](#pick-a-model)) |
| `inform_url` | `http://192.168.1.1:8080/inform` | The controller's address |
| `apply` | `1` | `0` only logs what would be changed ([Safety](safety.md)) |
| `hostname` | the system's | The name reported before the controller names the device |
| `discovery` | `0` | `1` announces the AP on the LAN while it is not adopted ([above](#let-the-ap-find-the-controller)) |
| `discovery_from` | empty | The only addresses or networks that may adopt the announced AP. Empty means the AP's own subnet |
| `ssh_port` | `2222` | Port of the adoption SSH responder |
| `console` | not set | One more address that may adopt over SSH. The controller in the inform URL always may |
| `uplink_port` | empty | The port that is always the uplink, such as `wan`. VLANs are tagged on it too. Empty means the port the gateway is behind, else the first LAN port with link, and for VLANs the first port of `br-lan` |
| `mesh_uplink` | `0` | `1` uses the site's mesh when the cable is out or leads nowhere ([internals](internals.md#mesh-wireless-uplink)) |
| `mesh_downlink` | `0` | `1` lets other APs without a cable uplink to this one over 5 GHz ([internals](internals.md#serving-mesh-children)) |
| `force_11k` | `0` | `1` switches 802.11k on for every WLAN. UniFi has no switch for it. Needs the full `wpad` |
| `scan_neighbors` | `1` | Uses existing scans for the 802.11k/v neighbour lists. `0` lists only local radios and configured peers |
| `ft_relay` | `1` | Fast roaming (802.11r) with UniFi APs. Needs `kmod-veth` |
| `ft_verbose` | `0` | `1` logs every relayed 802.11r frame and roam announcement |
| `experience_checks` | `1` | DHCP, ARP, DNS and pings count in the Wi-Fi experience, and "WiFi Connectivity" on the dashboard is filled. The daemon only listens to these frames |
| `profile_caps` | `1` | Claims the full capabilities of the UniFi model (`U7PG2`) |
| `hw_caps` | `0` | LED abilities to claim: `2` colour, `16384` brightness. `0` means those of the model (the AC Pro has none) |
| `led_idle` | empty | `rainbow` shows a rainbow instead of steady blue, on APs with an RGB LED ring |
| `locate_beep` | `1` | Beeps on Locate, on APs with a speaker |
| `inform_every` | `0` | Seconds between status reports. `0` follows the controller (10 s, and 1 s while you watch the device) |
| `wlan_ids` | not set | The WLAN ID to report for an SSID that is disabled in UniFi ([internals](internals.md#vaps-and-clients-vap_table)) |

## Check your setup

OpenWrt's web page shows it under **Services → Oxidair**: the state, what the router can't do and why,
and the settings.

In the terminal, when the AP does not show up, does not adopt or lacks a feature:

```sh
oxidair -doctor
```

It prints one line per check: The service and its config, the running daemon
and whether it was started with the present `model` and `apply`,
the adoption state, a TCP connection to the controller, `br-lan` and the
gateway, the radios, hostapd and the packages. `WARN` and `FAIL` lines end
with a fix. `INFO` lines need none. The exit code is 0 when no check failed.
`oxidair -doctor -anon` replaces MAC and IPv4 addresses and the controller's name,
for a bug report. The options come from `/etc/config/oxidair`: Flags
like `-state` or `-model` are refused.

```sh
oxidair -plan
```

prints what the settings the controller last sent would change in OpenWrt's
config. It needs an AP that has been adopted once, and prints no plan when the
saved settings are empty or incomplete.

Both only read. They change nothing on the AP, send no inform and can run
next to the daemon.

`logread -e oxidair` shows the log: the adoption, every plan of
changes, what was applied, clamped or skipped, and each rollback.

## Stop, or move to another controller

To stop managing the AP, remove it in UniFi. The daemon goes back to
pending, and OpenWrt and its Wi-Fi are not reset. Then type
`/etc/init.d/oxidair disable; /etc/init.d/oxidair stop`. Turn off guest WLANs in
UniFi before that: After the next restart nothing keeps guests out of your network.

To adopt the AP into another controller, remove it in its old one first. If
the old controller is gone:

```sh
/etc/init.d/oxidair stop
rm /etc/oxidair/state/state.json
/etc/init.d/oxidair start
```

The AP is then pending again. An adopted AP takes a new key over SSH only
with the site's device login.
