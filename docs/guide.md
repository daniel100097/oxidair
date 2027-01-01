# Guide: Your OpenWrt router in UniFi

Oxidair makes an OpenWrt router show up in UniFi as a UniFi access point. This guide installs it step by step. You don't need to be a networking expert.

**Oxidair runs on real hardware**, on [this router](../README.md#tested-devices). On another model something can be different. Wi-Fi can stop working and the router can become unreachable, so please follow the order below.

**Stuck?** Open an issue: say which step, what you saw, which router and which OpenWrt version, and add the output of `oxidair -doctor -anon`. It replaces addresses and the name of your UniFi, and prints no passwords. Read it before you post it.

- [Before you start](#before-you-start)
- [1. Open a terminal](#1-open-a-terminal)
- [2. Does the router fit?](#2-does-the-router-fit)
- [3. Which file?](#3-which-file)
- [4. Install](#4-install)
- [5. Connect it to UniFi](#5-connect-it-to-unifi)
- [Coming from unifi-openwrt](#coming-from-unifi-openwrt)
- [6. Ten short checks](#6-ten-short-checks)
- [7. When that works](#7-when-that-works): guests, mesh, management VLAN, Ethernet sockets, the full Wi-Fi package
- [8. Updates](#8-updates)
- [9. Back to unifi-openwrt](#9-back-to-unifi-openwrt)
- [10. Remove everything](#10-remove-everything)

## Before you start

- Use a **spare router** that nobody needs. Not your main router, and not while someone depends on the network.
- Make a backup in UniFi.
- Make a backup of the spare router: open its web page, then **System → Backup / Flash Firmware → Generate archive**.
- Keep the router's own firmware file. Never put UniFi firmware on it. If UniFi offers an update for this access point, ignore it. Oxidair refuses it.

**If you can't reach the router any more:** leave it switched on, plug the original cable back in and wait six minutes. It goes back to the last working settings by itself. If that doesn't help, pull the power for ten seconds and wait another five minutes. If that doesn't help either, open the page of your model on [openwrt.org/toh](https://openwrt.org/toh/start) and look for "failsafe" (rescue mode) or the reset button. A reset deletes the settings. Then load your backup.

## 1. Open a terminal

You type the commands of this guide into a terminal on your computer:

- **Windows:** open the Start menu, type `powershell`, press Enter.
- **macOS:** open the app **Terminal**.

Every command is one line. Copy it, paste it, press Enter. Replace the words in CAPITALS first, as the text says. When a block has several lines, you can paste them all at once.

Log in to the spare router. Replace `AP` with its address:

```sh
ssh root@AP
```

The first time it asks `Are you sure you want to continue connecting`. Type `yes`. Then type the password of the router's web page. You don't see it while you type.

- **"Permission denied":** the password is wrong. If you have never set one, press Enter.
- **"REMOTE HOST IDENTIFICATION HAS CHANGED":** normal after a reset of the router, or when another router had this address before. Type `ssh-keygen -R AP` and try again.

"On the router" means: in this window, after the login. "On your computer" means: in a second window, without the login. `exit` ends the login.

## 2. Does the router fit?

It needs:

- OpenWrt **23.05, 24.10 or 25.12**, already installed. This guide doesn't install it. Whether your model can run it, and how, is on [openwrt.org/toh](https://openwrt.org/toh/start). If you can choose, take 24.10: in 25.12, OpenWrt's own network service sometimes crashes once while the router starts. It recovers by itself
- **128 MB of memory** or more
- **10 MB of free storage** or more

Type on the router:

```sh
ubus call system board      # model, and the OpenWrt version after "version"
free                        # memory: the first number after "Mem:"
df -k /overlay              # free storage: the number under "Available"
```

128 MB of memory show up as about 110000 or more. 10 MB of storage are 10000. Is there less? Then stop here.

**It must work as an access point, not as a main router:** a cable leads from one of its **LAN** sockets (not WAN) to your network, and only your main router gives out addresses. Is it already like that? Then go on with "Can it download?" below.

A router with a fresh OpenWrt is not like that yet. It has the address `192.168.1.1`, maybe the same as your main router. Connect **only your computer** to one of its LAN sockets, log in with `ssh root@192.168.1.1` and type:

```sh
uci set network.lan.proto='dhcp'
uci -q delete network.lan.ipaddr
uci -q delete network.lan.netmask
uci set dhcp.lan.ignore='1'
uci -q delete dhcp.lan.dhcpv6
uci -q delete dhcp.lan.ra
uci commit network
uci commit dhcp
reboot
```

Then connect a LAN socket of it to your network. It gets a new address from your main router. You find it in UniFi under **Clients** or on the page of your main router, usually with the name "OpenWrt". Use this address for `AP` from now on. It can change when the router restarts. If the router doesn't answer, look there again.

**Can it download?** A router with a fixed address often has no name server. Then it finds no address on the internet, downloads no packages, and its clock is wrong. Type on the router:

```sh
ping -c 1 downloads.openwrt.org
date
```

- **The ping gets an answer and the date is right:** go on with Wi-Fi.
- **`bad address`, or no answer:** the name server or the way to the internet is missing. Either switch to DHCP with the lines above, or keep the fixed address and type these lines. Replace `MAINROUTER` with the address of your main router:

  ```sh
  uci set network.lan.gateway='MAINROUTER'
  uci add_list network.lan.dns='MAINROUTER'
  uci commit network
  /etc/init.d/network reload
  /etc/init.d/sysntpd restart
  ```

  Wait a minute and type the two lines from above again.
- **Only the date is wrong:** type `/etc/init.d/sysntpd restart`, wait a minute and look again. With a wrong date downloads can fail as well.

**Wi-Fi:** open the router's web page (the address `AP` in your browser) and go to **Network → Wireless**. Oxidair leaves a radio alone that is switched off here. So switch on **all of them, 2.4 and 5 GHz, before you adopt the router**. UniFi only sends settings for the radios it knows. On a fresh OpenWrt they are often off and have **no password**, so anyone nearby could get into your network. For every Wi-Fi in the list:

1. Click **Edit**, then **Wireless Security**. If it says "No Encryption", choose "WPA2-PSK" and type a password as **Key**. Click **Save**.
2. Click **Enable** if it is shown. The router applies it at once. Wait until the message is gone.

At the end click **Save & Apply**.

Did you switch on a radio after the adoption? Then type `/etc/init.d/oxidair restart` on the router, and it gets its settings too.

## 3. Which file?

On OpenWrt 25.12 type `cat /etc/apk/arch`. On 23.05 and 24.10 type `opkg print-architecture` and ignore the lines `all` and `noarch`.

The answer is part of the file name. Example: `aarch64_cortex-a53` on 25.12 means the file that ends in `_aarch64_cortex-a53.apk`. Older versions use the one that ends in `.ipk`. It has to match exactly. If there is no such file, stop and open an issue with the answer.

The files are on the [Releases page](https://github.com/daniel100097/oxidair/releases/latest), together with the list of checksums, `SHA256SUMS`, and `targets.md`, a list of well-known routers for each name. You can also [build the files yourself](packaging.md#package-the-binaries).

Copy it to the router. On your computer, go to the folder with the file you downloaded (type `cd ` with a space, drag the folder into the window, press Enter). Then replace `FILE` and `AP`:

| OpenWrt | Copy it |
|---|---|
| 25.12 | `scp -O FILE root@AP:/tmp/oxidair.apk` |
| 23.05, 24.10 | `scp -O FILE root@AP:/tmp/oxidair.ipk` |

If it says `unknown option -- O`, leave out the `-O`.

Then compare the checksum. On the router, this must show the same long number as the line of your file in `SHA256SUMS`:

```sh
sha256sum /tmp/oxidair.*
```

Another number? Copy the file again. The copy in `/tmp` is gone after a restart. Then copy it again, too.

Now look whether the older program is on the router:

```sh
ls /etc/init.d/unifi-openwrt
```

- **"No such file or directory":** go on with step 4.
- **It shows the name:** skip steps 4 and 5 and go to [Coming from unifi-openwrt](#coming-from-unifi-openwrt).

## 4. Install

Type on the router:

| OpenWrt | Install it |
|---|---|
| 25.12 | `apk update && apk add --allow-untrusted /tmp/oxidair.apk` |
| 23.05, 24.10 | `opkg update && opkg install /tmp/oxidair.ipk` |

The router needs internet for this. Did a download fail, or was the power cut in the middle? Then type the same line again.

It says `installed, disabled`: The program is there, and switched off. It may also print a line about `wpad-basic`. That is only a tip, you don't need it now.

If it says `No space left on device` or `Only have ... available`, the router has too little storage. Nothing was installed and the router works as before.

## 5. Connect it to UniFi

Type this on the router. Replace `CONTROLLER` with the address of your UniFi, four numbers with dots. That is the address you open UniFi with in your browser. With a UniFi gateway or console it's often the address of your main router. The line with `apply=0` means: only look, change nothing.

```sh
uci set oxidair.main.model='U7PG2'
uci set oxidair.main.inform_url='http://CONTROLLER:8080/inform'
uci set oxidair.main.apply=0
uci set oxidair.main.enabled=1
uci commit oxidair
/etc/init.d/oxidair enable
/etc/init.d/oxidair start
```

If you want to use the Ethernet sockets, read [Ethernet sockets](#7-when-that-works) below **before** you go on.

Now open UniFi. Under **Devices** an "AC Pro" waits for you. Check that it has the address of your spare router, then click **Adopt** and wait for **Online**.

**Nothing there after two minutes?** Type `oxidair -doctor` on the router. `FAIL  controller` means that it doesn't reach your UniFi: the address is wrong, or UniFi isn't running. Correct it by typing the line with `inform_url` again, then:

```sh
uci commit oxidair
/etc/init.d/oxidair restart
```

Create a test Wi-Fi with a password in UniFi, for this access point only: **Settings → WiFi → Create New**. At "Broadcasting APs" choose **Specific**, click **Select APs** and tick the one with the address of your spare router. Wait a minute, then type on the router:

```sh
oxidair -doctor     # checks everything, changes nothing
oxidair -plan       # shows what would be changed
```

Is there a line with **FAIL**? Type `oxidair -doctor` once more after two minutes. If it is still there, stop and [read what it means](setup.md#check-your-setup) or open an issue. `INFO  settings: New settings are being applied` is normal, even if it says "interrupted". It is gone after a minute or two.

**WARN** is only a hint. Two are common:

- `radios: All are disabled`: switch the Wi-Fi on first, see step 2.
- `hostapd: ... is a basic build`: you can leave it like that at first. Later see [The full Wi-Fi package](#the-full-wi-fi-package).

`oxidair -plan` should name your test Wi-Fi. Wi-Fi networks that you made in UniFi for all access points are in the list as well. The Wi-Fi that the router had until now is switched off.

Now switch it on. Leave the network cable plugged in. Wi-Fi restarts once or twice:

```sh
uci set oxidair.main.apply=1
uci commit oxidair
/etc/init.d/oxidair restart
```

After about two minutes the test Wi-Fi is there. If UniFi can't be reached in that time, or the power goes out, the router takes the change back by itself and keeps its old Wi-Fi. It tries again later, usually within ten minutes.

From now on the device login of UniFi also works on this router, with full rights, like on a UniFi access point. So keep that password to yourself. You find it in UniFi under **Devices → Device Updates & Settings → Device SSH Settings**. Your own password for the router stays as it is.

Go on with step 6.

## Coming from unifi-openwrt

Oxidair takes its place. You don't remove anything by hand. Your settings stay, UniFi shows the same access point, and you don't adopt it again. Guests can't use the internet for a minute or so, and some have to log in again. Do you come from version 0.6.1 or earlier? Then read [what changes](upgrading.md#coming-from-unifi-openwrt-061-or-earlier) first.

Do this with the network cable plugged in. First save the old settings, and keep the file of the old program in case you want to go back. On your computer:

```sh
scp -O root@AP:/etc/config/unifi-openwrt unifi-openwrt-settings.txt
```

Then type on the router:

| OpenWrt | Change to Oxidair |
|---|---|
| 25.12 | `apk add --allow-untrusted /tmp/oxidair.apk '!unifi-openwrt'` |
| 23.05, 24.10 | `opkg install /tmp/oxidair.ipk` |

On 25.12 the last word matters, with the quotes and the exclamation mark. It allows the old program to be taken away. Without it you get `unable to select packages` and nothing changes.

Some lines look like errors here, and when you go back or remove the program: `Command failed ... (Not found)`, and on 23.05 and 24.10 also `Collected errors` with a line about a `conffile` or about `/etc/config/oxidair`. They are normal: your settings file was kept or moved, and the program had already stopped.

It must say `took over the settings and the state of unifi-openwrt`. (On 25.12 it prints `oxidair disabled` just before that. Ignore it.) Oxidair then starts by itself if the old program was switched on in its settings. Check it after two minutes:

```sh
oxidair -doctor
```

From now on the commands have the new name: `oxidair` instead of `uow`, and `oxidair` instead of `unifi-openwrt` in all `uci` and `/etc/init.d` lines.

What is moved and what stays is in [Upgrading](upgrading.md#coming-from-unifi-openwrt).

## The page in OpenWrt

Everything about Oxidair is also on the router's web page: open `http://AP` in your browser and go to **Services → Oxidair**. Is it not in the menu? Log out of the page and in again once.

- **Status:** does Oxidair run, does UniFi answer, are its settings in use?
- **What UniFi sees:** the model that UniFi takes the router for, next to what it really is.
- **Wi-Fi networks from UniFi:** which ones are on the air, and what was left out and why.
- **What works on this router**, and what doesn't, with the reason.
- **Settings:** the same as in step 5, without the terminal. **Only look** is `apply=0`.

## 6. Ten short checks

Switch off mobile data on the phone. Undo each change afterwards.

| | Do this | You should see this |
|---|---|---|
| 1 | Join the test Wi-Fi and open a web page | The page loads |
| 2 | Look at the phone in UniFi under Clients | Right name, address and access point |
| 3 | Change the Wi-Fi password in UniFi | The old one no longer works, the new one does |
| 4 | Set the test Wi-Fi to 2.4 GHz only, then to 5 GHz only | The phone works on both |
| 5 | Block the phone in UniFi, then unblock it | It is out, and can join again after the unblock |
| 6 | Give the phone a low speed limit, wait half a minute and run a speed test | Slower, and fast again without the limit |
| 7 | Choose another channel | The phone comes back by itself |
| 8 | Restart the router from UniFi | Online again, the phone works. Note how many minutes it took |
| 9 | Click Locate | A light on the router blinks, if it has one |
| 10 | Pull the power for ten seconds | Everything comes back by itself |

**Something wrong?** Open an issue with the number of the check, what you saw, and the output of `oxidair -doctor -anon`.

**All fine?** That helps too: fill in the device report under "New issue", and your router gets a row in the [table of tested devices](../README.md#tested-devices).

## 7. When that works

These three were tested with the genuine UniFi in virtual machines. On real hardware only the guest Wi-Fi was set up so far. Is yours the first? Please [tell us](../CONTRIBUTING.md#reporting-a-device).

**Guests.** Create a guest Wi-Fi with the hotspot login. Expected: first the login page, then internet. Before and after the login a guest must not reach your other devices. If one does, switch the guest Wi-Fi off and report it in private, as [SECURITY.md](../SECURITY.md) says.

**Mesh** (second router without a network cable). Adopt both with a cable first, both need 5 GHz. Switch on Wireless Meshing in UniFi. Does UniFi refuse that? Then there are too many Wi-Fi networks: at most four, and switched-off ones count. Then type on the router that keeps its cable:

```sh
uci set oxidair.main.mesh_downlink=1
uci commit oxidair
/etc/init.d/oxidair restart
```

and on the one that will lose it the same with `mesh_uplink=1` in the first line. Pull its network cable, not the power, and wait a few minutes. UniFi should show "Meshing" in the column **Uplink**. The status stays Online. Set the value to `0` to go back.

**Management VLAN.** This gives the router itself an address in another network. So far it was tried only in emulators.

1. The network has to reach the router: on a UniFi switch the port to the router must let that VLAN through.
2. It doesn't work together with mesh in Oxidair. Is a guest Wi-Fi with the login page on? Then that Wi-Fi needs a network (VLAN) of its own.
3. In UniFi, open the router and choose the network under **Network Override** in its settings.
4. The Wi-Fi goes off for a moment, and the router gets a new address. UniFi shows it.

Does UniFi not answer there? Then the router goes back to its old network by itself after about five minutes. It tries again only when you choose something else. Switch Network Override off before you remove Oxidair or install an older one.

**Ethernet sockets.** For a router with four LAN sockets use `model='U6IW'` in step 5 instead of `U7PG2`, before you adopt it. Also tell it which socket leads to UniFi, for example `lan1`:

```sh
uci set oxidair.main.uplink_port=lan1
```

The names are on the router's web page under **Network → Interfaces → Devices**. If you aren't sure which one it is, leave the option out and ask in an issue.

### The full Wi-Fi package

OpenWrt comes with a small Wi-Fi package, `wpad-basic`. Help for phones that move between access points, and Wi-Fi with a user name and password (Enterprise), need the full one. `oxidair -doctor` tells you whether your router has the small one. Plug the network cable in, then type on the router:

```sh
sh /usr/lib/oxidair/full-wpad.sh
```

It downloads everything first, and the Wi-Fi stays on meanwhile. Then the Wi-Fi goes off for a minute or two. If the new package doesn't start, the old one comes back. At the end it says how it went. You can close the window while it works: type the same line again to see how far it is.

- **`Nothing was changed`:** the line also says why, for example that the download failed. Try again later.
- **The power was cut in the middle?** The router puts the small package back while it starts. Then type the line again.
- **`There is no Wi-Fi`:** leave the cable in, and type the line again.

## 8. Updates

**A newer Oxidair.** Copy it to the router and install it like in steps 3 and 4. Settings and adoption stay. On 23.05 and 24.10 you may see `Collected errors` and a line about a `conffile`. That is normal: your settings were kept. Guests may see the login page again for half a minute. They don't have to log in again.

**A newer OpenWrt.** An OpenWrt update deletes every program that was added, Oxidair too. The settings and the adoption stay if you keep **"Keep settings"** ticked. Your Wi-Fi stays on as well, except for guest Wi-Fi: it goes off by itself, because without Oxidair nothing would keep guests out of your network.

1. Is this router connected by mesh, without a network cable? Then plug the cable in first. Mesh doesn't work without Oxidair.
2. Update OpenWrt.
3. Install Oxidair again like in steps 3 and 4. From 24.10 to 25.12 you need the other file, the one that ends in `.apk`. It goes on with the old settings by itself. Do this before you update OpenWrt another time, otherwise you have to adopt the router again.
4. Wait two minutes and check with `oxidair -doctor`. Guest Wi-Fi is on again by itself.

Guest Wi-Fi is off and you don't know why? Type `logread -e oxidair`. If it says `Oxidair is missing`, go on with point 3. The log marks nearly every line of Oxidair as `err`, the good ones too. Only the words count.

## 9. Back to unifi-openwrt

Only if you came from there. Settings and adoption stay again. Copy the old file to the router as `/tmp/old.apk` or `/tmp/old.ipk` like in step 3. Then type on the router:

| OpenWrt | Go back |
|---|---|
| 25.12 | `apk add --allow-untrusted /tmp/old.apk '!oxidair'` |
| 23.05, 24.10 | `opkg remove oxidair && opkg install /tmp/old.ipk` |

Guest Wi-Fi goes off, and the old program switches it on again within a few minutes. Check it with `uow -doctor`.

## 10. Remove everything

Switch off guest Wi-Fi, mesh and Network Override in UniFi, plug all cables back in and wait five minutes. Remove the access point in UniFi. If UniFi refuses, wait a minute and try again. Then type on the router:

```sh
/etc/init.d/oxidair disable
/etc/init.d/oxidair stop
```

| OpenWrt | Remove it |
|---|---|
| 25.12 | `apk del oxidair` |
| 23.05, 24.10 | `opkg remove oxidair` |

If a guest Wi-Fi is still on, this switches it off. Without the program nothing would keep guests out of your network. Removing the program also deletes the login that UniFi made on the router. Your own login stays. Then delete what is left and restart:

```sh
rm -f /etc/config/oxidair* /etc/config/unifi-openwrt* /etc/config/*.pre-unifi-*
rm -f /etc/init.d/oxidair-guests /etc/rc.d/S19oxidair-guests
rm -rf /etc/oxidair /etc/unifi-openwrt
reboot
```

The other Wi-Fi names that UniFi made are still there. To get the router back exactly as it was, load your backup on the same page where you made it (**System → Backup / Flash Firmware → Restore backup**).
