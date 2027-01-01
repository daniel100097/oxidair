# Safety

Oxidair changes the network settings of a router that may be hard to reach. This is how it keeps the router
reachable, and what it never does. The rules against attackers are in the
[security model](internals.md#security-model).

- **Log-only mode**: With `apply '0'` (flag: No `-apply`) the daemon only logs
  the changes it would make. `oxidair -plan` prints them once.
- **Automatic rollback**: Before each apply the touched UCI packages are
  backed up and an on-AP timer restores them after 5 minutes unless the
  change is confirmed. 20 s after an apply (2 s after MAC list changes made
  in hostapd) the daemon checks that every enabled radio with interfaces is
  up, that each of its WLANs is on the air and that the controller can still
  be reached. If not, it rolls back at once. A WLAN that is still starting
  (channel selection, radar check) gets up to 2.5 minutes more.
  If only the controller was unreachable, the AP tries once more after it
  answers, without the IP settings that cut the AP off. After a rollback
  UniFi can show the AP as ready even with the old settings still in use.
  Check `oxidair -doctor` for the reason and time, then correct the settings or
  provision the AP again.
  After a power cut the AP tries to restore an unfinished change before
  networking starts. If repeated attempts fail, `oxidair -doctor` reports
  where the files are saved. They can contain passwords. Keep them private.
- **Another network for the AP** (Network Override): The controller has to answer
  to the AP's new address, or the AP goes back to its old network, also after a
  power cut. The same choice is not tried again until it changes in UniFi. The other
  settings are applied ([details](internals.md#management-vlan-network-override)).
- **MAC lists without a Wi-Fi restart**: A plan that changes only MAC filters
  (Lock to AP, MAC filter) is applied in the running hostapd. Only the
  clients it denies are disconnected.
- **Cable and mesh uplink are kept apart**: The mesh watcher joins when no
  cable has link for 20 s, or when the gateway stops answering through the
  cable. It takes the wired ports out of the bridge first, and puts them back
  only after the wireless uplink is gone. On a bridge that filters VLANs they
  stay in, and a cable with link removes the uplink. Both can still be bridged
  in some cases, for example for up to 2 s after a network reload ([all the remaining cases](internals.md#the-watcher)).
  A kernel rule drops the cable's frames for that time, so it is no loop.
  Disabling mesh for the site in the controller stops future joins and keeps the current
  uplink while no cable has link. The uplink goes, and is not added again, when
  a cable is the uplink again or nobody can ask whether it is, when a wired port
  cannot be taken out of the bridge, when the AP restarts, or when a device is plugged
  into the AP and one of these happens: The gateway does not answer over the
  mesh for 60 s, the uplink is not associated for 60 s, or the watcher stops or
  restarts ([details](internals.md#the-watcher)). Switching `mesh_uplink`
  off on the AP removes the uplink.
- **Never applies Ubiquiti firmware**. Remove never resets OpenWrt.
- The AP never starts serving DHCP, DNS or router advertisements on its LAN:
  Guest DNS runs on a separate port for guest clients only, VLAN interfaces
  have no address. Only with the guest portal on a VLAN the AP takes one there,
  and serves nothing but the portal to its own guests. In the VLAN that UniFi
  chooses for the AP itself it has the services that it had in the LAN.
- Secrets (WLAN passphrases, the device key, password hashes) go to UCI over
  stdin, never on a command line or in the log. State files are mode 600.
- Only accounts the daemon created itself are touched for Device SSH
  authentication. Root and system accounts never are.
