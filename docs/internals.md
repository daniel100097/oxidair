# Internals

How Oxidair works, for contributors. Everything here was worked out against
UniFi Network 10.6 and UAP firmware 6.8.2. Other versions may differ.

- [Security model](#security-model)
- [How the daemon runs](#how-the-daemon-runs)
- [Recorded results](#recorded-results)
- [Upgrading](#upgrading)
- [Protocol: Inform, adoption, keys](#protocol-inform-adoption-keys)
- [Config translation: System_cfg to UCI](#config-translation-system_cfg-to-uci)
- [Stats in the inform](#stats-in-the-inform)
- [Setup check: `oxidair -doctor`](#setup-check-oxidair--doctor)
- [UniFi AP "satisfaction" / WiFi Experience score: How it is computed](#unifi-ap-satisfaction--wifi-experience-score-how-it-is-computed)
- [Models and capability profiles](#models-and-capability-profiles)
- [Status LED](#status-led)
- [Mesh (wireless uplink)](#mesh-wireless-uplink)
- [VLANs](#vlans)
- [Guest WLANs and the guest portal](#guest-wlans-and-the-guest-portal)
- [RF scan and 802.11k neighbour list](#rf-scan-and-80211k-neighbour-list)
- [802.11r: Fast roaming with UniFi APs](#80211r-fast-roaming-with-unifi-aps)

## Security model

The daemon runs as root on the AP and changes its Wi-Fi, network and logins
on a controller's word. This is whom it believes, and the rules the code
keeps to. A change that breaks one of them is a bug, whatever else it does.

**Trusted**

- Root on the AP.
- The controller that adopted the AP. It is known by one thing only: The
  AP's own key, handed over at adoption. Not by its address, and not by the
  factory key.

**Not trusted**

- Other hosts of the AP's network, also when they use the controller's
  address.
- Guests, before and after they log in to a portal.
- Programs on the AP that do not run as root.
- Whatever is on the air: Beacons, neighbouring APs, client frames.
- Any packet that is not encrypted under the AP's own key, once it has one.

**What UniFi's protocol does not allow to fix**

- Before adoption every device uses the same public factory key, over plain
  HTTP. Whoever answers a new AP first can adopt it, as with a new UniFi AP.
  Adopt on a network you trust. Discovery widens this to the AP's subnet for
  its 15 minutes, which is why it is off by default.
- Replies carry no counter. A reply recorded on the way can be sent again
  while the key is the same. With AES-GCM it cannot be altered. The AP's
  own inform sent back to it is refused, as it has no reply type.
- AES-CBC, used until the controller switches GCM on, has no integrity
  check.
- The guest portal's cookie format is the controller's: AES-CBC without an
  integrity check. The AP can only parse it strictly and limit the tries.

**Rules**

1. After adoption, a reply counts only if it decodes under the AP's own key.
   A packet that is not encrypted is never taken. Once the controller has
   switched GCM on, only GCM replies count.
2. A new key for an adopted AP comes from the controller under the old key,
   or over SSH from a client with the site's device login. A source address
   alone is enough only until the controller has answered under the AP's
   key for the first time (a second try of an adoption), never after.
3. Text from the controller (replies, `system_cfg`) is data. Before it
   becomes part of a file name, a shell script, a `uci` batch or an `nft`
   ruleset it is checked against the characters that place allows, or
   quoted by the one function for that place ([`sh_quote`](../crates/openwrt/src/client.rs), the UCI batch
   writer). When in doubt the value is refused and the log says so.
4. A file that root writes and then runs, or reads back and believes, never
   sits in `/tmp` or another directory others can write to. The daemon's
   runtime directory is `/var/run/oxidair` (mode 700), its state
   directory `/etc/oxidair` (mode 700).
5. Secrets (keys, passphrases, password hashes) travel on stdin and are
   stored mode 600. They are never part of a command line, and a log line
   shows `<secret>` or `<hidden>` in their place, nothing worked out from them.
6. When a security setting cannot be applied as the controller asked, the
   WLAN or the feature stays off. It is never opened with weaker settings.
   A guest WLAN whose rules cannot be built or loaded is cut off: Its
   clients would otherwise be ordinary clients of the LAN. The rules are
   loaded before the apply that starts a guest WLAN, and a failure is tried
   again every 30 seconds. A guest WLAN that would come on the air, or get
   another interface name, while neither its rules nor the cut-off can be
   loaded is kept off. The rest of the apply goes on.
   Not closed:
   - After a restart of the AP the Wi-Fi is up before the daemon has loaded
     the rules. Until then the guests are cut off by the rules that the daemon
     saved for this (`guest-boot.nft`, see
     [When the rules are loaded](#when-the-rules-are-loaded)). The first start
     after an update from a version without them has none. The same goes for a
     guest WLAN that was added, or whose interface got another name, shortly
     before: The rules are saved when the names have settled, usually within a
     minute, after a long radar check or while netifd lags behind up to 5
     minutes later.
   - A guest WLAN whose name changes without an apply has no rules until the
     next look, up to 10 seconds: Its schedule gives it the name of an
     ordinary WLAN, or an ordinary WLAN's schedule moves it to a new one.
   - A schedule or a change by hand renames a guest interface while the AP
     reports no radios: That WLAN has no rules until the radios are back,
     and after a restart of the daemon until the plan that follows.
   - The controller makes an ordinary WLAN a guest WLAN while the AP reports no
     radios: It has no guest rules until the radios are back.
   - An interface name that could not be worked out has no rules for a second
     or two after it appears.
   - When the names cannot be read just before an apply, the apply goes on. A
     new guest WLAN then has no rules until a reading works again. That is
     tried every second during the apply once the radios are known, and
     otherwise every 30 seconds.
   - A guest WLAN that the controller takes away is remembered until it is off
     and 6 minutes have passed, because a rollback can bring it back. The
     daemon does not remember it over a restart of its own. A rollback can
     bring back a guest WLAN that its schedule has off. When the schedule
     switches it on after more than 6 minutes it has no rules until the next
     configuration from the controller.
   - Guests whose DHCP bindings were cleared are to be disconnected. When the AP
     then reports no radios for more than 2 minutes, they are not. They have no
     access until they renew their lease.
   - One apply makes an ordinary WLAN a guest WLAN and takes it off a radio.
     When it is rolled back, the WLAN has no rules on that radio until the
     next configuration from the controller.
   - The rollback that the AP does by itself, after the daemon has died, does
     not add the old names.
   - A guest WLAN that is on the air already stays there when nft fails and
     its name does not change. Without rules from before it is open.
   - An interface name of the user's own (`ifname`) with characters other than
     letters, digits, `.`, `_` and `-` is refused, and no guest rules load.
   - Without `kmod-nft-bridge` nothing can be cut off. The guest WLAN is on
     the air and the log says `GUEST FAILED`.
7. Every listener is named here with who may reach it. The adoption
   responder (TCP 2222 by default): The controller's addresses (the inform
   host, `option console`), the AP's own present address, and with discovery the
   AP's subnet for its 15 minutes. `option console` counts only when it is
   set: The default of `-console` lets nobody in. Two commands, no shell.
   `snmpd` (UDP 161) runs only when the controller switches SNMP on, with
   its community. The portal callback (TCP 8882) accepts only IPv4 traffic
   marked by the guest redirect rules while the portal is active. Grants
   require a valid cookie and the current guest association. Every refused
   cookie gets the same answer, and refused tries are limited per guest and
   overall. The
   portal redirector (TCP 8085) and the guest DNS forwarder (5300) listen
   on the AP's address, so any host of the LAN can reach them: The first
   only answers with a redirect to the portal, the second only forwards
   DNS to the LAN's servers. On a guest VLAN with the portal the AP has an
   address too. There only packets of its own guests reach the redirector (TCP 8086), the
   callback and the DNS forwarder, and nothing else reaches any service
   ([Portal on a VLAN](#portal-on-a-vlan)). The DHCP client there hears every
   host of that VLAN. Its answer is data: The daemon checks it before use.

### Tests of the security model

Add a test when you change how the daemon enforces a rule. The links below
lead to the tests for each rule.

1. [`inform_once_key()`, `inform_once_gcm_only()`, `inform_once_reflected()`](../crates/oxidair/src/run_tests.rs).
2. [`apply_adopt_on_adopted_ap()`, `load_old_state()`, `keys_from_replies()`](../crates/device/src/session_tests.rs).
3. [`history_name_from_version()`](../crates/device/src/session_tests.rs),
   [`hostile_settings()` for the management VLAN](../crates/translate/src/management_tests.rs),
   [`hostile_settings()`](../crates/openwrt/src/guest_tests.rs),
   [`batch_control_characters()`](../crates/openwrt/src/apply_tests.rs).
4. [`no_shared_temp_files()`, `runtime_directory()`](../crates/openwrt/src/apply_tests.rs).
5. [`secrets_in_the_plan_text()`](../crates/translate/src/translate_tests.rs),
   [`umask()`](../crates/openwrt/src/users.rs).
6. [`closed()`, `guest_boot_file()`, `boot_script()`](../crates/openwrt/src/guest_tests.rs),
   [`missing_gateway()`, `dhcp_server()`, `uplink_is_no_guest()`, `frame_types()`, `set_guest_gateway()`, `portal_vlan()`](../crates/openwrt/src/guest_arp_tests.rs),
   [`set_guest_read_fails()`, `uncovered()`, `guest_ifnames_after()`](../crates/openwrt/src/guestifs_tests.rs),
   [`rules_before_apply()`, `rules_in_sync_ap()`, `follows_reload()`, `closed_when_unreadable()`, `load_retry()`](../crates/oxidair/src/guest_tests.rs),
   [`kept_off()`, `kept_off_retry()`, `never_open()`, `sequences()`](../crates/oxidair/src/guest_sim_tests.rs),
   [`mesh_down()`](../crates/translate/src/meshdown_tests.rs),
   [`needs_a_cable()`](../crates/openwrt/src/meshdown_run_tests.rs),
   [`down_boot()`](../crates/openwrt/src/meshdown_tests.rs),
   [`boot_saved()`](../crates/oxidair/src/guest_binding_tests.rs).
7. [`who_may_adopt()`](../crates/oxidair/src/start.rs),
   [`filter()`, `fair_callback()`, `same_answer()`, `client()`, `lockout()`, `limit_restart()`, `redirect_to_login()`, `sender_on_vlan()`](../crates/oxidair/src/portal_tests.rs),
   [`window()`](../crates/oxidair/src/portallimit.rs),
   [`portal_cookie_strict()`, `strict_object_random()`](../crates/device/src/portal_tests.rs),
   [`protection()`, `problems_of_a_lease()`, `dhcp_event()`, `plan()`, `plan_random()`](../crates/openwrt/src/guest_vlan_tests.rs),
   [`mac_of_a_syn()`](../crates/openwrt/src/guest_syn_linux.rs).

Found a hole? See `SECURITY.md`: Report it in private.

## How the daemon runs

The main loop in `crates/oxidair/src/run.rs` owns the
[`Daemon`](../crates/oxidair/src/daemon.rs). Its
[`Core`](../crates/oxidair/src/daemon.rs) holds the settings, the state directory
and the device [`Session`](../crates/device/src/session.rs). The other parts,
such as the guest rules and the radio reports, borrow the core when they
need it. A worker does not need the device key to report a station leaving.

While waiting for the next inform,
[`Daemon::wait_inform`](../crates/oxidair/src/run.rs) handles messages from
other threads over channels. A scan can take several seconds. Its worker
sends the results one radio at a time. The scan queue is bounded and the
worker also listens for a stop request while sending. The optional rainbow
effect has its own thread. Stopping it waits for the last LED write, so it
cannot overwrite the next colour.

The [`Client`](../crates/openwrt/src/client.rs) runs commands on the AP.
With `-ap local` it uses the local shell. With `-ap host:port` it starts
the system's OpenSSH client. Set `-ap-user`, `-ap-key` and `-ap-known-hosts`.
It checks the AP's Ed25519 host key against that file, ignores the usual
SSH configuration and shares a connection through a private control socket
when it can. This is separate from the SSH server that accepts adoption
requests from the controller.

### Files on flash

A router loses power at any moment, and its flash can be full. Every file that
the daemon or its scripts keep in `/etc` is therefore written whole or not at
all: under another name, forced to flash, then renamed
([`write_file_atomic`](../crates/device/src/session.rs), and `put` of
[`PUT`](../crates/openwrt/src/client.rs) in scripts). Without the second step
some file systems keep the new name and lose the data. The state directory is
forced to flash after the rename as well, as F2FS can keep a new name in memory
for a minute. In scripts the text has
to go through `put`: The `grep` and `awk` of BusyBox write a part and report
success when the flash is full, its `cat` does not.

What is damaged all the same does not stop the start:

| File | What happens |
|---|---|
| `state.json` | The daemon takes `state.json.spare`, a second name of the last state that had the same key, and asks the controller for the settings. Guests log in again. With both damaged the AP starts as a new one. The bad file stays as `state.json.damaged`. A file that cannot be read at all (an error of the flash) is an error, not a reason to forget the adoption |
| `system_cfg.txt` | Its size has to be `system_cfg_bytes` of `state.json`. Otherwise nothing is planned from it, as WLANs could be missing. It is renamed to `system_cfg.txt.damaged`, and the controller is asked to send the settings again |
| `ssh_host_ed25519.pem`, `ssh_host_ed25519_rsa.pem` | An empty or cut off file is replaced by a new key. Any other file that holds no usable key stays, and the daemon uses a new key until it ends. So it does when the flash takes no file |
| `auto_channel.json`, `unhandled.json`, `network-refused.txt` | Ignored, and written again when needed |
| `/etc/oxidair/users` | The logins of the controller are found again by their description in `/etc/passwd` |

After Remove in the controller the spare copy is deleted with the key in it.

When the controller's settings cannot be written, the daemon removes the old
versions in `system_cfg.history` and tries again. If that does not help, it
reports `cfgversion` 0, so the controller sends the settings with every inform
until there is room. The AP keeps its present settings meanwhile.

### A link that OpenWrt has missed

When many links change at once, as at the start of an AP with VLANs, the
kernel drops link events. netifd reads all links again then, but it can lose
the answer as well and not notice it. It was fixed in October 2026 (netifd
8a268294), and 25.12.7, 24.10.8 and 23.05.6 do not have that. In that state
`ubus call network.device status` says `"carrier": false` for a bridge whose
`/sys/class/net/<name>/carrier` is 1. netifd never asks for an address there,
and the AP cannot be reached until the next restart. In the emulator with
25.12.7 this was so after 4 of 54 starts with VLANs, twice without this
package, and after none of 30 with the default settings.

The daemon compares the two every ten seconds in its first three minutes, then
every minute. Where they differ it writes the alias of the device
(`/sys/class/net/<name>/ifalias`) with the text it has. The kernel then reports
the link again and netifd goes on. Nothing is switched off, and nobody is
disconnected. See [linkwatch.rs](../crates/openwrt/src/linkwatch.rs).

## Recorded results

Oxidair began as a port of unifi-openwrt, and its tests still compare it with what
that program did. They read [testdata/golden](../testdata/golden/) with
[`cases`](../crates/base/src/golden.rs). Each line holds a case name, an input and
the recorded result. For instance,
[`golden_fields()`](../crates/openwrt/src/unifi_tests.rs) reads the current and
previous AP readings and compares the whole inform report. A missing key, `null`
and an empty list mean different things to the controller.

`cargo test --locked --workspace` checks all of them. The files hold the names of the
old package, and `cases` puts the new ones in. Nobody records them again: Find the
reason for a difference before you change an expected result.

### What differs on purpose

- **A command has a time limit.** The daemon runs its shell commands one
  after the other, so one that never ends (a hanging `ubus`, a driver that
  does not answer) stopped everything, and procd saw a healthy process. After
  five minutes the command is ended now, counts as failed and is in the log
  (`COMMAND: no end after 5m0s`). Each one has a process group of its own. The
  group gets a SIGHUP, never a SIGKILL: What has to go on after the end of its
  script runs under `setsid` or ignores SIGHUP (`trap "" HUP`), above all the
  rollback timer. A new script that starts something to stay has to do the same.
  An apply or a restore that is ended this way is in the state after a power
  cut, and the same steps bring the AP back. See
  [exec.rs](../crates/base/src/exec.rs).
- **The inform interval has an upper limit** of ten minutes, whatever the
  controller asks for. Nothing reaches the AP between two informs.
- **The guest rules have a chain of their own for what guests send to the AP**, and
  other rules for single frames ([What a guest can send](#what-a-guest-can-send)).
- **The saved guest rules come before the first reading.** When the AP has no
  guest rules at the start of the daemon, it loads `guest-boot.nft` first
  (`load_guest_boot` in [guest.rs](../crates/openwrt/src/guest.rs)). Guests are
  cut off then until the rules of the settings are loaded.
- **A link that OpenWrt has missed is reported again**
  ([above](#a-link-that-openwrt-has-missed)).
- **The watcher loads the cut-off in two statements**, `create table` and the
  content, as nft 1.0.8 (OpenWrt 23.05) wants it.
- **The watcher closes the guest VLANs at once** when one of the tables
  `unifi_guest_vlan` is gone (`check` in
  [nftwatch.rs](../crates/openwrt/src/nftwatch.rs)), without waiting for the main loop.
- **The portal's listeners have a limit per device** as well as per address
  ([Portal](#portal)).
- **The login page on a guest VLAN does not wait for the first plan** after a
  start of the daemon, nor for the AP's addresses on the VLANs after a change.
- **An apply removes what an earlier one has left** that was cut off by a power
  cut or a kill: backups, half-written copies and staged files. It does so under
  the lock and only without a marker, so never while a change is pending or being
  taken back, and only for names that are ours to the last character. A rollback
  that still reads its backups after its marker is gone keeps its file in the
  runtime directory until it is through (`REMOVE_LEFTOVERS` and `keep_backups`
  in [apply.rs](../crates/openwrt/src/apply.rs)).
- **The full `wpad` comes with a script.** The recorded text of `-doctor` has a long command
  that removes the basic package before it downloads the full one. A router on which the
  download failed had none at all. [full-wpad.sh](packaging.md#the-full-wpad) has all files
  first. The tests put its name in the place of the recorded command.
- **The AP's own address can be in a VLAN** ([Network
  Override](#management-vlan-network-override)). The scripts that read the AP and the
  rules for its bridge ask which one that is. Without the override the rules are the
  recorded ones.
- **The guests' DNS forwarder starts again when the AP gets another address.** It kept
  listening on the old one, and guests on the AP's own bridge had no DNS.
- **The AP's own address on the adoption port is the present one**, not that of the start
  of the daemon.
- **hostapd can read its MAC list after a change without a Wi-Fi reload.** The
  apply ran with `umask 077` to its end, so the new
  `/var/run/hostapd-<interface>.maclist` was for root alone. hostapd runs as the
  user `network`. At its next start it refused the whole radio, also after a
  rollback, until a reboot. The file is made anew and readable now, the reloads
  of an apply and of its rollback run with `umask 022`, and the next apply repairs
  the files of an older version.

The recorded files stay as they are. [testdata/changed](../testdata/changed/) lists each
change in the rules and the larger scripts with its reason, and the test makes it in the recorded result
before it compares.

## Damaged input

A panic ends the release program, and guests, the air and the controller
send it data. So every function that reads such data has a test called
`robust_...`. It takes real input, cuts, repeats, swaps and nests parts of
it, makes numbers and lengths too large, and checks each call for a panic,
for its time and for its memory. A failure is shown with an input made as
small as possible. [robust.rs](../crates/base/src/robust.rs) does this, and each
crate has its tests in a file like [this one](../crates/device/src/robust_tests.rs).

They run with the other tests, with a few hundred calls each and the same
numbers every time. After a change to a parser run more of them:

```
OXIDAIR_ROBUST_RUNS=100000 OXIDAIR_ROBUST_SEED=7 cargo test --workspace robust
```

A new parser gets its own test, or a line in an existing one. What a failure
shows becomes a case in the normal tests of the parser.

## Upgrading

See the [upgrade checklist](upgrading.md) before installing.
With apply enabled, the first plan can restart Wi-Fi to add
`bridge_isolate`, change Low and Medium transmit power, narrow the list of
automatic channels, apply `wpa_group_rekey` or start a previously skipped
Enhanced Open WLAN. VLANs need `kmod-nft-bridge`.

An older release could set `disabled` on a radio without recording
`uow_disabled`. There is no way to distinguish it from one the operator
disabled. The daemon leaves it off until the operator clears the option.
A downgrade keeps UCI options that the older release does not manage.
Compare with the backup and follow the [reboot procedure](#portal-on-a-vlan)
for guest VLANs.

## Protocol: Inform, adoption, keys

How Oxidair talks to a UniFi controller as a UniFi AP. Code:
`crates/inform` (packets, payload), `crates/device` (session, replies,
SSH adoption, syslog). Sources include the protocol notes in
[open-unifi](https://github.com/lucavb/open-unifi) and
[unifi-emu](https://github.com/jamesbraid/unifi-emu) and what UniFi
Network 10.6 did on the wire. Class names
like `gliBtHTTrWRd` are obfuscated names in the controller's
`lib/internal/internal-dependencies.jar` (Network 10.6.109). They change
between releases.

The HTTP/1.1 client in `crates/http/src/client.rs` carries informs and
read-only requests to the UniFi API. It uses rustls for TLS. The guest
portal uses the server in `crates/http/src/server.rs`, with the time and
size limits set by `crates/oxidair/src/portal.rs`. Each listener sends logins
to the main loop over its own bounded channel. Only the main loop changes
the session or installs rules for a login.

### Inform packet

The device POSTs a binary frame to `http://<controller>:8080/inform` every
few seconds. The controller answers with a frame of the same format.

```
off size field
0   4    magic "TNBU"
4   4    packet version (big endian); devices send 0, nobody checks it
8   6    device MAC (must equal the payload's "mac", or HTTP 400)
14  2    flags: 0x01 encrypted, 0x02 zlib, 0x04 snappy, 0x08 AES-GCM
16  16   IV (also the GCM nonce: 16 bytes)
32  4    data version, must be 1
36  4    payload length (for GCM including the 16-byte tag)
40  n    payload
```

- CBC: AES-128-CBC with PKCS#7 padding. GCM: AES-128-GCM with a 16-byte
  nonce, the whole 40-byte header (length filled in) as additional data, tag
  appended.
- The key is the hex-decoded 32-hex-digit `authkey` (no key derivation).
  Before adoption every device uses the public factory key, MD5 of `ubnt`.
- A real UAP-AC-Pro sends flags `0x0003` (CBC + zlib) while pending and
  `0x000b` (GCM + zlib) once adopted. Replies come back uncompressed
  (`0x0001` or `0x0009`) with a fresh IV and the same key.
- Plain-text informs are rejected; bodies over 10 MB too.
- HTTP 404 to a pending device is normal: Keep informing.
- `inform_url` must have an IP literal as host. The controller answers
  `invalid inform_ip` to a host name.

[`interop_write()`, `interop_read()`](../crates/inform/src/packet_tests.rs)
exchange packet files for checks against open-unifi's
controller-side decoder and unifi-emu's device-side decoder (set
`INFORM_INTEROP_OUT` / `INFORM_INTEROP_IN`).

### Payload fields

JSON, one object. Sent on every inform, pending or adopted:

| Field | Value |
|---|---|
| `mac` | The AP's MAC, lowercase, colon hex |
| `serial` | MAC in upper hex without colons |
| `model`, `model_display`, `version` | From the chosen model (default `U7PG2`, `UniFi AP-AC-Pro`, `6.8.2.15592`) |
| `ip`, `hostname`, `netmask`, `gateway_ip` | The AP's |
| `inform_url`, `inform_ip` | The controller URL and its address (looked up when the URL carries a name: IPv4 first, IPv6 when the name has no IPv4 address). A link-local IPv6 address is reported without its interface: The controller answers HTTP 400 to `fe80::1%br-lan` |
| `uptime`, `time` | Seconds since boot, Unix seconds |
| `cfgversion` | `"0"` while pending, then the controller's version. A [rollback](#how-a-change-is-applied) can return it to zero to request provisioning again |
| `default`, `_default_key` | `true` until adopted |
| `state` | 1 pending, 2 managed on U7PG2 6.8.2. Adoption uses credentials and configuration state |
| `fw_caps` | `3` (nothing), or the model profile's value with `-profile-caps`, pending or adopted. Send it as an unsigned 32-bit number |
| `sshd_port` | Where the controller SSHes to adopt (see below) |
| `inform_min_interval` | `1`: The device supports live updates (see [Live updates](#live-updates)) |

Do not send `udapi_caps` without `udapi_version` (the controller then drops all
capabilities). A U7PG2 sends neither. Send no `_type` for a normal inform.

Once adopted the inform also carries `radio_table`, `vap_table` (with
`sta_table` per VAP), `if_table`, `port_table`, `sys_stats`, `system-stats`,
`stat`, `satisfaction`, `hash_id`, `guest_token` and the capability words.
[`Session::payload`](../crates/device/src/session.rs) keeps `sys_stats` and `radio_table_stats` from the OpenWrt
snapshot after adoption. Only the simulator (the `extra` argument is `None`) fills
these fields with sample values. See [Stats in the inform](#stats-in-the-inform).

### Adoption

Network 10.6 uses two paths. Handle both.

1. **SSH.** After the user clicks Adopt, the controller SSHes to the
   device's `ip` at `sshd_port` (read from the inform), logs in as `ubnt`
   and runs `syswrapper.sh set-adopt http://<controller>:8080/inform <authkey>`.
   Its SSH client offers only RSA host-key algorithms (`rsa-sha2-512`,
   `rsa-sha2-256`, `ssh-rsa`). Oxidair runs a minimal SSH responder
   (`crates/device/src/sshadopt.rs`, default port 2222) that accepts `set-adopt`
   and `set-inform` and nothing else. If the login fails the device lands in
   "adoption failed" and only Remove helps. The responder accepts
   connections only from the controller: The host of the configured inform
   URL, the host the device informs to now (the controller can move the
   inform URL at runtime, and a host name is looked up), the address in
   `option console` if it is set, and the AP's own address. Any other source
   is refused. A controller whose SSH arrives from another address than its
   inform host (one of its other addresses, or a router that rewrites the
   source) needs that address in `option console`.
2. **Inform reply.** A `setparam` whose `mgmt_cfg` holds `authkey=` and
   `use_aes_gcm=true`. Accept a new key from `mgmt_cfg` only while still on
   the factory key (otherwise a device can get stuck re-adopting).

**Once adopted**, the AP's key is what proves the controller:

- A reply counts only under the AP's own key. One under the factory key is
  ignored and logged: That key is public, so anyone who can answer in the
  controller's place could send it.
- Over SSH, a `set-adopt` with another key is taken only from a client that
  logged in with the site's device login (`users.N` in `system_cfg`, a
  SHA-512 crypt hash). The source address alone is not enough, as a host of
  the same network can borrow it. This holds from the controller's first
  answer under the AP's key. Until then a repeated `set-adopt` replaces the
  key, as after an adoption that did not complete.
- `set-inform` only moves the inform URL. It is taken as before.
- An AP whose controller is gone is made pending again by deleting
  `state.json` in the daemon's state directory and restarting the service.

After the key: A `setparam` with `mgmt_cfg` (cfgversion, LED, STUN and
management URLs) and then the full `system_cfg` (several KB of
`section.N.key=value` lines, with WLAN passphrases in them, so it is stored
mode 600 and never logged). The device echoes the new `cfgversion` and the
controller shows it as connected.

### Discovery

Off by default (`discovery '1'`, `crates/discovery`). A factory new UniFi
device announces itself on its LAN, and the controller lists it as pending
without the device knowing the controller's address. The announcement is a UDP
packet to port 10001, sent every 10 s to the broadcast address and to
`233.89.188.1`:

```
02 06 <length, 2 bytes>   then TLVs: <type, 1 byte> <length, 2 bytes> <value>
```

Version 2, command 6. UniFi Network lists a device only for command `0x06` or
`0x80` (not `0x00`, the usual answer to a `01 00 00 00` probe). A version 2
packet also needs the sequence number and the source MAC, and a repeat within
5 s is dropped unless its sequence number is higher. Integers are big-endian.

| TLV | Field | Sent |
|---|---|---|
| `0x01` | MAC | 6 bytes |
| `0x02` | MAC and IPv4 address | 10 bytes |
| `0x0A` | Uptime in seconds | 4 bytes |
| `0x0B` | Hostname | String |
| `0x0C` | Platform | The model code, e.g. `U7PG2` |
| `0x12` | Sequence number | 4 bytes, 1 or more, rising |
| `0x13` | Source MAC | 6 bytes |
| `0x15` | Model | The model code |
| `0x16` | Version | The model's firmware version |
| `0x17` | Factory state | 4 bytes, `1` |
| `0x1C` | `sshd_port` | 2 bytes, the adoption responder's port (`ssh_port`) |

The firmware string (`0x03`) and the system ID (`0x10`) are not sent: The
controller takes model and version from `0x15` and `0x16` when they are there.
On Adopt the controller logs in on the port in `0x1C` (on 22 only when that
TLV is missing) and runs `set-adopt`, as for a device it knows from an inform.
The device then shows in `stat/device` with `discovered_via: "l2"` and the
announced `sshd_port`, and it leaves the list about four minutes after the
last announcement.

An AP that announces itself does not know its controller yet, so the adoption
responder cannot limit logins to the inform host. While the AP announces
itself the responder also accepts connections from the hosts of the AP's own
subnet, or only from the addresses and networks in `discovery_from`
([`device::GuestGate`](../crates/device/src/sshadopt.rs)). Any of them can adopt the AP, as with a factory new
UniFi AP. What limits that:

- The window is 15 minutes after the service starts or after the AP is
  removed in the UniFi, never while the AP is adopted. It is measured on the
  monotonic clock, so a step of the wall clock (no RTC, NTP after boot)
  neither closes nor extends it. A restart of the service opens a new window
  while the AP is not adopted.
- The first `set-adopt` closes the window at once, whoever sends it. Such a
  connection is checked again for each command, because it can be held open:
  A later `set-adopt` on it is refused.
- Only `set-adopt` is taken from these hosts. `set-inform` is refused, because
  it would make the sender the inform host for good.
- At most 4 such connections at a time, each for 30 s.
- Every connection accepted this way is logged with its source address.

The daemon must run on the AP. The address and subnet are read from `br-lan`
each time, so a DHCP lease that comes late or changes is followed.

### Replies to handle

- `noop` with `interval` (seconds until the next inform).
- `setparam`: `mgmt_cfg`, `system_cfg`, `blocked_sta` (newline-separated MACs).
  From `mgmt_cfg` the daemon takes `cfgversion`, `authkey` (only while on the
  factory key), `use_aes_gcm`, `led_enabled` and `inform_url` ("Override
  inform host": The controller repeats the setparam until the device reports
  that address). The AP looks an inform host name up itself. While the name
  does not resolve there (OpenWrt's dnsmasq drops answers with private
  addresses), `inform_ip`, the POST and the reachability check after an
  apply use the controller address learned when the URL moved to that name:
  The SSH peer of `set-adopt`, else the previous URL's address
  (`inform_addr` in `state.json`; the log says once how to fix the AP's
  DNS). A failed lookup is tried again after a minute. A setparam repeated unchanged is answered at once three times, then
  at the normal interval.
- An empty reply means "nothing". After a bad answer the daemon keeps
  informing, up to a minute apart.
- `cmd`: `set-adopt`, `set-locate` / `unset-locate`, `kick-sta`,
  `block-sta` / `unblock-sta` (with `mac`), `authorize-guest` /
  `unauthorize-guest`, `rate-update` ([one client](#the-limit-of-one-client)),
  `scan`, `spectrum-scan`, `reboot`, `setdefault`.
- Top-level `_type` `reboot`, `setdefault`, `upgrade`.
- Refused on purpose, with a log line:
  - `get-support-file` (`token`, `pinned_pubkey`, `upload_url`): A UniFi AP
    packs logs and settings into a `tar.gz` and posts it to `upload_url` as
    a multipart form (`file`), with `Authorization: Bearer <token>` and the
    server's key pinned, expecting 204. The bundle is for Ubiquiti's
    support. For a report to this project there is `oxidair -dump`.
  - `build-ssh-session` (`uuid`, `stun`, `turn`, `username`, `password`,
    `ttl`), `ssh-sdp-answer`, `close-ssh-session`: The debug terminal. A
    UniFi AP offers a WebRTC data channel through the given STUN/TURN
    servers (a third party's) and runs a shell on it. OpenWrt has SSH.
  - `run` (`shellcmd`): UniFi firmware runs the command.
  The raw reply of an unknown request is logged without the values of
  secret-looking fields (tokens, passwords, keys).

**What nothing acts on is listed.** A reply `_type` or `cmd` the daemon
does not know, a reply field or `mgmt_cfg` key it does not read, and a
`system_cfg` section the translator does not handle are kept in
`unhandled.json` in the state directory (on the AP:
`/etc/oxidair/state/unhandled.json`, mode 600): Kind, name, count,
first and last seen, and the first one as a sample. The sample never holds a
configuration body or the value of anything named like a secret (key,
password, token, ...). The file is the to-do list for a new controller
version: At most 100 entries, a new one written at once and logged
(`unhandled ... (first time; listed in unhandled.json)`), repeat counts once an hour. Within a
handled `system_cfg` section single keys are not tracked.

**`upgrade` is never applied.** Ubiquiti firmware would brick an OpenWrt
device. The daemon downloads nothing. It reports the requested version
and resets the simulated boot time so the controller does not loop on
the upgrade. OpenWrt statistics still report the AP's own uptime.
For a manual update by URL, Network 10.6.111 sends `unknown` as the
target version. The daemon keeps the previous version in that case.
If an older daemon saved `unknown`, startup uses the model's version.
In Network 10.6.111 the AP left Updating after the refusal, but the
device list showed Update Available until the AP rebooted.

**`setdefault`** (the user clicked Remove) means "forget the controller":
The daemon goes back to the factory key, `cfgversion` "0" and no
`mgmt_cfg`, i.e. pending. It never factory-resets OpenWrt and leaves the
AP's Wi-Fi and the controller's device logins as they are. The logins go with the
settings of the next controller, or when the package is removed.
Removal closes the portal listener, rotates its token and clears guest
grants. The AP waits for a full configuration after adoption before
reopening the listener, even if the configuration version is unchanged.

### Encrypted remote syslog

With the site's syslog set to "this controller, encrypted only", the
`# syslog` section of system_cfg is only sent to devices whose `fw_caps` has
bit `0x1000000`. The controller's listener (UDP 5514) takes one datagram per
message (at most 4096 bytes):

```
AB CD DC BA | 01 | 00 00 00 01 | hash_id (8 bytes) | nonce (12 bytes) | AES-256-GCM(ciphertext || tag)
```

The additional data is bytes 0-28. The key is the device's `syslog_key`
(`syslog.remote.key`, 64 hex digits). The controller finds the device by
`hash_id` (16 hex digits, not all zero) that the device reports in its
informs. Lines are tagged `MODEL,mac12,version:` like a UAP's. Code:
`crates/device/src/syslog.rs` ([`seal_syslog`](../crates/device/src/syslog.rs)).

Unencrypted remote syslog (a syslog server set in the UniFi) is translated to
logd's `log_ip` / `log_port` instead.

## Config translation: System_cfg to UCI

The controller provisions a UniFi AP with `system_cfg`: Flat
`section.N.key=value` lines (several KB). `crates/translate` turns it into
OpenWrt UCI changes. `crates/openwrt` applies them and runs the parts that
are not UCI (nftables, tc, usteer, snmpd, hostapd runtime lists).

### How a change is applied

1. **Plan.** [`translate::plan`](../crates/translate/src/translate.rs)
   takes the controller settings, current UCI and AP features. It returns
   a list of UCI operations plus notes (clamps, skipped sections). Secrets
   (passphrases, 802.11r keys) are never printed. The old value of
   `hostapd_bss_options` is not printed either, as it can hold any hostapd option.
2. **Log-only without `-apply`** (UCI `option apply '0'`): The daemon only
   logs the plan. The packaged config has `apply '1'`.
3. **Apply with rollback.** Operations go to `uci batch` on stdin (never in
   a command line), then `uci commit` and a reload of the touched service
   (`wifi reload`, system reload, and a detached network reload). When
   `vlan_filtering` or `network.lan.device` changes, `wifi reload` runs after
   `netifd` settles, so AP interfaces re-attach to rebuilt bridges such as
   `br-lan` / `br-lan.1`. The AP commits UCI in a private staging
   directory under `/var/run/oxidair` (mode 700). A schedule change
   stages wireless and the schedule together, even if only the hours change.
   Cron leaves the interfaces alone during the apply.

   Before installing the files, the AP saves backups
   (`/etc/config/*.pre-unifi-<id>`) and a pending list in
   `/etc/oxidair` on flash, then starts the five-minute timer.
   Staging through installation holds the recovery lock. Before installing
   anything, the AP compares the originals with their backups. If another
   writer changed one it discards the staged files and plans again.
   Each copy goes to a new file beside its destination and is checked and
   synced before rename. Confirmation removes the list. Rollback claims it
   by rename, so late confirmation fails. The list records the SHA-256
   checksums before and after the change. It also marks bridge changes
   that need Wi-Fi restarted after network recovery even when the wireless
   file did not change. Every backup must be intact.
   Immediate rollback and the live timer restore even if another writer
   has changed a file in the meantime, and log the name of that file.

   At boot or after losing the timer, recovery checks each current file
   separately. It restores known versions and leaves later edits in place.
   A change confined to the watcher's own wireless uplink counts as a
   known version. The comparison uses a private UCI copy without that
   station. If the watcher has dropped the station, it decides when to
   add it back. If rollback removes it, the watcher keeps the cable
   guarded until the station is down.

   At boot `oxidair-early` (START=19) gives `oxidair restore-pending`
   one attempt with a 20-second limit before the mesh and guest guards
   and before networking. The guards run even if recovery fails.

   The daemon checks the timer process and its start time in AP uptime.
   After a reboot, a dead timer, or six minutes of uptime since arming,
   it tries the restore itself, then again after 30 and 60 seconds.
   After three failures, or as soon as recovery has restored the known
   files and left a later edit in place, it saves one set of files in
   `/etc/oxidair/failed-rollback`, logs the failure and plans
   against the current UCI. The AP requires the full health check even
   for an empty plan. `oxidair -doctor` reports FAIL until the owner has
   checked the settings and removed the saved directory. Its backups
   can contain passwords and must be kept private.
4. **Health check.** 20 s later the radios requested on must be present and
   enabled. Each WLAN the plan enables must appear as an AP section on
   its radio. When netifd reports an SSID for a named section it must match
   the plan. A missing section gets the same wait as an interface without
   a name. Anonymous sections are matched by SSID and radio. An Enhanced
   Open pair counts once. The check leaves out the mesh station and the
   VAP for children, guest WLANs kept off until their rules load, and
   scheduled sections while UCI has them disabled. Every enabled radio
   that has interfaces must
   be up (`ubus call network.wireless status`) and each of its AP interfaces
   must be on the air. netifd reports a radio as up once its setup has run,
   also when hostapd then failed to start the WLANs, so hostapd is asked for
   the state of every BSS (`ubus call hostapd.<ifname> get_status`, falling
   back to `/var/run/hostapd/<ifname>` via `hostapd_cli` or, in local mode, a
   direct `unixgram` `STATUS` query when OpenWrt has not registered the ubus
   object yet): `ENABLED` and `DFS` (the radar check before the first beacon,
   up to 10 minutes on some channels) pass. `ACS`, `HT_SCAN`, `COUNTRY_UPDATE`
   and an interface netifd has no name for yet are "still starting" and get up
   to 2.5 minutes more. Any other state fails. An interface hostapd has no
   answer for must be an AP on a channel in `iw dev`, unless another AP BSS on
   the same radio is in `ACS`/`HT_SCAN`/`COUNTRY_UPDATE` or `DFS` (sibling
   BSSes are marked still starting so the retry loop rides out a 60 s CAC and
   judges them once on the air. If only DFS-waiting siblings remain when the
   tries run out on a 10-minute weather-radar channel, DFS alone is accepted). A
   daemon on the AP must reach the inform host on its explicit port or the
   scheme default (80 for HTTP, 443 for HTTPS). HTTPS also requires a TLS
   handshake with a valid certificate for the URL host. The check sends no
   inform and uses the same address lookup as the POST. A failed check
   triggers rollback even with healthy radios. IP settings rolled back for that
   reason are remembered (`network-refused.txt` in the state directory) and
   left out of later plans, with a note in the log, until the controller
   asks for other IP settings: Without that, every later change would take
   the AP off the network for a minute and be rolled back with them.
   Only `proto`, `ipaddr`, `netmask`, `gateway`, `dns` and a change of
   `device` on `network.lan` count, also when reading an older refusal, and
   the port of the [management VLAN](#management-vlan-network-override).
   When the refused settings include a move to or from that VLAN, only
   the AP's address stays where it is.
   VLAN bridges are tried again with their WLANs unless the refused
   settings include a move between `br-lan` and `br-lan.1`. Then the
   current bridge and its VLANs stay in place together. Existing tagged
   WLANs can continue on the same VLAN. New ones wait while unrelated
   settings still apply. OK ->
   confirm (the timer exits, backups are removed); not OK -> roll back at
   once. Only a complete restore disarms the timer. A failed copy leaves
   the backups in place. A radio left with no interfaces (Disable device) is fine.

   Before touching UCI the daemon marks the settings unconfirmed in
   `state.json`. It clears the mark after confirmation. A rollback, including
   one by the timer after the daemon died, initially reports `cfgversion=0`.
   While a retry or a rollback is pending it stays at zero. Replacement
   settings wait for the pending rollback before the next plan. After a final refusal for
   this run, three repeats of the same version and settings make the AP
   report the requested version again. Otherwise Network can keep sending
   settings ahead of ordinary commands, including guest authorizations.
   The counter lives in memory. The AP logs the acknowledgement once.
   UniFi can then show the AP as ready. The refusal, time and failure
   category stay in local state and `oxidair -doctor` warns until the settings
   are replaced or confirmed.

   The state directory holds the latest request in `system_cfg.txt`.
   A successful wireless apply or an unchanged wireless plan records
   `system_cfg.confirmed`. Before changing UCI the daemon also saves
   `system_cfg.trial`, so a later request cannot replace either version.
   Both are private files (0600), replaced by rename only on change.
   Guest rules, the portal, minimum RSSI, steering, roaming assistance,
   WLAN reports and traffic policies use the confirmed settings. While
   a timer can still restore the earlier version, guests of either
   version get guest rules. The schedule is restored with wireless.
   Older installations use the request until the first confirmation.
   Device credentials and SNMP follow the latest request independently
   so a WLAN rollback does not reinstate withdrawn credentials.
   The mesh watchers keep the last confirmed policy for the wireless
   uplink and for serving children, even after a restart. Switching off
   `mesh_uplink` on the AP itself still removes the station.
   Changed settings or a new provisioning version with the same settings
   allow a fresh checked apply. When the version arrives first, the AP
   remembers the rejected version across restarts and waits for a complete
   `system_cfg` before trying again, including a retry of guest WLANs
   kept off for their rules. Changed settings also trigger a plan when
   the version stays the same.

   After a failed health check or an interrupted first apply, a successful
   inform at least five minutes after daemon startup allows one attempt
   per start. This gives the old timer time to fire. If UCI already matches,
   the same health checks must pass before confirmation. If the daemon
   dies during the retry, later starts wait for changed settings.

   When only the controller was unreachable, one successful inform at
   least a minute later allows one more apply with the same rollback timer
   and checks. Refused IP changes stay out of the plan. The AP acknowledges
   the version once the remaining settings have succeeded. The delayed retry
   for guest WLANs kept off until their rules load still runs once.

   The optional console API check verifies the certificate for the host
   given by `-console` and refuses redirects. For a private CA, pass
   `-console-ca file.pem` to use that bundle instead of the system roots.
   An IP address must match an IP address in the certificate. Without a
   certificate that verifies for that host, the daemon does not start. A
   console's own certificate usually names `unifi.local` and not its LAN
   address: Pass it with `-console-ca` and use `-console unifi.local`
   (the name must resolve on that machine), or switch the checks off with
   `-health-every 0`. The packaged service runs with `-health-every 0`.
   The inform connection uses its own trust settings.

When the controller no longer lists a WLAN, the translator deletes the
sections it made for it (`unifi_<radio>_<N>`), as they hold the WLAN's key. It
does so only while the AP reports the section's radio. Otherwise the section is
disabled, and deleted at the first plan after the radio is back. A section made
by hand is only disabled. So is one of the translator's own whose WLAN is
listed for a radio that the AP does not report, and one with local
authentication settings that keep an Enterprise WLAN off. A WLAN that is listed
but off, on a schedule or unsupported keeps its section. The key leaves
`/etc/config/wireless` only: The last versions of the controller's settings in
the state directory still hold it, and so does the backup of the apply for
about 5 minutes. A rollback brings the section back from that backup.
When a WLAN is renamed and keeps the same radio
and `wireless.N` index, the translator reuses its `unifi_<radio>_<N>`
section. Cleanup skips that section even though it still has the old SSID.
When another wanted WLAN already has that section (the controller renumbers
its WLANs after one is deleted), the new WLAN gets `unifi_<radio>_<N>x2`
(then `x3` and so on). Of two WLANs with one SSID on one radio only one is
set up: An enabled one, then one with supported security, then one with a
password, then the lower index.

Of several sections with one SSID on one radio only one is used. For a WLAN
that is on and has no schedule it is an enabled one, a `unifi_` one before one
made by hand. If none is enabled, or the WLAN is off, unsupported or on a
schedule, it is the first by name. The others are disabled, also those made by
hand. One that was on is named in the log and gets the option `uow_duplicate`.
One that was off already gets it, without a log line, only if its name sorts
before the used one. A section with this option (any value counts, also `0`)
is passed over while there is one without it, and is switched off at the next
plan if switched on by hand. The option is removed when the section is set up
again. To use the other section, delete `uow_duplicate` there, and delete the
used section or set the option on it. The next plan switches over.

Known limits:

- After a downgrade to a version without `uow_duplicate` and an update again,
  a marked section can hold newer settings than the used one until the next
  apply.
- On the update from 0.5.2 with a `unifi_` section and one made by hand both
  enabled for one WLAN without a schedule, the `unifi_` one is used and gets
  the controller's settings. The other is switched off, and clients reconnect
  once.
- A plan runs when the daemon starts, when the controller sends a new config,
  and when the daemon plans again by itself (automatic channel, changes left
  after an apply, Enterprise capabilities that could not be read, guest WLANs
  that were kept off). A duplicate switched on by hand stays on air until then.

**Automatic channel that hostapd cannot choose.** `channel 'auto'` leaves
the choice to hostapd (ACS). On `mwl8k` (Linksys E4200 v2) hostapd chose
channel 48 for HT40 on 5 GHz every time, a channel without an upper
neighbour on that radio, and gave up (`ACS: Could not (err: -3) select hw_mode for freq=5240 channel=48`).
The WLANs of that radio stay off, and netifd still reports the radio as up.
The health check looks at each BSS and fails. Before it rolls the change
back, the daemon takes a channel for that radio as described below and tries
the same config once more with it. With a wireless uplink on the radio the channel
is the parent's and ACS never runs: It shows once the AP is on a cable.

On OpenWrt 23.05.6, ACS can fail before hostapd creates the secondary
BSS interfaces that netifd lists. The probe skips a missing interface only
when hostapd reports it as `DISABLED` with `freq=0`. It still requires at
least one AP interface in the kernel without a channel.

Once a minute the daemon looks for an enabled radio on `auto` whose
interfaces are all AP interfaces without a channel. One that is still so a
minute later gets a channel from the daemon: Among the channels the radio
may use at once (not disabled, no radar detection, no "No IR" in
`iw phy <phy> channels`) and that fit the configured width as a whole
block, the block with the fewest networks in the last scans, the lowest of
equals; on 2.4 GHz 1, 6 or 11. The plan then asks for that channel instead
of `auto`, with a note, for as long as the controller asks for `auto` with
the same width. The choice is kept in `auto_channel.json` in the state
directory. Code: `crates/openwrt/src/acs.rs`, `crates/oxidair/src/acs.rs`. Measured:
5 GHz off for good with `auto` and HT40; with the daemon's choice, channel
36 at 40 MHz 2 minutes after the radio failed to start.

After a confirmed apply the daemon plans once more and logs how many changes
are left. More than none means the plan was made from a reading of the AP
that did not hold (its radios were starting): It plans again 30 s later, at
most twice in a row. If the AP reports no radios during the check, the first
reading that shows radios finishes that same check, with the same limit.

### Feature probe

[`Client::features`](../crates/openwrt/src/apply.rs) checks the AP's hostapd for what it can do:
802.11r (`hostapd -v11r`), and 802.11k/v from the binary's config keys
(`rrm_neighbor_report`, `bss_transition`; `-v11k` / `-v11v` are not real
probes). The probe reads the program once and looks for all names in that. It
runs before every plan, and a slow router needs seconds for it. OpenWrt's `wpad-basic-*` lacks 802.11k/v. Install the full `wpad-*`.
A requested feature the AP lacks is left off and noted ("clamped").

### The plan on request: `oxidair -plan`

`crates/oxidair/src/showplan.rs` calls the same [`Daemon::plan`](../crates/oxidair/src/sync.rs) as the daemon, with the
`system_cfg.txt` the daemon saved in the state directory and the options in
`/etc/config/oxidair`. The controller is not asked. Nothing is applied
or written.

- With `mesh_downlink` enabled, the plan uses the AP MAC address and model
  for the hidden network that serves mesh children. The uplink watcher
  manages the station separately.
- The plan is as new as the last settings the controller sent. The output
  gives the time. After Remove the file stays, and the output says that the AP
  is not adopted.
- No plan, exit code 1, when the file is empty or its size is not the
  `system_cfg_bytes` of `state.json`: A plan from a part of the settings would
  switch off the WLANs that are missing in it. The output also says when the
  settings can be from an earlier adoption (`system_cfg_bytes` is 0), when
  `state.json` cannot be read, and when a probe of the AP failed.
- No plan either, exit code 1, when the AP reports no radios. The daemon plans
  the wired settings of a device without radios after at least 90 seconds, and
  `oxidair -plan` does not show those.
- `auto_channel.json` is always loaded. A daemon with `apply '0'` does not load
  it, so its log can show `auto` where the plan has the daemon's own channel.
- Fast roaming is planned as with `apply '1'`: The relay counts as there when
  `ft_relay` is on and the veth driver is found. A daemon with `apply '0'`
  starts no relay, so its log can show other 802.11r changes.
- Guest rules, rate limits, band steering, device logins, SNMP and the mesh
  uplink are outside [`translate::plan`](../crates/translate/src/translate.rs). So are the scan hints in neighbour
  reports and transition requests (`scan_neighbors`). A guest WLAN that the
  daemon would keep off for now is shown as on.

### The page in LuCI: `oxidair -status`

The page under Services -> Oxidair is one JavaScript view
([status.js](../packaging/files/www/luci-static/resources/view/oxidair/status.js)). It gets all it
shows from `oxidair -status` ([status.rs](../crates/oxidair/src/status.rs)): JSON made of the checks of
`-doctor` and the plan of `-plan`. It reads only, holds no keys or passphrases, and runs once at a time.
`-status -quick` leaves out the look at the radios and the controller. The page repeats it every ten
seconds.

- **Names are data.** SSIDs and device names come from the controller and the air. The JSON has them as
  they are, and the page puts them into text nodes only.
- **Rights:** the [ACL](../packaging/files/usr/share/rpcd/acl.d/oxidair.json) allows these commands with
  exactly these arguments, and writing the config `oxidair`. Whoever may write it can point the AP at
  another controller, and a controller sets logins with all rights. So do not give it to a LuCI user
  who must not be root.
- **Last answer:** the daemon notes the uptime at which the controller answered in
  `/var/run/oxidair/contact`, in memory.

### Mapping

| system_cfg | OpenWrt |
|---|---|
| `radio.N.channel`, `ieee_mode` (`11nght20`, `11naht40`, `11acvht80`, ...), `txpower_mode` (`auto`/`high`/`medium`/`low`/`custom`), `txpower` (`auto` or dBm, used only with `custom` or when no mode is sent), `countrycode` | `wifi-device` `channel`, `htmode`, `txpower` (deleted for `auto`/`high` = the country's maximum; `low` is the radio's minimum, but at least 6 dBm as on a UAP-AC-Pro, because OpenWrt's drivers list values down to 0. `medium` is the integer midpoint between `low` and the maximum. With an unknown range the radio stays at maximum and a note is logged), `country`. With `channel` `auto` on 2.4 GHz the `wifi-device` also gets `channels` `1 6 11`, as a UniFi AP chooses (hostapd left alone also takes 12 and 13 where the country allows them). On Auto, `blklst` excludes channels and `acsdfs=disabled` excludes radar channels on 5 GHz. Both the list and the daemon fallback use channels from the local regulatory domain. A 5 GHz block must fit in full. An empty selection leaves the channel settings unchanged with a note. A fixed channel removes the managed list. Each reported radio maps to its own `wifi-device` (from `ubus call network.wireless status`), so two radios of one band (5 GHz low and high) stay apart. Without that status a band maps to its first `wifi-device`. Never by phy number (phys can renumber after a reboot) |
| `radio.N.freq` on 6 GHz | Convert a 20 MHz primary frequency in MHz to `channel` (5935 is channel 2). Zero selects Auto. Invalid or unavailable frequencies leave the channel unchanged. |
| `radio.outdoor=enabled` | `country3 0x4f` + `ieee80211d 1` (the Country IE environment byte; channel rules stay the country's) |
| `wireless.N` + `aaa.N` (one per radio x WLAN) | A `wifi-iface` per radio: `ssid`, `hidden`, `isolate` and `bridge_isolate` (`l2_isolation`, within a BSS and between isolated ports on the same AP bridge, including different bands and different isolated WLANs), `uapsd`, `dtim_period`, `disabled`, `network`. Matched to an existing interface by SSID and radio, else created as `unifi_<radio>_<N>` (`x2`, `x3`, ... added when another WLAN has that section) |
| `aaa.N.wpa`, `wpa.key.N.mgmt`, `wpa3.support`, `wpa3.transition`, `pmf.*` | `encryption` (`psk2+ccmp`, `sae`, `sae-mixed`, ...), `ieee80211w`, `key`. A WPA2/WPA3 WLAN arrives as `mgmt=SAE` plus `wpa3.transition=enabled` |
| `aaa.N.wpa.key.1.mgmt=OWE` or open with `wpa3.support=enabled` and `wpa3.transition=disabled` | `encryption=owe` and `ieee80211w=2` when hostapd and the OpenWrt loader support OWE. Otherwise the WLAN stays off. |
| Reciprocal `aaa.N.owe_devname` | On a loader that generates both BSSes together, `owe_transition=1` on a single `owe` interface creates an open BSS and its hidden OWE partner (SSID plus `OWE`). Requires matching radio and network, a visible SSID up to 29 bytes, and a hidden peer with the same SSID or that suffix. Guest, scheduled, isolated and MAC-filtered pairs stay off. |
| `aaa.N.wpa.group_rekey` | `wpa_group_rekey` in seconds (60–86400). Zero disables periodic rotation. Without the field OpenWrt keeps its own default. |
| `aaa.N.tdls_prohibit`, `eapol_version`, `auth_cache` | `tdls_prohibit=1` advertises the prohibition. Protected WLANs can select EAPOL version 1 or 2. Explicit cache settings control local PMKSA caching with `okc=0` to keep it per BSS. |
| Key management | `hostapd_bss_options wpa_key_mgmt=SAE WPA-PSK` (+ `FT-SAE FT-PSK` with 802.11r). OpenWrt adds `WPA-PSK-SHA256` whenever PMF is optional. A UAP does not, and some older Apple clients skip a BSS that offers it. The shell Wi-Fi scripts (OpenWrt up to 24.10) cut such an entry at every space, and hostapd then refuses the radio's config: There an entry of more than one word is not written, and OpenWrt's own list stays |
| `aaa.N.ft.status`, `11k.status`, `bss_transition` | `ieee80211r`, `ieee80211k`, `bss_transition` (if the probe allows). `11k.status` follows the WLAN's `rrm_enabled`, which the controller's UI does not offer: `-force-11k` (UCI `force_11k`) sets `ieee80211k 1` on every WLAN anyway |
| `macacl.N.*` (keyed by VAP devname) | `macfilter allow/deny` + `maclist`; no filter = options deleted (OpenWrt rejects `macfilter disable`). A plan with nothing but MAC filter changes is applied in the running hostapd (`deny_acl`/`accept_acl`, and the `/var/run/hostapd-<if>.maclist` file) without a Wi-Fi reload: Only clients the change denies are disconnected, and blocked clients stay on the deny list. A switch to or from allow, a plan with other changes, a missing `hostapd_cli`, or a list that does not read back as wanted reloads as before. After a live change UCI is committed but netifd's memory is not, and netifd restarts a BSS on a reload only if its config differs from what it last loaded. So after every apply that is not live, after a rollback, and once at start, the daemon also brings hostapd's lists in line with UCI the same way (no restart). Otherwise a later reload could leave a BSS running with older lists. |
| `wireless.N.minrate_data`, `beacon_rate`, `mgmt_rate`, `minrate_cck_rates` | Radio `supported_rates` / `basic_rate`, only when every WLAN on the radio raised its minimum (OpenWrt applies rates per radio, and per-BSS beacon rates need driver support). A 2.4 GHz radio with a WLAN on the default rates gets `legacy_rates 1`: The controller's default has the 802.11b rates and OpenWrt's leaves them out |
| `wireless.N.schedule_*` | The AP's cron script `/etc/oxidair/schedule.sh` turns the WLAN off during the listed windows for `schedule_invert=enabled` (WiFi Blackout Schedule). Otherwise the WLAN runs only during the listed windows. |
| `stamgr.N.minrssi.*` | Radio `rssi_reject_assoc_rssi`. The daemon also disconnects clients that were below the minimum for 30 s on one BSS, from that BSS only. `minrssi.rssi` may arrive as RSSI above noise (value - 95 = dBm) |
| `stamgr.N.loadbalance.*` | `maxassoc` on the radio's UniFi interfaces |
| `wireless.N.btm_disassoc.*` (Roaming Assistant, sent for 5 GHz VAPs) | With `status=enabled`, five fresh readings at or below `threshold` prompt an [802.11v request](#roaming-assistant) when another AP is available. The default is −75 dBm. No disconnection timer |
| `bandsteering.*` | Usteer in local mode (`prefer_5g`, `equal`), stopped when off |
| `qos.vap.N.*` (user-group rate limits, kbps) | Per-client tc HTB shaping on the VAP (download) and an IFB (upload). With no working tc or IFB the AP uses nftables policing. Both follow the kernel interface index through renames |
| `aaa.N.is_guest`, `ebtables`, `iptables`, `ipset`, `redirector` | Nftables bridge table for guest isolation, guest DNS forwarder, portal redirect. See [Guest WLANs](#guest-wlans-and-the-guest-portal) |
| `vlan.N`, `bridge.N` | Per-VLAN bridge on the cable port. See [VLANs](#vlans) |
| `mesh.*`, the `vwire` VAP | Mesh-uplink watcher. See [Mesh](#mesh-wireless-uplink) |
| `system.timezone`, `ntpclient.N.server` | `system.@system[0].timezone`, `system.ntp.server`. The daemon also compares the AP's clock with the controller's once a minute (`server_time_in_utc` in every reply). More than 30 s apart: It restarts `sysntpd`, and if the clock is still off two minutes later it sets the controller's time. Reason: On an AP with a DHCP address, OpenWrt can start the jailed `ntpd` before the lease arrives. The jail keeps the empty `resolv.conf` of that moment, so `ntpd` never resolves its servers and the clock stays wrong after every boot |
| `netconf`, `dhcpc`, `route`, `resolv` (management IP) | `network.lan` `proto dhcp` or `static` (`ipaddr`, `netmask`, `gateway`, `dns`). An explicit `proto none` leaves the LAN unnumbered so a separate management interface can own the default route. A static address other than the one the daemon reaches the AP on is refused, unless the AP [moves to another VLAN](#management-vlan-network-override) with it |
| `users.N` (site Device SSH Authentication, sha512-crypt) | Extra uid-0 logins in `/etc/passwd` / `/etc/shadow`. Only accounts listed in `/etc/oxidair/users` are touched, never root or system accounts |
| `syslog.remote.*` | Plain: `logd` with `log_ip` / `log_port` / `log_proto`, reloading `log` on apply and rollback; encrypted: The daemon forwards itself ([Encrypted remote syslog](#encrypted-remote-syslog)) |
| `snmp.*` (`version`, `community`, `user.N`) | `/etc/oxidair/snmpd.conf` (mode 600) and an snmpd procd instance. The version must be explicit and each selected version needs complete credentials. Invalid settings remove the managed configuration. With SNMP off, provisioning skips writing a temporary configuration. After an upgrade, older files stay inactive until the daemon rewrites them from valid settings. OpenWrt's own `snmpd` service is stopped and disabled while a valid managed configuration exists, because it would hold port 161 with its default config. OpenWrt's `snmpd` package is `snmpd-nossl`, so SNMPv3 auth/priv is not available |
| `ledbar.*` | LED colour and brightness ([Status LED](#status-led)) |

Radios the controller remembers but the AP does not report are ignored (the
controller never drops a radio row once reported, so get the radio list
right before the first adoption).

Changing `bridge_isolate` restarts Wi-Fi so netifd recreates the bridge
ports. On OpenWrt 25.12.7 a reload alone could leave the old flag in place.
Only ports with isolation enabled are isolated from one another. The switch
does not cover other APs or traffic routed through the gateway. A port
already isolated locally keeps that setting when the UniFi switch goes off.

### Multicast enhancement

When all active WLANs on a bridge have `wireless.N.mcast.enhance=1`,
the daemon enables `igmp_snooping` on that bridge. OpenWrt 23.05, 24.10
and 25.12 enable the querier with it. Their netifd defaults to
`multicast_to_unicast` on Wi-Fi bridge ports. Setting the same option on
the WLAN would also make hostapd request copies for every station on 25.12.
The daemon uses `ap_isolate=1` in hostapd to pass local traffic through the
bridge. Its hairpin mode still lets ordinary clients reach each other.
Client isolation and guest filtering continue to apply.

Every wired port in the bridge's UCI `ports` list needs
`multicast_router=2`. This keeps groups flowing to all wired ports,
including IPv6 neighbour solicitations to a gateway that has sent no
membership report. The daemon creates a `network.uowmcast*` device for
each port or reuses a local device already set to 2. If even one local
device lacks that setting, enhancement stays off for the whole bridge.
Removing a port removes its managed device. Turning enhancement off
removes all managed port devices and the snooping option the daemon
marked with `uow_snooping`.

A VLAN-filtering LAN bridge (`br-lan.1`), mixed WLAN settings, a mesh
link, per-client VLANs or conflicting local settings cause a skip with
a note. Separate `br-uow*` bridges for tagged WLANs remain eligible.

In the 25.12.7 emulator a joined station received unicast copies of IPv4
groups including SSDP and of IPv6 mDNS. IPv4 mDNS stayed multicast. Both
wired ports received all four groups as multicast. DHCP, IPv6 neighbour
discovery and router advertisements worked across the two ports.
The U7PG2 exempts both SSDP and IPv6 from conversion. Linux can flood
unknown groups while it learns listeners. This feature cannot enforce
access restrictions.

### Multicast and Broadcast Control

With `wireless.N.bcfilt.status=enabled`, broadcasts and multicast going
to clients of that WLAN pass from the AP's main MAC and from the source
addresses in enabled `wireless.N.bcfilt.K.mac` entries. Include the gateway.
As on the U7PG2, ARP and reverse ARP also pass on a WLAN without client
isolation. To keep address assignment and discovery working, the daemon
also exempts DHCP replies and IPv6 router and neighbour discovery. These
exceptions leave guest restrictions in force. With no valid source or
without nftables bridge support the WLAN stays on without this filter.
If loading the table fails, the daemon logs once and retries after 30
seconds, doubling the delay up to ten minutes. Changed rules, including
a new interface index, are tried immediately.

The separate `bridge unifi_bcfilt` table checks forwarded and locally
generated packets. It checks group Ethernet addresses and multicast IP
destinations, including packets already addressed to a listener by the
bridge. With normal OpenWrt hairpin forwarding the daemon sets hostapd's
`ap_isolate=1` so traffic between stations also goes through the bridge.

Like [rate limits](#rate-limits-across-wi-fi-reloads), the rules follow
the kernel index of each active AP interface. They can take a few seconds
to appear after startup or a Wi-Fi reload. Offloaded traffic may bypass
the bridge. Use the filter to save airtime, never to isolate clients.

### Client actions

- **Block / Unblock** (`cmd block-sta` / `unblock-sta`, and the `blocked_sta`
  list): `hostapd_cli deny_acl ADD_MAC` / `DEL_MAC` on every BSS, re-asserted
  every 30 s and after each Wi-Fi reload (needs `hostapd-utils`). Without
  hostapd_cli: A 90 s `del_client` ban, refreshed. The BSSID identifies the
  control socket even if a schedule changes the interface name. The running
  allow list omits blocked clients until they are unblocked. The configured
  list stays in UCI.
- **Reconnect** (`kick-sta`): `del_client` with ban time 0.
- **Disable device**: The controller sends a config without WLANs and LED
  off. The translator disables the AP interfaces.

## Stats in the inform

What the daemon reads on the AP and where the controller expects it. Code:
`crates/openwrt/src/collect.rs` (reading), `crates/openwrt/src/unifi.rs` (inform
fields), `crates/openwrt/src/satisfaction.rs`, `crates/openwrt/src/satisfaction_leaves.rs`,
`crates/netcheck` (connection checks).

[`Snapshot::fields`](../crates/openwrt/src/unifi.rs) compares consecutive
readings. Each [`Client`](../crates/openwrt/src/client.rs) owns a
[`StationSink`](../crates/openwrt/src/satisfaction.rs). The report loop
and the hostapd listeners share that AP's history of rates, stream counts
and departures through it. With connection checks
enabled, [`StationSink::set_checks`](../crates/openwrt/src/satisfaction.rs)
connects the score to the packet observations in `crates/netcheck`.

### Reading the AP

Every inform: `ubus call system board` / `info`, `ubus call iwinfo devices`
then `info`, `assoclist`, `txpowerlist` and hostapd's `get_clients` per
interface, `iw survey dump`, antenna masks, `/sys/class/net/*/statistics`,
`/proc/net/arp`, `/proc/stat`.
One reading takes about 0.2 s on a dual-core ARM AP. Interfaces are
discovered each time (phy numbers can change after a reboot). The daemon's
own scan interface `uowscan*` is skipped.

A phone that moves to a WLAN on another network stays in `/proc/net/arp` with
its old address as well for some minutes. The report takes the entry on the
bridge that the client is on now
([`address_on_the_bridge_of_the_client()`](../crates/openwrt/src/unifi_tests.rs)),
and none when the AP only knows one on another bridge.

An interface can disappear between listing it and reading its stations.
If a previously readable interface, the device list or uptime is missing,
the daemon retries immediately once. A device that iwinfo lists but has
never been able to read does not trigger retries. Uptime can also come
from `/proc/uptime`. A measured zero is valid.

After the retry, working interfaces still report their current measurements.
A missing interface keeps its last reading for at most a minute. Repeating
a report does not restart this minute. An empty station list on a readable
interface takes effect at once, as does a client moving to a working BSS.
The daemon uses no held readings for traffic limits, minimum RSSI or
Roaming Assistant. Setup and health checks still use strict collection.

U7PG2 6.8.2 (`mcad` 0x41dc04) builds the radio and VAP tables only when
`fill_ap_info_full` succeeds. Network 10.6.109 (`gliBtHTTrWRd`, bytecode
633–735) takes a missing VAP list as empty and can log a missing radio
table. When the entire AP cannot be read, the daemon therefore continues
to send the last measurements with advancing uptime. After one minute
it logs a warning once per outage. Clients and measurements can stay
out of date until a reading succeeds. Informs and controller replies
continue on schedule so the controller can still send repairs.

While netifd sets a radio up, `network.wireless status` lists the radio's
interfaces without their names for some seconds, and the interfaces can
exist already. Such an interface belongs to the wifi-device of its wiphy
(`ubus call iwinfo info` on the wifi-device names the wiphy), when one
wifi-device is on that wiphy. Before this it was a radio of its own, with
no frequency and so taken for 2.4 GHz, and the names the daemon reports
(`wifi0`, `wifi1`) moved for that moment. A plan made then put the
controller's 5 GHz settings on the 2.4 GHz device and switched the 5 GHz
WLANs off. Seen on a Linksys E4200 v2 at every boot on a cable with the
wireless uplink still in its config: The watcher removed the uplink and
reloaded the Wi-Fi as the daemon started. The early script (see
[The watcher](#the-watcher)) now removes it before the network starts.

### CPU and memory

Network 10.6.109 (`system/xFcFXmUmQb`, bytecode 1350–1476) reads
`system-stats` for the history graphs. As in U7PG2 6.8.2 (`mcad` 0x41dc04),
CPU use is the change in the first seven counters of `/proc/stat` from
user through softirq, less idle and iowait, divided by the total change.
A first sample or invalid delta gives zero. `sys_stats.mem_used` is total
minus available RAM in bytes, falling back to total minus free when
`ubus call system info` has no `memory.available`. The same byte count
divided by total RAM gives memory use. Both percentages have one decimal.

### Radios: `radio_table`

The radios are the managed `wifi-device`s of `ubus call network.wireless
status`, each with its band from UCI, plus what iwinfo reads from its AP
interfaces (channel, power, stations). A radio with no interface up (no WLAN
yet, or waiting on DFS) is still reported, with the UCI channel and width,
as a UniFi AP lists its radios with or without WLANs: Otherwise a freshly
adopted AP shows no band and the controller cannot put a WLAN on it. An
interface on no channel (frequency 0) takes the band of its `wifi-device`.
The radios are named `wifiN` in band order (2.4, 5, 6 GHz) and, within a
band, by `wifi-device` section, so the names do not move when an idle radio
comes up. For `radio.N.status=disabled` the translator sets both `disabled`
and `uow_disabled` on the wifi-device. The latter keeps it in this order as
an idle radio without WLANs until the controller switches it back on and
the translator removes the marker. A locally disabled radio without the
marker stays hidden, preserving the names on APs that use only some radios.

One row per radio (`wifi-device`), named `wifi0`, `wifi1`, ... (`ng` = 2.4 GHz, `na` = 5 GHz,
`6e` = 6 GHz). Fields: `name`, `radio`, `channel`, `ht`, `tx_power`,
`min_txpower` / `max_txpower`, `nss`, `radio_caps`, `is_11ac`, `has_dfs`, ...
from the model profile and the hardware.

Network 10.6.109 (`gliBtHTTrWRd`, radio merge 554–707) reads the power
limits, antenna information and restricted channel range. `iwinfo
txpowerlist` supplies the limits in dBm, including a real zero. Ignore
255 dBm (seen on 6 GHz with `ath12k`). With no usable entries the AP can
still report the `iw phy` maximum for the current channel and frequency,
rounded down to whole dBm. Unknown limits are absent. Network defaults
them to zero. The low and medium presets still require both limits from
iwinfo and use at least 6 dBm for low. Current `tx_power` comes from
`iwinfo info`. An antenna mask gives neither gain nor mounting, and the
country's enabled channels do not identify a board's hardware restrictions.
The daemon leaves these fields out. Network defaults to a built-in antenna.

The same reader takes `bw` and `extchannel` from the VAP (2363–2407).
`iw dev` gives the operating width when its primary and frequency agree
with iwinfo. Otherwise use a recognized iwinfo `htmode`. An idle radio can
still report the configured width in `ht`. At 40 MHz a center frequency
10 MHz above or below the primary gives `extchannel` +1 or −1 respectively.
Omit it otherwise, following U7PG2 6.8.2 (`umac.ko`,
`ieee80211_ucfg_get_extchan` and the mode table at `.rodata+0x1a48`,
`mcad` 0x41cecc).

The controller's UAP inform reader (`gliBtHTTrWRd`) and history sampler
read channel use from **`radio_table[].athstats`** (`cu_total`, `cu_self_rx`,
`cu_self_tx`, `cu_interf`, percent). The daemon also sends the same readings
in `radio_table_stats` and copies `cu_interf` to the radio row.
Network 10.6.109 (`gliBtHTTrWRd`, bytecode 499–560) checks for `cu_total`
and reads both shares with it. The daemon needs two surveys of the same
radio, frequency and width with increasing active time. A retune, restart,
missing busy time or invalid busy delta leaves a gap. Total use is the
change in busy time divided by the change in active time.

Where receive and transmit time are both available and fit within busy
time, their shares use the same denominator. Rounding is to whole percent,
with receive limited to the remaining busy share. Interference is the
remainder. The daemon prefers BSS receive time where available. Plain
receive time can include other networks, so interference is an estimate.
Without a reliable split the daemon sends only the total and applies no
interference penalty to the experience score.

Reported on `mwl8k` (Marvell 88W8366, OpenWrt 23.05): The driver's survey
is one sample from the last channel change, so the counters do not move
and channel use never updates in the controller.

### VAPs and clients: `vap_table`

One row per AP interface, named after the controller's devname for that
WLAN and radio (`wireless.N.devname`, e.g. `wifi0ap0`), else `ath0`, `ath1`,
... across radios. A VAP reports `INIT` and `up=false` when hostapd reports
startup, channel selection, DFS wait or a disabled BSS. Before hostapd
registers the BSS on ubus, the AP checks the control socket through
`hostapd_cli` or directly when running locally. With an enabled
BSS, missing status or a different BSSID it keeps the `RUN` fallback.
Network 10.6.109 takes live radio settings from running VAPs and can
fall back to an initializing one. Empty client VAPs and radios report
`satisfaction` of -1, which the controller skips in site averages.

Other fields include `essid`, `bssid`, `radio`, `radio_name`, `channel`, `up`, `usage`
(`user`, `guest` or `uplink` for the mesh uplink), `is_guest`, `id` (the WLAN id from
system_cfg), byte and packet counters, `tx_retries`, `wifi_tx_attempts`,
`wifi_tx_dropped`, `avg_client_signal`, `satisfaction`,
`anomalies_bar_chart` ([the shape](#what-is-reported-mcad-json-writer---verified)).

The AP keeps per-VAP transmit totals in RAM. Each inform adds the changes
since the last reading for stations still on that BSSID and interface
index. A rename or departure keeps the totals. A new association, roam or
counter reset starts a fresh station baseline. A new interface or daemon
starts at zero. Traffic before the first sample and after the last sample
of an association is unknown. Interface byte and packet totals come
directly from the kernel.

For PPSK, iwinfo can list stations under a separate netifd interface
named `<BSS>-v<vid>`. When iw reports it as `AP/VLAN`, the collector
merges those stations by MAC into the parent on the same phy. This keeps
the WLAN ID and avoids advertising a synthetic VAP for the VLAN.
A station reports `vlan_id` from its live `br-uow<vid>` bridge or AP/VLAN
interface. Guest WLANs report `usage` as `guest` and set `is_guest` on
the VAP and stations. Where mac80211 debugfs exports station flags,
`PS_STA` supplies `state_pwrmgt` and bit 16 of `state`. The AP sends
`is_11r` only for an FT suite selected in the station MIB returned by
`hostapd_cli all_sta`. The collector asks for this MIB only on interfaces
where iwinfo or hostapd saw stations. It reads the interface counters
with shell builtins and gets both disabled and configured radio names
from one filtered UCI read. These optional readings require no configuration
changes. Missing flags or suite information leave the fields absent.

If OpenWrt broadcasts a WLAN disabled in UniFi, `system_cfg` may omit its ID.
`-wlan-ids 'Example=2,Example Guest=3'` (UCI `wlan_ids`) overrides the reported
short ID for each listed SSID on all bands. Provisioning is unchanged.
Commas separate the entries, so an SSID with a comma cannot be listed.
The short ID of a WLAN is the number in `wireless.N.id`, next to its
`wireless.N.ssid`, in `/etc/oxidair/state/system_cfg.txt`. For a WLAN
that is disabled now, look in the older copies in `system_cfg.history/` there:
One from when the WLAN was enabled for this AP has it (the last 20 are kept).

Clients are only in `vap_table[].sta_table[]` (never top level): `mac`,
`signal`, `rssi` (signal - noise), `noise`, `tx_rate`, `rx_rate`, `uptime`,
`tx_bytes`, `rx_bytes`, `tx_retries`, `ip` (see below),
**`chwidth`** (an index: 0 = 20, 1 = 40, 2 = 80, 3 = 160 MHz; the larger of the rx and tx widths),
`satisfaction`, `satisfaction_real`, `satisfaction_now`,
`satisfaction_reason`, `satisfaction_reason_now`, `anomalies`,
`anomalies_now` ([meaning](#what-is-reported-mcad-json-writer---verified)),
`authorized` (guests).
Also, as a UAP reports them (checked against a UAP-AC-Pro 6.8.2's own
inform):
`is_11n` / `is_11ac` / `is_11ax` from hostapd's flags for the association
or from the current rates, whichever says yes (the rates alone are not
enough: A Wi-Fi 4 client's keep-alives go at legacy rates); `tx_mcs` (the tx rate's MCS index, -1 for
a legacy rate) and `nss` (spatial streams of the rates, the most seen for
the client; left out until known), from which the UI shows Wi-Fi 4/5 and
1x1/2x2 (`radio_proto` is the controller's own: `g` for a client without
HT, `ng` with); `wifi_tx_attempts` (estimated successful transmissions),
`wifi_tx_dropped` (tx failed) and the movement since the previous inform,
`wifi_tx_attempts_mov`, `tx_retries_mov`, `wifi_tx_dropped_mov` (0 on the
first reading and when the counters restart), `tx_retry_burst_count` 0;
`tx_power` (the radio's, in half dB: 34 at 17 dBm). No `ccq`: A UAP's is not
a retry ratio (877 for a client with 912 retries on 985 packets).

Network 10.6.109 computes retry percentage from changes in the cumulative
counters as 100 × retries / (attempts + drops + retries). For 100 packets
including 5 failures, plus 50 retries, the AP reports 95 attempts and the
controller gets 33.3%. Linux 6.12 mac80211 counts packets before completion
(`tx.c`), then records retries and failures in `status.c`. The default
`sta_info.c` counters include failures in packets. This is an estimate
because nl80211 counts packets as MSDUs and MMPDUs, retries and failures
as MPDUs. Aggregation, fragmentation and driver overrides can change the
relationship. The estimate floors at zero. The AP's experience calculation
uses its own raw packet and retry samples as before.

The controller hides its own element-adopt and mesh VAPs in its device
view but keeps the user ones.

### Rate limits across Wi-Fi reloads

Limits, WLAN names and broadcast filters come from `system_cfg.confirmed`.
Until the first confirmation after an upgrade, a rollback can still use
the traffic policy saved in `state.json` by an earlier daemon.

A schedule can change the name of a running AP interface. Each inform
matches the WLAN by SSID and radio to its current interface. With limits
configured, the daemon also checks `iw dev` between informs after four
seconds and collects again if the links changed. The nftables meters
match `iif` and `oif` by index so a new WLAN cannot inherit the rule by
taking the old name. For tc, `/var/run/oxidair/shape-<index>` records
the directions in use across daemon restarts. Cleanup finds the current
name by index and removes the redirect before deleting `uowif<index>`.
Only successful additions are recorded. The daemon sends classes and
filters in batches to `tc -batch -`, stopping on the first failure. Without
batch support it uses nftables. Older releases left no ownership
record for `ifb-<name>` devices and qdiscs. If they were active at upgrade,
a reboot clears them. If a queue is already in use, check which other
service manages it. The daemon logs once and retries after 30 seconds,
doubling the delay up to ten minutes. While waiting it still checks for
link changes and applies a changed rate or a new interface immediately.

### The limit of one client

A client with a speed limit profile of its own, and a guest whose voucher has
a limit, get it by command, not in `system_cfg`:

```json
{"_type":"cmd","cmd":"rate-update","mac":"02:00:00:00:00:a1","dl_max":4096,"dl_min":64,"ul_max":2048,"ul_min":64}
```

The numbers are kbps, zero or less is no limit. Network 10.6 always sends 64
for the two minimums. They are not used. The limit takes the place of the
WLAN's for this client, also when it is higher or none. On a WLAN without a
limit only the frames of the clients that have one pass a queue: In tc nobody
else gets a class or goes through the IFB, and nftables has a rule per client.

The controller sends the command when the profile changes and once for each
connection, and nothing for a client whose profile is that of its WLAN. So the
limit belongs to the connection: The daemon keeps it in `state.json`
(`client_rates`) for as long as the client stays connected, also across its own
restart, and for two minutes after that. When installing the WLAN policy,
the daemon reads the connected stations and restores their saved limits
before replacing the rules, even if no WLAN has a limit.

A client that reconnects or changes band keeps its saved limit until the
controller sends it again, and loses it if the controller does not. Removing
the AP from the controller ends all limits. The daemon schedules another
inform half a second after a command. Rules follow the next complete station
reading. After a connection or a band change there can be traffic before
the daemon sees the client on its new interface.

Traffic forwarded directly by the radio between two stations on the same
BSS passes neither the AP interface queues nor the bridge rules. Traffic
between bands on the AP goes through the bridge and is subject to the
limits of both stations.

### Ports: `if_table`, `port_table`

Ports are the interfaces with a `device` link in sysfs, other than bridges,
radios and a switch's CPU port (a DSA conduit, which has a `dsa` directory in
sysfs). Virtual ones (`miireg` on the Linksys MX4300, tunnels, VLAN devices)
have no `device` link and are left out. An `eth0` that is a jack of its own,
as on an AP without a switch, is a port.

On the TP-Link Archer C7 v2, OpenWrt leaves the switch counters off.
[@joopmartens](https://github.com/joopmartens) confirmed that setting the
polling interval and rebooting enables them.

```sh
uci set network.@switch[0].ar8xxx_mib_poll_interval='500'
uci commit network
reboot
```

On legacy swconfig boards the collector reads the switch port roles and
physical indexes from `/etc/board.json` and the live link and MIB data from
`swconfig`. Only external LAN/WAN jacks are reported. CPU/internal ports
are hidden. If board metadata or live port readings are incomplete, the
original Linux interface collection remains in use. The hardware ARL
table supplies learned addresses and can identify the gateway's jack.
Wired addresses are reported only with a known uplink. The ARL does not
reliably supply VLAN or age: On a jack with a single untagged VLAN every
address gets that VLAN. On a trunk an address gets the VLAN of the Linux
bridge port (`<cpu>.<vid>`) it was learned on, read from the bridges'
forwarding databases, and only if the jack is a member of that VLAN. A
trunk address no bridge has learned is left out rather than given a guessed
VLAN.
LLDP on the shared CPU interface can be matched to a jack when the
neighbour chassis MAC is learned unambiguously there. Many switches send a
chassis ID that is not the source address of their frames, so the ARL never
holds it: Such a neighbour is reported on the uplink jack when the uplink is
known, it is the only neighbour without a jack and the ARL places no other
neighbour on the uplink. Otherwise it is left out. When the upstream device
sends no LLDP, a downstream switch with such a chassis ID is shown on the
uplink jack this way, as it was before the jacks were reported. This is read-only
monitoring, not legacy switch configuration or VLAN provisioning: A jack is
not a network device, so the jacks are never handed to the translator as
ports to configure ([`Snapshot::uplink_port_name`](../crates/openwrt/src/unifi.rs) and [`Snapshot::downlink_ports`](../crates/openwrt/src/unifi.rs) return nothing
for them), and the controller's port settings are skipped with a note.
`uplink_port` may name a jack (`wan`): It then fixes the port numbers only,
and WLAN VLANs stay on the first `br-lan` port as without it. The switch is
read only when `swconfig list` finds one.

`if_table[0]` (`eth0`, with `num_port`) and `port_table` (`media`, `speed`,
`full_duplex`, `up`, `is_uplink`, counters). The uplink is port 1 except
on in-wall models, which number the front ports first. The controller builds `ethernet_table` from these and
keeps `port_stats`. It never drops a stored port row. A UAP-AC-Pro has no
port squares in the panel (that needs a `ports` entry in the panel's model
data), only the Port Manager button.

For a wired uplink the `eth0` row carries `signal 0`, `rssi 0`,
`is_mesh_v3 false`: The controller merges the row into the stored uplink,
and old mesh values would otherwise keep a mesh signal bar on the map.

The uplink port is the up port whose br-lan FDB entry holds the gateway's
MAC (from the ARP table), so a cable in the WAN port next to a client in a
LAN port is still told apart. Without that entry the first up `lan*` port
is the uplink, as before. `-uplink-port` (UCI `uplink_port`) names the
uplink port outright and skips both.

The in-wall models report the jack on the back after their front ports:
Port 5 on the U6-IW, U6-IW-EA, U6-Enterprise-IW and AP-HD-In Wall (four
front ports), port 3 on the AC-IW (two), the port counts in the
controller's model table. The front ports are numbered from 1. An AP with
more ports than the model numbers the rest after the rear jack (`PoE In +
Data`). `port_table`, `lldp_table` and the switch-port translation share
one numbering. With a fixed uplink jack (`-uplink-port`, or a port named
`wan`/`wan0`) that jack is the rear one, so port settings do not shift when
the uplink cable moves. Without one the active uplink is the rear jack and
the numbers follow the cable. Other models keep port 1 = the active uplink.

The port label comes from `switch.port.N.name` (Network 10.6.109,
`XHjguBsIf`, the method calling `getDefaultPortName`). Only printable UTF-8
up to 128 bytes is accepted, for display only. Linux's `IFF_UP` supplies
`enable`. A wireless uplink clears the Ethernet `is_uplink` flags.

With a known uplink, each other br-lan port carries a `mac_table` (`mac`, `age`, `vlan`,
`static`), read from `/sys/class/net/br-lan/brforward` with busybox
`hexdump`. The controller handles a UAP's `port_table` like a switch's only
when the model has the `ACCESS_POINT_SWITCH` feature (`XCfthFC.isSwitch`):
The in-wall models (U6-IW, U6-Enterprise-IW, AC-IW, ...) do, the AC Pro
does not. For those it walks each non-uplink port (`lTGxQKc`) and lists the
MACs as wired clients on that port. A network matches a row by `vlan`
(default 1). The `brforward` FDB carries no VLAN. On a VLAN-filtering
bridge the local daemon also reads `NDA_VLAN` with `RTM_GETNEIGH`
(`AF_BRIDGE`) for in-wall models. It matches by interface index and MAC,
taking the youngest entry when there are several. This is only for
reporting. Without a reading the fallback is the port's native VLAN from
`switch.port.<idx>.pvid` when `switch.status=enabled` and
`switch.vlan.status=enabled`, or `1` otherwise.

Network 10.6.109's `dl/firmware/bundles.json` maps the AC In-Wall
(`U7IW`) to the same `U7PG2` image as the AC Pro. The switch path of
firmware 6.8.2 (`mcad` 0x41d6f0) can also send
`ip` and `hostname`. Network 10.6.109 reads both in `lTGxQKc`. With an
in-wall model the local daemon watches ARP and DHCP on live br-lan
downlinks with a separate address-only `netcheck` watch. The client's
DHCP request and matching reply must both reach the CPU on that jack to
get a name. The same ten-minute limit as for Wi-Fi applies. The AP's ARP
table can also supply the IPv4 address, including on swconfig. An address
is for display only. It never creates a client. Only the forwarding table
does. A link down clears the client list and `mac_table_count` even with
old entries in the table. `age` counts seconds since the last frame in the
Linux FDB. A swconfig ARL supplies no age or individual DHCP interface.

On DSA switches the Linux interface can count only frames crossing the
CPU. On the AP itself the daemon also tries `ethtool -S` on physical ports
whose `iflink` points at another device. It uses the hardware byte counters
of qca8k, mt7530, mv88e6xxx and b53, and the sum of unicast, multicast and
broadcast packets when all six packet counters are present. Linux supplies
errors and drops, and the totals when `ethtool` or the counters are missing.
Both `port_table` and the uplink in `if_table` use the same reading.

Readings are cached for 30 seconds (five minutes before trying an unavailable
driver or tool again). A failed read keeps the last hardware totals. A
counter reset or a change from Linux to hardware starts a new baseline for
deltas, so traffic around a reset can be missed. The cache lasts for the
daemon's lifetime. The chip counts whole ports. There are no byte totals for
individual wired clients.

`lldp_table` holds the LLDP neighbours when the optional `lldpd` runs on the
AP (`lldpctl -f json0`; the older keyed `-f json` form is read too): Per
neighbour `local_port_idx` (the `port_idx` above), `local_port_name`,
`is_wired`, `chassis_id`, `chassis_descr`, `port_id`, `port_descr`. A
neighbour heard on anything but a reported port is left out. Sending the
AP's own LLDP frames is lldpd's work, not the daemon's.

OpenWrt's default lldpd configuration listens on `lo` and `br-lan` only. It
sends from there, so a switch hears the AP, but a bridge does not pass LLDP
frames up, so lldpd hears nothing until the Ethernet ports are in its
interface list (`uci add_list lldpd.config.interface=lan1`). Seen live with
lldpd 1.0.22 and a UniFi switch: The controller stores the AP's
`lldp_table`, and the AP's `uplink_source` becomes `lldp_uplink`.

### System

- `sys_stats` (`loadavg_*`, `mem_*`) and **`system-stats`** (`cpu`, `mem`,
  `uptime`, as strings, see [CPU and memory](#cpu-and-memory)).
  Without `system-stats` the CPU and memory
  graphs stay empty.
- `satisfaction` at the top level, per VAP and in `athstats.satisfaction`:
  See [the formula](#a-the-formula) for how UAP firmware computes it.
- `hash_id` (encrypted syslog), `guest_token` and `guest_kicks` (portal).

### Live updates

The client panel draws its live signal graph, and the device panel its live
bars, only for devices that report **`inform_min_interval: 1`** (stored as
`min_inform_interval_seconds`; `supportsLiveUpdates()` is "== 1"). The
controller then answers with `interval: 1` while someone watches the device,
and the daemon follows the reply's interval down to 1 s. `-inform-every`
(UCI `inform_every`) sets a minimum rate of its own.

### Events

A UniFi AP reports an event in an inform of its own, sent at once. Read in
the U7HD firmware 6.8.2 (`mcad`, addresses in its code): It carries
`inform_as_notif: true`, `notif_reason: "event"` and the event as an object in
`notif_payload` (0x2a9b4-0x2a9f8). It has the identity, address, version and
state fields of a regular inform, without the fields of 0x37ee0 (radios,
VAPs, ports, `sys_stats`, capability words). The firmware sends one only while
the AP is managed or being upgraded (0x3103c-0x3104c). U7PG2 6.8.2 also wraps events in
`notif_payload` (`mcad`, 0x412ff4).

`crates/device/src/event.rs` builds this inform. It goes out only when
`mgmt_cfg` names `notif` in `capability`, and only after a regular inform has
succeeded. This check is the daemon's own: No such check was found on the
event path of `mcad`. An event that gets no answer is tried 3 times, with a
regular inform in between, and dropped after 10 minutes.

**Client changes.** U7PG2 6.8.2 gates `STA_ASSOC_TRACKER` on
`notif-assoc-stat` (`syswrapper.sh`, lines 1127–1144). In Network 10.6.109
`devmgr/w/a/fjCmwuxWyFDHeILC` passes association data to connectivity
diagnostics. `PfwtrEhZ` handles `sta_leave` for an existing client by AP,
BSSID and last-seen time (`QNAsAi`, bytecode 0–82). A hostapd join or
leave alone cannot supply the tracker's authentication and IP timings,
signal history or reason. The daemon advances a full inform with fresh
station lists instead. A brief association between readings can go unseen.
Unless `experience_checks` is 0 it also sends the tracker's event, with
what it has seen itself (next paragraph).

This needs local hostapd sockets, adoption and both `notif` and
`notif-assoc-stat` in the controller's capabilities. The daemon recognizes
the `capability` key in `mgmt_cfg` and ignores extra tokens. One reading covers
all intervening changes. It can shorten a long wait to 11 seconds, following
the firmware's limit of more than ten seconds between explicit requests
for an inform (`do_mca_send_inform`). The limiter applies to this early
poll only. Shorter waits, retries after errors and radar handling stay
as before.

**How far a client gets (`STA_ASSOC_TRACKER`).** "WiFi Connectivity" on the
dashboard has no other source. Read in Network 10.6.111 (`devmgr/w/a`,
`wifi/connectivity/a`, `wifi/k/UisUnZb`) and in `ubnt_common.ko` of U7PG2
6.8.2 (`ubnt_prepare_sta_assoc_tracker_wevent`, 0x1b64c):

- The widget counts clients by the furthest stage they reached: association,
  authentication, DHCP, DNS, success. A client that got through counts for
  all of them.
- The firmware judges a connection 15 s after its last step, or at once when it
  has traffic and a DNS answer. `event_type` is `success`, `failure`,
  `soft failure` or `fixup` (an answer after a failure). A `fixup` has the
  `event_id` of its failure, and the controller joins the two by it.
- All `*_delta` are microseconds since the authentication began. The controller
  drops those of 0 or above 60 s.
- From firmware 6.2.1 on, a success needs `traffic_delta` and `dns_responses`
  above 0. A failure needs `auth_rssi` or `avg_rssi` of at least -75 dBm.

| Seen by the daemon (`crates/netcheck/src/join.rs`, `crates/oxidair/src/assoc.rs`) | Fields |
|---|---|
| A DNS query was answered | `success` (`fixup` after a failure), `traffic_delta` to the first answer, `dns_responses`, `dns_resp_seen=yes` |
| A DHCP request without an ACK | `failure`, `ip_failures=1`, and `dhcp_noresp=1` without any DHCP answer |
| DNS queries, none answered | `failure`, `dns_timeouts`, `dns_resp_seen=no` |
| A DHCP ACK since the join | `ip_assign_type=dhcp`, `ip_delta` |
| The gateway's ARP answer, or none within 2 s | `arp_reply_gw_seen` |
| The client's signal at the reading | `avg_rssi` |

What differs from the firmware:

- Times start when hostapd reports the client as connected, after
  authentication and key exchange, so they are shorter by these. The daemon
  sends no `auth_ts`, `assoc_delta`, `auth_delta` or `wpa_auth_delta`.
- A client that fails before that, for example with a wrong password, is not
  reported. Association and authentication therefore show 100 %.
- A client that asks for nothing, or uses only IPv6 or encrypted DNS, gives no
  event. Neither does one that is gone at the reading.
- With `experience_checks '0'` the daemon sees no DNS. It could only report
  failures, so it sends nothing and the widget stays empty.

Seen in Network 10.6.111 with simulated radios: success, DHCP timeout, DNS
without an answer and a fixup.

**The network of a Wi-Fi client.** The client list of Network 10.6.111 shows "-"
under Network for the clients of an AP when the site has no UniFi gateway. This is
not a missing field: For access points the controller runs `devmgr/qJfGc` with
`hmjYMxFYCdg`, which takes `vlan` and the WLAN from the report and never sets
`network`. Only the report of a UniFi gateway sets it for a Wi-Fi client
(`pGjNalR`), and a switch port for a wired one (`fwUWTemSmEbBNs`). `oUuePwfxWku`
does derive it from the WLAN, but serves only gateways with radios of their own.

**Alerts from the controller.** Network 10.6.109 itself records
`EVT_WC_Blocked` and `EVT_WC_Unblocked` for administrator actions
(`devmgr/HbbPiWRMjwyCNlRKri`, bytecode 710–1251). It compares nonzero
channels in successive VAP readings for `EVT_AP_ChannelChanged`
(`gliBtHTTrWRd`, 2080–2268). The AP reports the observed channel even
after an automatic change. No second notification is needed.

An unexpected restart can yield `EVT_AP_RestartedUnknown` with the previous
client count (`gliBtHTTrWRd`, 25–155). The daemon reports system uptime
in seconds, including across a daemon restart. It has no reliable reboot
reason. `EVT_AP_RestartProc` describes an individual process with
`caller`, `proc` and `exit_status` (`devmgr/l/mMObEXELV.AbtwUDHGrXug`,
9–139). It does not describe the AP rebooting.

**Radar.** On a radar detection the driver of a UniFi AP (`umac.ko`,
`ieee80211_mark_dfs`, 0xb0608) picks one VAP of the radio and emits `DFS: Radar
detected on channel %u (freq %u)`. `ubntbox` (0x5d204-0x5d2d8) turns that into
this event, all values as strings (`mca-custom-alert.sh` quotes them):

```json
{"event_string": "EVT_AP_RadarDetected", "vap": "ath1", "channel": "52", "freq": "5260"}
```

`vap` is the interface name, `channel` and `freq` those of the primary channel
that had the radar. The event does not name the new channel: That is in the
`radio_table` of the next regular inform. No event for the channel
availability check was found in these files. Network 10.6.111 lists the event
as "DFS Radar Detected" with the channel.

On OpenWrt `crates/oxidair/src/radar.rs` subscribes (`ATTACH`) to the hostapd control
socket of each AP interface on a 5 GHz radio whose channel needs radar
detection (52 to 144, 160 MHz from 36 up, or a channel not known yet), and
waits for `DFS-RADAR-DETECTED freq=...`. It finds the socket by the BSSID, as
[the relay](#roam-announcements) does. The hostapd sources
(`hostapd_dfs_radar_detected` in `src/ap/dfs.c`) and the released `wpad`
packages of OpenWrt 23.05.6, 24.10.8 and 25.12.6 confirm that line, sent at
`MSG_INFO`. Only the first BSS of the radio gets it. Tested with a simulated
radar hit on `ath10k` (OpenWrt 25.12.6), not with a real radar. Radios on other channels are not subscribed to. The same frequency
on the same radio counts once a minute. The daemon has to run on the AP
(`-ap local`).

## Setup check: `oxidair -doctor`

`crates/oxidair/src/doctor.rs`, with the reading of the packages and the LAN in
`crates/openwrt/src/setup.rs`. It runs on the AP itself, next to the daemon or
without it. It reads only: No ping, no neighbour flush, no test interface, no
inform (a second one under the AP's key would compete with the daemon's).
Exit code: 0 = no `FAIL`, 1 = at least one, 2 = bad arguments. Both modes read
`/etc/config/oxidair` and accept `-ap local`. Only `-doctor` accepts
`-anon`. Each command on the AP is ended after a minute.
`crates/oxidair/src/readonly_tests.rs` scans the text of every script the two modes run for
commands that write.

| Check | What it reads |
|---|---|
| `model`, `service`, `apply`, `discovery`, `inform_url` | `uci show Oxidair`, with the init script's defaults. The model must be in the catalogue |
| `daemon` | `/proc/<pid>/cmdline` of every process named `oxidair`, without the one-shot modes, `wire-probe`, `mesh-parent` and children of a daemon |
| `daemon options` | The running daemon's model, `apply`, `mesh_downlink` and `scan_neighbors` against the config. The init script passes `-no-scan-neighbors` when scan hints are off |
| `boot` | The link `/etc/rc.d/S*oxidair` |
| `state`, `adoption` | Mode of `/etc/oxidair/state`, and `state.json` as the daemon loads it. Keys are never printed |
| `rollback`, `settings` | A nonempty `/etc/oxidair/failed-rollback` is a failure. The reason and time of a rolled-back configuration come from `state.json` when recorded |
| `inform address` | The state's inform URL, which the daemon uses instead of the option once `state.json` is there. Until the AP is adopted, a changed option replaces it at the next start |
| `controller` | A TCP connection to the inform URL's host and port, closed without sending a byte. No TLS handshake for `https`. 5 seconds for the connection. A host name is looked up first, for at most 5 seconds more |
| `ports`, `swconfig` | At least three Ethernet jacks and a model without in-wall numbering prompt a model hint. A legacy switch gets a reminder to configure its jacks in OpenWrt |
| `br-lan` | The bridge, its MAC and IPv4 address ([`Client::collect`](../crates/openwrt/src/collect.rs)), and the `-mac` of the running daemon, which must be the same |
| `mesh` | The MAC address of the wireless uplink against those of `br-lan` and the VLANs' bridges. Only a warning, when they are the same ([why](#the-address-of-the-station)) |
| `gateway` | The IPv4 default route and the addresses of `br-lan`. Shared-LAN guests also need the gateway's neighbour entry and bridge port, which are not checked: The daemon's own look pings for them |
| `radios`, `radios off` | [`Client::collect`](../crates/openwrt/src/collect.rs): Section, band and chip, and the radios disabled in UCI. `retry_setup_failed` in `ubus call network.wireless status` = netifd gave up starting a radio |
| `hostapd`, `iw` | [`Client::features`](../crates/openwrt/src/apply.rs) (802.11k, 802.11v, 802.11r, RADIUS, the ciphers in `iw phy`), whether `hostapd -v` prints a version, the package lists for a basic build, and the free space of `/overlay` (or `/`): Below 3072 kB no command is printed. Otherwise it is always [the same script](packaging.md#the-full-wpad) |
| `hostapd-utils`, `nftables` | `hostapd_cli` and `nft` in `PATH` |
| `kmod-nft-bridge`, `kmod-veth` | The loaded module or its file. For veth also `modules.builtin`, the relay's own `uowft` interface and the package list. The daemon itself makes a veth pair to find out |

Not checked: The clock. Only the controller's reply to an inform tells the
time to compare it with.

`-anon` replaces MAC and IPv4 addresses as `-dump` does, and the inform URL's
host when it is a name or an IPv6 address.

## UniFi AP "satisfaction" / WiFi Experience score: How it is computed

Static analysis of public files only: Nothing from them was executed.

### Summary

- The score is computed **on the AP**, in `libubnt.so` (`calc_sta_satisfaction` and friends), and serialized by `mcad`. The controller (Network 10.6.109) only reads, averages and thresholds it.
- Per client it is the **minimum of a set of 0-100 sub-scores**, not a weighted sum. Each sub-score is averaged over the current value and up to 4 samples taken every 15 s (about 60 s), the minimum is taken, and the reported `satisfaction` is that value **clamped to 60..100** (or -1).
- **Signal strength is not an input** in firmware 6.8.2. The wireless inputs are effective TX PHY rate (5 GHz only), TCP latency and, on radio chip types 17, 18 and 23 only, TX retry share and TX drop share. The rest are connectivity checks (DHCP/ARP/DNS/ICMP) and the number of disconnects.
- **An AC HD does not score retries or drops** (VERIFIED): The radios of U7HD, U7SHD, UCXG and UXSDM are chip types 14 and 15, so both sub-scores are always 100. The AC Pro also scores both at 100 (verified on types 12 and 13 below).
- VAP = mean of its clients; radio and AP = client-count-weighted mean of VAPs.
- `cu_*` come straight from the Wi-Fi driver through a private ioctl. Userland only range-checks them.

### Sources analysed

| What | Where |
|---|---|
| Controller 10.6.109 | `usr/lib/unifi/lib/internal/internal-dependencies.jar` from the public `unifi_sysvinit_all.deb`, decompiled locally |
| U7PG2 firmware 6.8.2+15592 (`BZ.qca956x.v6.8.2+15592.260126.1358`) | `https://fw-download.ubnt.com/data/unifi-firmware/259f-U7PG2-6.8.2-5464c424-a775-4715-8bbc-d84602f55445.bin`, sha256 `3cf8ebe7...7474e` |
| U7HD firmware 6.8.2+15592 (`BZ.ipq806x.v6.8.2+15592.260126.1359`, same build number) | `https://fw-download.ubnt.com/data/unifi-firmware/2d2a-U7HD-6.8.2-20124be7-84e0-4e5c-8ec5-c6397a80c06a.bin`, sha256 `74188855...20677` |

Why two firmwares: The U7PG2 userland is MIPS16 and no MIPS disassembler was at hand. The U7HD build of the same version is ARM, which was disassembled with Go's vendored `armasm`. The U7PG2 `libubnt.so` exports the same functions (`calc_sta_satisfaction`, `calc_vap_satisfaction`, `calc_radio_satisfaction`, `calc_ap_satisfaction`, `calc_sta_satisfaction_mov`, `calc_satisfaction_mov`, `sat_xretry_penalty_thrs`, `sat_xretry_metric_ranges`) and contains byte-identical constant tables (PHY-rate tables at file offsets 224944 and 225008, drop thresholds at 369524). So "VERIFIED" below means: Read in the U7HD 6.8.2 code, with constants confirmed present in the U7PG2 6.8.2 binary. The AC Pro chip gate was subsequently checked in the U7PG2 code too.

Addresses below are in the U7HD 6.8.2 `libubnt.so` and `mcad`.

### (a) The formula

#### Per client, each stats cycle (`calc_sta_satisfaction`, libubnt 0x26ae4) - VERIFIED

All 16 sub-score slots start at -1 (not computed). A helper (0x26858) records each sub-score: Negative values are dropped, values are capped at 100, the running **minimum** becomes `satisfaction_now`, the bit of the minimum becomes `satisfaction_reason_now`, and every sub-score **<= 79** sets its bit in `anomalies_now`.

Bit order (from `anomalies_bar_chart_keys`, matches the controller's bit map in `com/ubnt/service/devmgr/fjCmwuxWyFDHeILC`): 1 weak_signal, 2 low_phy_rate, 4 high_tcp_packet_loss, 8 high_tcp_latency, 16 high_wifi_retries, 32 poor_stream_eff, 64 sleepy_client, 128 high_wifi_latency, 256 sta_ip_timeout, 512 sta_arp_timeout, 1024 sta_dns_timeout, 2048 high_dns_latency, 4096 high_icmp_rtt, 8192 high_disconnect_count, 16384 no_dhcp_response, 32768 high_wifi_drops.

Sub-scores actually computed in 6.8.2 (bits 1, 4, 32, 64, 128 are never set. There are exactly 20 calls to the helper and none uses those bits):

| Bit | Sub-score | Formula |
|---|---|---|
| 2 | PHY rate | `tx_rate_mov` = mean of the non-zero values among the last 6 rate samples, one every 10 s. 100 if `tx_rate_mov` == 0 or client frequency < 4800 MHz (so **2.4 GHz clients always get 100**). Else `eff = tx_rate_mov(kbps) * avail / 100`, where `avail = min(100, 100 + cu_self_rx + cu_self_tx - cu_total)` of the radio. Piecewise linear on `eff`: 1-10 Mbps -> 60-80; 10-15 -> 80-90; 15-25 -> 90-95; 25-150 Mbps -> 95-100 (freq > 5000 MHz; for 4800-5000 MHz the last segment is 25-30 Mbps); above the top -> 100; **below 1 Mbps -> 0**. |
| 8 | TCP latency | `lat = rx_tcp_stats latency + tx_tcp_stats latency` (ms). 100 if there are no TCP samples or lat <= 99; else `100 - (lat - 100) / 15` (integer). A negative result is discarded (treated as not computed). |
| 16 | Wi-Fi retries | Only when the radio's chip-type enum is 17, 18 or 23 (else 100, see [the gate](#chip-type-gate---verified)). The inputs are the movement of the counters over a 61 s driver window. Needs `wifi_tx_attempts_mov` >= 30 in that window (else 100). `pct = int(100 * tx_retries_mov / wifi_tx_attempts_mov)`. 100 if pct <= 25; else `100 - 51 * (min(pct,105) - 25) / 100` (integer, truncated). So 50 % -> 88, 67 % -> 79 (anomaly), 100 % -> 62. Retries > attempts -> 0. |
| 32768 | Wi-Fi drops | Behind the same gate of chip types 17, 18 and 23, with thresholds from `sat_xretry_penalty_thrs` = {23: 0.6, 17: 0.16} (no threshold: 100). `pct = 100 * wifi_tx_dropped_mov / wifi_tx_attempts_mov`; **70 if pct >= threshold, else 100**. Drops > attempts -> 0. |
| 256 | IP timeout | 100 if sta field +1216 is non-zero, else 0. |
| 16384 | No DHCP response | 100 if field +1216 non-zero; otherwise 0 or 100 from DHCP counters at +1244..+1250. |
| 512 | ARP timeout | 100 if field +1220 non-zero, else 0. |
| 1024 | DNS timeout | `max(0, 100 - 10 * count)` (field +1224). |
| 2048 | DNS latency | 100 if `dns_avg_latency` == -1; else `100 - 40 * min(lat,1500) / 1500` (100 down to 60). |
| 4096 | ICMP RTT | 100 if rtt <= 99; else `max(0, 100 - (rtt - 100) / 15)`. |
| 8192 | Disconnects | `max(0, 100 - 10 * max(0, count - 1))` (field +1492): 1 leave -> 100, 2 -> 90, 3 -> 80, 4 -> 70. See [the count](#disconnect-count---verified). |

Field names for `tx_rate_mov` (+376), `wifi_tx_attempts_mov` (+328), `tx_retries_mov` (+336), `wifi_tx_dropped_mov` (+344), `dns_avg_latency` (+1228), `skip_satisfaction` (+516) are VERIFIED from mcad's JSON writer (0x36a38-0x37100). Frequency at +48 is copied from offset 2 of the driver's station record (`isi_freq`): INFERRED from the QCA struct layout. +1216 and +1220 are the results of the driver's DHCP and ARP checks, +1224 the DNS timeouts (`ubnt_stainfo_calc_ip_status`, `_arp_status` and `_dns_status` in `ubnt_common`). The timing is in [part (b)](#b-what-this-means-for-oxidair).

#### Chip-type gate - VERIFIED

The gate is in the code of the U7HD build: Retries and drops are scored on chip types 17, 18 and 23, and are always 100 on every other type. Which models have those three types was not found. The board tables of firmware 6.8.2 give U7HD, U7SHD, UCXG and UXSDM the types 14 and 15, so these models never score them.

#### Chip types of the U7PG2 family - VERIFIED

In the U7PG2 build the AC Pro board entry in `libubnt.so` (file offset
0x39834, chip fields at +0x29d8 and +0x2a9c) has chip types 12 and 13.
`calc_sta_satisfaction` (0x31500 in the MIPS analysis) calls the retry
helper at 0x31284 for types 17, 18 and 23. The drop threshold table at
file offset 0x5a374 lists types 23 and 17. On the AC Pro both scores
therefore stay at 100. The controller still shows the measured retry
percentage separately (`QNAsAi`, bytecode 1642–1774).

#### Disconnect count - VERIFIED

- Every leave of a client counts, whatever the reason, roams away included.
- Leaves are counted per client MAC and interface. A move from 2.4 to 5 GHz is one leave on the 2.4 GHz interface.
- The count is the leaves since the last snapshot. The snapshot renews at the first read 60 s or more after the previous one, so the count falls back to 0 about every 60 s. It is not a sliding window.
- A cleanup every 120 s removes the entry of a client that left more than 60 s ago. A client back within 60 s keeps its count.

#### Smoothing (`calc_sta_satisfaction_mov`, libubnt 0x273d4) - VERIFIED

For each of the 16 sub-scores: Mean of the current value and up to 4 history slots, ignoring -1. One sample goes into the history every 15 s, so the mean covers about 60 s. For bits 256/512/1024 a current 0 gives 0 immediately and historical zeros are ignored. Then again: `satisfaction_real` = **minimum** of the averaged sub-scores, `satisfaction_reason` = its bit (if < 100), `anomalies` = bits with average <= 79.

#### What is reported (mcad JSON writer) - VERIFIED

- `satisfaction_now` = unsmoothed minimum; `satisfaction_real` = smoothed minimum.
- Per client, always written, as integers (mcad 0x37004-0x3708c): `satisfaction_reason` and `anomalies` of the smoothed sub-scores, `satisfaction_reason_now` and `anomalies_now` of the current ones. The reason is one bit, the lowest one if sub-scores are equal, and 0 when the minimum is 100 (libubnt 0x274b4-0x27504 and 0x26858). `anomalies` is 0 when no sub-score is <= 79.
- Per VAP (mcad 0x37bd0-0x37c2c): `anomalies_bar_chart` and `anomalies_bar_chart_now` are objects with all 16 names from `anomalies_bar_chart_keys` as keys and the number of clients with that bit as integer values (`anomalies_bar_chart_to_json`, libubnt 0x2657c). Without clients all are 0. `reasons_bar_chart` and `reasons_bar_chart_now` have the same shape, with their own names. The U7PG2 `libubnt.so` has the same 16 names in the same order.
- `dhcpstart_time` and `dhcpend_time` per client (mcad 0x36bcc-0x36bf4) are copied from the driver's station record (libubnt 0x2e9b8-0x2e9c4). `dhcpend_time` is not the end of a lease: A controller showed values from 0 to 2660 for it. That the driver takes them from the client's DHCP packets, in milliseconds, is INFERRED. The daemon does not send them, as that needs packet inspection.
- `roam_count`, which the controller's client list has, is in neither the U7HD nor the U7PG2 `mcad`: It does not come from the AP. That the controller counts it is INFERRED.
- **`satisfaction` = `satisfaction_real` clamped to [60, 100]**, or the negative value (-1) unchanged. Same clamp for sta (mcad 0x36f98), VAP (0x37b64), radio `athstats.satisfaction` (0x35838) and top level (0x3a018).
- Clients with `skip_satisfaction` set get -1 and are left out of the VAP sum.
- The rows of a mesh uplink or downlink interface get -1 and are left out of the VAP mean.

#### Aggregation - VERIFIED

- VAP (`calc_satisfaction_mov`, 0x27528): Sum of clients' `satisfaction_real` / `num_satisfaction_sta`, capped at 100; -1 if no clients. Also builds `anomalies_bar_chart` (count of clients per anomaly bit).
- Radio: Sum(vap_score * vap_clients) / sum(vap_clients) over VAPs on that radio; -1 if none.
- AP top level: The same over all VAPs.

#### Controller side - VERIFIED (no formula there)

- Reads only: `com/ubnt/service/devmgr/gliBtHTTrWRd` lines 1042 (top level), 1364 (`athstats.satisfaction`, default -1), 1272 (drops `satisfaction_real` from VAP rows), 2163 (per-sta fields copied).
- `com/ubnt/service/devmgr/QNAsAi` lines 765-767: `satisfaction_avg` = running {total, count} of the client's `satisfaction`.
- `com/ubnt/service/system/xFcFXmUmQb` lines 164-165: `ratio_sta_low_ux_avg` = share of clients with `satisfaction_real` (fallback `satisfaction`) < 70; `ratio_sta_high_ux_avg` = share >= 80; lines 655-665: Site/radio averages weighted by `num_sta`, skipping -1.
- `com/ubnt/service/wifi/g/sITFkDkyKy` lines 88-103: Site health from the average: >= 95 excellent, >= 50 good, else fair.
- `com/ubnt/service/l/e/ufLrTYaZrJQDCDtqYW`: API `wifi_experience_score` = sta `satisfaction`.
- Wired clients and switch ports also just read `satisfaction` / `satisfaction_reason` (`com/ubnt/service/e/oViVvFSgD` line 136, `com/ubnt/service/e/a/a/d/aoUDgXMlCqEvTSIrOtq`).

#### Web - nothing reliable

Two searches found no Ubiquiti page or community write-up with the formula. The help-center "WiFi Experience Score (WES)" text only covers user feedback reporting (https://help.ui.com/hc/en-us/articles/17169852687639). A third-party page with weights (https://docs.zequenze.com/books/control-users-guide/page/understanding-your-wifi-device-score) is about a different product.

### (b) What this means for Oxidair

A signal-based estimate does not match: Signal is not an input in 6.8.2, and the reported value never goes below 60. `crates/openwrt/src/satisfaction.rs` computes these sub-scores per client and AP interface, with the firmware's smoothing, minimum, anomaly bits (average <= 79) and clamp:

- **PHY rate**: As the firmware, from the mean of the non-zero values among the last 6 rate samples. It goes by the frequency of the client's interface, as the table does, so 6 GHz clients are scored like 5 GHz ones. An interface that reports no frequency is taken for its band.
- **Disconnects**: As the firmware, but a move to another AP or interface, and a leave the daemon caused, are no drop (below).
- **Retries** stay at 100 on U7PG2. On other profiles the daemon keeps its
  retry estimate, including models whose original radios also skip that
  penalty. It uses the formula for chip types 17, 18 and 23 with a minimum
  of 180 attempts in 61 seconds. This keeps a few losses on an idle client
  from pulling down its score. The model sets this policy even when
  `-profile-caps` is off. Drops have no penalty on any model.
- **Connection checks**: No address, no DHCP answer, ARP, DNS timeouts, DNS latency and ping (below), unless `experience_checks` is 0.

Each client row carries the three scores, `satisfaction_reason`, `satisfaction_reason_now`, `anomalies` and `anomalies_now`, and each VAP row except a mesh uplink `anomalies_bar_chart`, in the firmware's form. The names of sub-scores that are not built stay at 0 there. Not sent: `anomalies_bar_chart_now`, `reasons_bar_chart`, `reasons_bar_chart_now`, `satisfaction_subscores_now` and `skip_satisfaction`.

Not built: The drop sub-score and TCP latency.

**Timing.** The daemon scores once per inform, from the reading it makes for that inform: By default the controller's interval of 10 s plus the time the reading and the inform take, 1 s while someone watches the device, up to a minute or more while the controller does not answer.

- History samples (15 s) and input samples (10 s) are taken at the first reading after they fall due, at most one per reading. The due times keep to a fixed grid, so readings every 12 s still give one history sample per 15 s on average.
- With readings more than 10 s apart, every reading is a rate sample, and the 6 samples cover more than 60 s. With readings more than 15 s apart, every reading is a history sample.
- Retries and attempts are the movement since the oldest counter sample not older than 61 s, which is 40 to 61 s back with readings up to 20 s apart, and 31 to 61 s with readings 21 to 61 s apart, depending on how the interval divides the window (42 s at 21 s, 31 s at 31 s, 45 s at 45 s). It is less while the client is new. With readings more than 61 s apart it is the movement since the last sample.

**Leaves.** They come from hostapd's `AP-STA-DISCONNECTED` events, one by one, on every AP interface whose control socket the daemon can use. The event has no reason, so the daemon cannot say why a client left. Without the socket, and between two subscriptions, the station lists of two readings in a row decide:

- A client that is no longer on an interface the reading contains has left. An interface missing from a reading says nothing. If the client is back with a connected time longer than its absence, it never left, and the leave is taken back.
- So has a client on both lists whose connected time went back, or grew at least 6 s less than the clock. A connected time more than 5 s longer than the time between the readings rules a leave out: A slow reading makes it lag the clock too.

With the lists, several leaves between two readings count as one, and a client that joins and leaves between two readings is not seen.

The firmware counts every leave, roams included. The daemon deliberately does not count these:

- The client is on another AP: `br-lan` has learned its address behind another port than before while it was away. A client that is back before the next reading, or whose WLAN is on another bridge, is not recognised and counts.
- The client joins another interface of this AP within 10 s, or is newly on its list.
- The daemon disconnected it in the last 10 s (the 802.11r relay after a roam, minimum RSSI, Reconnect, cleared guest bindings), or sent it a roaming request in the last 30 s (Roaming Assistant).

Wi-Fi reloads count as leaves, as on the firmware. A leave found in the reading that ends a 60 s window still counts in that reading. Whether the firmware shows it there too is not determined.

**Client IPv4 addresses.** On the AP a packet socket on each AP interface
and its AP/VLANs listens for ARP from clients and DHCP. The station row uses
a recent sender address from the same association. An ARP sender must match
the Ethernet source. A DHCP ACK must confirm the address the station itself
requested with the same transaction ID on that interface within 10 seconds.
The observation expires after 10 minutes and is only for reporting. With no
observation, including when sockets are unavailable, the AP uses its ARP
table. A quiet station can still have no address in the controller.

As on a UniFi AP, the client name goes only to the controller. The
station row includes `hostname` from DHCP REQUEST option 12 when the ACK
matches. The label must be printable UTF-8 of at most 63 bytes. It expires
with the association or after ten minutes, even if ARP refreshes the IP.

**Connection checks.** On by default, as in the firmware. `option experience_checks '0'` (flag `-experience-checks=false`) switches them off. The same socket then also listens for the connection checks. A filter in the kernel passes only ARP replies, the clients' own ARP requests, DHCP, DNS and pings, all IPv4, and IPv6 router advertisements, and cuts DNS off after its 12 byte header, so no DNS name reaches the daemon. It keeps times and outcomes, for at most 512 clients with 32 open DNS queries each, and forgets a client after 10 minutes. Clients beyond the 512 are not checked and score 100. It sends nothing. An outgoing frame costs the kernel a copy of its header while such a socket is open (INFERRED from the Linux source).

| Bit | Check | Score | Timing, from the firmware's `ubnt_common` module - VERIFIED |
|---|---|---|---|
| 256 | A DHCP request without its answer | 0 | 10 to 120 s after the last request, until the client has had one ACK since it joined, or up to 15 s before (the join time is not exact) |
| 16384 | The same, and no DHCP answer at all | 0 | The same |
| 512 | ARP for the gateway (the router of the DHCP answer) without a reply | 0 | 2 to 60 s after the last request, until the first reply since it joined, with the same 15 s |
| 1024 | DNS queries without a reply | 100 - 10 each | After 10 s, for 30 s, at most 4 |
| 2048 | DNS latency | As in (a) | Mean of the last full 15 s with answers. Error answers do not count |
| 4096 | Ping | As in (a) | Mean of the last four 15 s with replies. A ping without a reply within 2 s is ignored. Only the client's own pings count |

The same readings fill [WiFi Connectivity](#events) on the dashboard.

A client that asks for nothing scores 100. What differs from the firmware:

- An OFFER the client does not take up, and a NAK, are answers. The firmware gives 0 there too.
- Where a router advertises IPv6 and no DHCP server has ever answered anybody on that interface, a DHCP request without an answer does not count: The network has IPv6 only.
- DNS queries of a guest before the login do not count, as the guest rules keep those from other servers. The AP answers in their place, but not always the first ones.
- More than 300 of these frames in a second on one interface are a flood. The socket then goes back to the filter for addresses, and the checks of that interface pause for 30 s and blame nobody meanwhile.
- If the kernel dropped frames of a socket, the open requests of that interface are forgotten, as the answers may have been among them.
- The firmware also times pings to a client, where a sleeping phone answers late.
- DNS queries sent to a client that is itself a DNS server are ignored.
- Any host that can answer DHCP or ARP can hide a failure with a forged answer.
- Answers that a driver or switch forwards past the kernel are not seen and would look missing.

Measured on an emulated MIPS 24Kf (Malta, QEMU, one processor that also runs the phones), daemon processor time with the checks off and on. Nothing ran on real hardware:

| Load from one phone | Off | On |
|---|---|---|
| 20 requests a second (8 DNS, 1 ARP, 1 ping of 10), 20 s, twice each | 0.45 and 0.57 s | 0.67 and 0.69 s |
| Large UDP packets as fast as possible, 10 s, twice each | 860 and 1048 a second | 972 and 942 a second |
| Pings as fast as possible, 15 s | 0.25 s | 1.95 s, with the limit 0.30 s |
| DNS queries as fast as possible, 15 s | not measured | 1.90 s, with the limit 0.18 s |
| ARP as fast as possible, 15 s (also heard with the checks off) | 1.24 s | 1.69 s |
| DHCP as fast as possible, 15 s (the same) | 1.87 s | not measured |

Memory stayed at about 5 MB in all of them.

If the kernel or the daemon's rights do not allow the socket or its filter, the log says so once and the checks stay off. After any other failure, such as no memory, the interface is tried again every 15 s, with one log line. An interface that is down is not watched. `logread -e EXPERIENCE` shows the watched interfaces and, at most once a minute per client, the checks a client has begun to fail.

**Mesh uplink.** The daemon sends no satisfaction field for it, neither on its station row nor on its VAP, where the firmware sends -1. It is left out of every mean, as on the firmware. The daemon serves no mesh downlink.

### (c) cu_total / cu_self_rx / cu_self_tx / cu_interf

- VERIFIED: Userland does not compute them. `get_athstat` (libubnt 0x2ef74) does `ioctl(sock, 0x89F9, ifreq{radio name, ptr})` into a 104-byte struct. `cu_total`, `cu_self_rx`, `cu_self_tx`, `cu_interf` are at offsets 48/52/56/60, `noise_floor` at 64. mcad writes them to `athstats` unchanged and logs "invalid stat cu_...: %d" if a value is > 100 (mcad 0x34b28-0x34c44).
- VERIFIED: The only userland use is `avail = min(100, 100 + cu_self_rx + cu_self_tx - cu_total)` in the PHY-rate sub-score (libubnt 0x2a198-0x2a1bc).
- INFERRED (strings in U7PG2 kernel modules only, code not read): The driver derives them from the MAC cycle counters. `ath_hal.ko` has `ar9300_get_mib_cycle_counts_pct` and "BB busy times: Rx_clear=%d%%, rx_frame=%d%%, tx_frame=%d%%". `umac.ko` has `chanutil_total`, `chanutil_selfrx`, `chanutil_selftx` and "rxclear_pct:%d,rxframe_pct:%d,txframe_pct:%d". Likely mapping: Total = rx_clear %, self_tx = tx_frame %, self_rx = rx_frame %, interf = the remainder. On OpenWrt the equivalents are the survey counters (busy / tx / rx time over active time).

### (d) Not determined

- Which models have the chip types 17, 18 and 23 that the retry and drop sub-scores need.
- Whether the U7PG2 code has the same gate, timing and disconnect count as the U7HD code. Only its data tables were read.
- The TCP-stat field names.
- The `satisfaction_exp` variant (second score block, uses `sat_xretry_metric_ranges`, whose range bounds are zero in the file and presumably set at runtime): Not followed further.
- Whether earlier 6.x builds (or the 4.x/5.x firmware that introduced the score) used signal, CCQ or other inputs. Only 6.8.2 was read. The unused bit names (weak_signal, sleepy_client, poor_stream_eff, high_wifi_latency, high_tcp_packet_loss) suggest older or other-platform versions did.
- The driver-side cu_* arithmetic (kernel modules not disassembled).

## Models and capability profiles

The daemon reports itself as one UniFi AP model (UCI `option model`, flag
`-model`; default `U7PG2`, UniFi AP-AC-Pro). Code: `crates/models`
(catalogue, profiles, suggestion), `crates/inform/src/profile.rs`.

### Catalogue

`crates/models/catalog.json` lists 68 UniFi AP models: Code, display name,
firmware version, radios (band, streams, transmit power range) and Wi-Fi
generation. It is generated from unifi-emu's `model_profiles.json` (MIT; see
`crates/models/NOTICE`), which was harvested from the hardware database of UniFi Network
10.4.57:

```
python3 -I tools/gen-models.py <path to a unifi-emu checkout>
```

`tools/gen-models.py` derives the generation from the display name, gives
codename-only models generation 0 (selectable, never suggested) and applies
measured corrections (the UAP-AC-Pro has 3x3 radios, the source says 2).

`oxidair -models` lists the catalogue. `oxidair -ap local -suggest` ranks it for the
AP it runs on: Same set of bands first, then the same Wi-Fi generation, then
the same stream count. `U7PG2` wins ties because its capability words are
measured. 6 GHz radios are band `6e` (frequency above 5925 MHz; UCI band
`6g`).

The top-level inform field `support_wifi6e` is true when `iw phy` lists
HE or EHT AP mode and a 6 GHz frequency in the same band. This works
before the first WLAN exists and independently of the model and
`profile_caps`. Disabled channels count as hardware evidence. OpenWrt
still decides which channels are usable, and a locally disabled wifi-device
stays out of `radio_table`. Without that evidence the field is omitted.

### Capability words

The controller decides what to push from capability words in the inform:

- `fw_caps`, `fw2_caps`: Firmware features (for example `0x1000000`
  encrypted syslog; `0x400` SHA-512 SSH password; `0x100000` RADIUS
  dynamic authorization).
- `wifi_caps`, `wifi_caps2`: Wireless features. Without `wifi_caps` every
  wireless feature counts as unsupported. The UAP-AC-Pro value
  `559857373` sets VWIRE, BANDSTEER (+PER_VAP), RF_SCAN, BGA_FILTER, MESH,
  MINRATE_CTRL, MULTIPLE_ACL_LIST, MESHV3, RADIUS_MAC_AUTH, OPEN_HOSTAPD,
  ELEMENT_ADOPT, WPA3, FILS, QOS_MARK_BITS, WPA_PSK_FILE, LOCK_AP,
  QCA_VAP_NOMENCLATURE_V2 and bit 22; `wifi_caps2 48` = ACS_DFS,
  ROAMING_ASSISTANT.
- Per radio: `ieee_modes`, `radio_caps`, `radio_caps2`, `is_11ac`, `has_dfs`,
  `has_fccdfs`. The 5 GHz width resolver uses min(country, radio ht, device
  caps), and the device caps allow 80 MHz only if the radio row has `is_11ac`
  (or `is_11ax`), 160 MHz only with `has_ht160` (`DRUVu`). The collector sets
  `has_ht160` when iwinfo's `htmodes` for the radio include a 160 MHz mode.
- `hw_caps`: LED bar colour (2) and brightness (16384), see [Status LED](#status-led).

With nothing claimed (`fw_caps 3`, no `wifi_caps`) the controller pushes a
U7PG2 WPA2 only and 40 MHz on 5 GHz. Changing capability words alone does not
trigger a new provisioning. The next settings change does.

The only full set of words is the UAP-AC-Pro one
(`crates/inform/src/profile.rs`, from a real U7PG2 on 6.8.2.15592 as recorded
by open-unifi). `-profile-caps` (UCI `profile_caps`) claims it. The
translator then clamps what the hardware or the AP's hostapd cannot do. For
any other model, [`models::profile`](../crates/models/src/models.rs) takes identity, firmware version and radios
from the catalogue and the capability words from the AC-Pro profile.

### Adding a model or profile

1. If the model is missing from `crates/models/catalog.json`, add it to the source data
   and regenerate, or add it by hand with the same fields.
2. If you have the model's real capability words (from an inform of a real
   device), add an [`inform::Profile`](../crates/inform/src/profile.rs)
   next to [`inform::u7pg2`](../crates/inform/src/profile.rs) and return
   it from [`models::profile`](../crates/models/src/models.rs) for that
   code, the way U7PG2 is handled.
3. Run `cargo test --locked -p oxidair-models -p oxidair-inform` and check
   `oxidair -ap local -suggest` on the AP.
4. Adopt it and check that the controller lists the right number of radios
   **before** changing anything: The controller never forgets a radio row
   once reported (only Remove and adopt again clears it).

Whether a given model is accepted depends on the controller version: Network
10.4 no longer lists the first-generation UAP-AC (`U7E`) and AC Outdoor
(`U7O`), for example. The models and versions tried so far are in the README's
[Tested devices](../README.md#tested-devices).

## Status LED

Code: `crates/oxidair/src/led.rs` (state changes), `crates/openwrt/src/led.rs`
(renderer) and `crates/openwrt/src/rainbow.rs` (idle effect).

### What a UniFi AP shows

| State | LED |
|---|---|
| Starting, controller not answering yet | Flashing white |
| Factory default / waiting for adoption | Steady white |
| Busy (upgrading) | Alternating white and blue |
| Adopted and running | Steady blue |
| Locate | Fast blue flashing (also while the LED is set to off) |
| LED off | Dark |

### What the controller sends

- On/off: The device's `led_override` (`default`, `on`, `off`) combined with
  the site's LED setting arrives as `mgmt_cfg` `led_enabled=true|false`.
- Locate: `cmd set-locate` / `unset-locate`. With a speaker and `alsa-utils`
  the daemon also beeps (UCI `locate_beep`).
- Colour and brightness: Only via system_cfg `ledbar.*`
  (`status`, `persistent`, `brightness` 0-255, `color.1.{r,g,b}`), and only to
  devices that report `hw_caps` bit 2 (LED bar colour) or 16384 (PWM
  brightness). A UAP-AC-Pro reports 0. Claim the bits with UCI `hw_caps` (or
  `-hw-caps`) if the AP's LEDs can show colour or brightness.

The controller's model database has no LED data: Each device declares
`hw_caps` itself.

### Rendering on OpenWrt

The daemon picks the status LEDs from `/sys/class/leds` (names with
`status`, else `power`, else `system`, else all) and maps the state onto
them:

- RGB groups (for example a ring of red/green/blue LEDs): The colour is mixed
  from the channels, scaled by the brightness.
- Single-colour white and blue LEDs: White and blue states use them.
- Otherwise whatever LED is there stands in.

With no LEDs the daemon skips the update until the requested state changes.
Blinking uses the kernel `timer` trigger. The state is re-applied when the
daemon starts and after the AP reboots.

UCI `led_idle 'rainbow'` replaces steady blue with a slow colour cycle on RGB
LED rings. Empty (the default) behaves like the UniFi model.

## Mesh (wireless uplink)

An AP adopted with UCI `mesh_uplink '1'` joins the site's UniFi mesh as a
wireless uplink when no cable leads to the gateway, like a UniFi AP that
loses its wire.
Tested: An OpenWrt AP meshing to a UniFi console's AP, shown as "Meshing to"
the parent in the UniFi. Code: `crates/openwrt/src/mesh.rs`,
`crates/openwrt/src/unifi.rs` ([`uplink_vap`](../crates/openwrt/src/unifi.rs)).
WLANs on a VLAN go over the wireless uplink too, see
[VLANs over the wireless uplink](#vlans-over-the-wireless-uplink).

### What the controller sends

With site meshing on (`connectivity.enabled`), system_cfg carries
`mesh.status=enabled`, `mesh.version=3`, `mesh.essid=vwire-<hex>` and a
hidden VAP (`vwireap<N>`, `usage=downlink`, `wds=enabled`, `vwire=enabled`)
whose `aaa.N` holds WPA2-PSK/CCMP and the mesh passphrase. The passphrase is in
`mesh.psk` too (read from the controller's classes, 10.6.111), which counts when
there is no such VAP. The translator creates that VAP only with
`mesh_downlink '1'` ([Serving mesh children](#serving-mesh-children)).

The switches in the UniFi, read from the controller's classes (Network 10.6.109):

| Switch | What changes in system_cfg | The daemon |
|---|---|---|
| Meshing of the site | `connectivity.status=disabled`, and the hidden VAPs are gone. `mesh.status=enabled`, the SSID and `mesh.psk` stay | Disarms the watcher |
| Meshing of this AP (`mesh_sta_vap_enabled`) | On: One more VAP for the uplink (`usage=uplink`, `vport=enabled`) and `connectivity.uplink_wds` | Not followed |

The switch of the one AP cannot be followed: At the adoption the controller sets
it to off for each AP that it found over the cable or by an inform, which is every
AP with this daemon. "Off" is therefore what it sends for all of them, whether the
user has touched the switch or not. The switch of this AP is UCI `mesh_uplink`.

### The watcher

The daemon marks its two mesh sections with `uow_mesh`. It leaves an
unrelated section with the same name alone, including at boot. An older
`wireless.unifi_mesh` counts as its uplink when it is a WDS station on
`lan` with `psk2+ccmp` and the SSID saved in `mesh.conf`. An older
`wireless.unifi_meshdown` counts as its downlink when it has mode `ap`
and interface name `uowmesh0`.

The daemon writes `/etc/oxidair/mesh.conf` (mode 600: SSID,
passphrase, 5 GHz radio, wanted parents, path of the daemon's binary) and
`mesh.sh`. procd runs
`mesh.sh` as its own instance, so it keeps working if the daemon stops.

The daemon updates join policy after a successful plan or confirmation.
Disabling mesh for the site in the controller creates `mesh.disabled` and leaves any
active station in place, also one that is not associated, as long as no cable
has link. While disarmed the watcher does not ask for the gateway on a cable
and takes no port out for a join. The uplink goes in these cases, and nothing
adds it again while disarmed:

- A cable is the uplink again, or nobody can ask whether it is (the rules
  below).
- The AP restarts: The early script (below) removes the uplink.
- A cable has link, also that of a device plugged into the AP, and the gateway
  does not answer through the wireless uplink for about 60 s.
- A cable has link, and the uplink is not associated for 60 s.
- A cable has link, and the watcher is stopped or restarted: A service stop or
  restart, or a new `mesh.sh`.
- A wired port cannot be taken out of the bridge.

A missing or empty `mesh.conf` removes the uplink and prevents new joins.
An incomplete controller update leaves the previous policy in place.
Reconciliation never commits wireless settings or reloads Wi-Fi. The
root-only configuration stays in place because a watcher drops the
station if the file goes missing. When `mesh.sh` changed, the daemon stops
the running watcher and procd starts the new file, so a watcher from before
an upgrade does not go on without the marker. The independent cable check
still takes precedence to prevent bridge loops.

Before a planned gateway or switch restart, Network 10.6.109 can send
`cmd=mesh-halt` with `timeout=600` seconds. With apply and `mesh_uplink` on,
an adopted AP takes this command only in an AES-GCM inform exchange under
its own key. It accepts 1 to 600 whole seconds. While paused the watcher
starts no new joins or parent changes. A move already on trial can still
go back. A returning cable, the checks on held ports and the guard keep
working. The supplicant can still reassociate on its own.

The deadline in `/var/run/oxidair/mesh.halt` uses the AP's uptime.
A reboot clears it. Repeated commands cannot extend it, and for ten minutes
after it expires the watcher runs normally even if another command arrives.
A real cable fault during the pause can delay recovery by the remaining
time. The daemon neither sends nor acts on peer announcements on UDP 48000.
They give no proof that this AP's controller asked for a pause.

Switching `mesh_uplink` off on the AP is a local choice and not
controller policy: The init script then starts no watcher, so the daemon
removes `wireless.unifi_mesh`, `mesh.conf` and the marker on every sync, and
puts back the ports that a watcher has left out of the bridge.

**The rule: The watcher never puts a cable with link and the wireless uplink
into the bridge together.** That would loop the network when both lead to it.
A network reload or a watcher that is not running can still do so, for the
times listed below. The kernel then drops what the cable carries, see
[The guard](#the-guard). While `wireless.unifi_mesh` is
in the config, every wired port of `br-lan` is held, which means taken out of
the bridge, with link or without. A cable plugged in later is out already.
The ports go back in only after the uplink is gone.

A held port that is moved to another bridge in the config (for example to
`br-other`) is left there after the network reload
(`/sys/class/net/<port>/master`). While the watcher runs it stays in the list,
so back in `br-lan` it is taken out again, and its link still counts as a
cable. A watcher that ends while the port has no link forgets it. A held port
that the watcher sees in the same bridge as the wireless uplink is taken out.
A port whose bridge cannot be read counts as one of `br-lan`.

**The limit: The wireless uplink assumes the network `lan` on `br-lan`.** The
watcher holds the ports of `br-lan` only. With `lan` on another bridge, a cable
of that bridge and the uplink can be bridged together with no limit. The same
goes for a port that was moved there before the uplink was added, and for a
watcher that does not know the station's name (netifd silent after a respawn).

- A cable is the uplink when the gateway answers through it. Link alone
  does not say so: A client plugged into the AP has link, and so has a
  cable to a switch that lost its own uplink. An AP that never had a default
  gateway cannot ask, and there a cable with link is the uplink. While
  meshing the last known gateway is asked when the route is gone, as the
  join may take the DHCP lease with it for a moment.
- When armed, and no cable has link for 20 s: Hold the ports, add `wireless.unifi_mesh`
  (mode `sta`, `wds 1`, `psk2+ccmp`, network `lan`) and `wifi reload`.
- When armed, on a cable (no wireless uplink): The gateway is pinged every 5 s. Without
  an answer it is asked by ARP out of the cable (`oxidair wire-probe`, the
  daemon's binary, `crates/oxidair/src/wireprobe_linux.rs`). A gateway that answers only
  ARP is asked every 30 s. While all is well and the gateway answers a ping,
  the binary is not started at all. No answer in 6 looks in a row: Hold the
  ports and add the wireless uplink. A look without an answer takes about 7 s
  (5 passes of the watcher, 1 s for the ping, 1 s for ARP), so this is about
  42 s.
- Meshing, and a cable has link: `oxidair wire-probe` sends an ARP probe for the
  gateway out of the held cables and listens for a second on every interface.
  It runs on each of the 40 passes after a cable gets link or the uplink is
  added (about 80 s, for a switch port that forwards only some time after it
  has link), and every 10 s after that.
  - Exit 0, the gateway answered: Drop the uplink (link down first, then
    delete `wireless.unifi_mesh`, `wifi reload`), and put the ports back.
  - Exit 3, the probe itself came back in through the uplink: Both lead to
    one network, and the gateway is down. The same, and the number of looks
    before the next try doubles, up to 120 (about 14 minutes).
  - Exit 1, nothing came back: The cable stays held, and the log says so.
    This is no proof that the two lead to different networks. A parent AP or
    a switch may filter broadcasts or answer ARP itself, and a network that
    shares only tagged VLANs looks different to an untagged probe. Such a
    mistake costs the devices behind the cable their network. It is not a
    loop.
  - Any other exit code (2: An interface is missing, or no request could be
    sent), three times in a row: Nobody can ask, see below. Until then it
    counts as exit 1, as the cable is held.
  - After exit 1 the gateway is pinged as well. The cables are held, so the
    ping can only leave by the mesh. A gateway that filters pings counts as
    there when the kernel has its MAC (`/proc/net/arp`). No sign of it for
    about 60 s: The mesh is no better than the cable. Drop the uplink, and
    double the number of looks before the next try.
- Nobody can ask: The daemon does not run on the AP, the probe fails, or
  `br-lan` filters VLANs. A cable with link then removes the wireless uplink,
  and none is added next to it. The log says so.
- The uplink is configured but not associated (`iw dev <ifname> link`) for
  60 s: Drop it, so the AP starts alone and a later step adds the uplink
  back to a running radio. Seen on `mwl8k` after a reboot with the uplink
  saved in the config: The radio's first set-up has the AP waiting for the
  uplink, and the uplink's scans return nothing. Without a cable each failed
  try doubles the wait, up to 10 minutes, so an AP with no parent in range
  does not restart its radio every 80 s. When disarmed, an uplink without a
  cable is not dropped, as nothing would add it back. At boot the early script (below)
  avoids that first set-up. An uplink that associates, a cable
  that is the uplink or meshing switched off start it at 60 s again. With a
  cable that has link the wait stays at 60 s, as the cable is out of the
  bridge for that long, and the number of looks before the next try doubles.
- A port that does not leave the bridge means no wireless uplink. One that
  does not go back in stays in the list and is tried again every second. One
  that is gone from the AP, or that is in a bridge again, is forgotten.
- The ports go back in only when the Wi-Fi has settled, seen twice, a second
  apart: `network.wireless status` answers, it does not show the uplink's
  radio as `pending`, it names no station of `unifi_mesh`, and `iw` shows no
  associated one (the last interface and Wi-Fi ports of the bridge that the
  status does not name are asked too). A reload takes seconds, and the
  station of a join that was just undone comes up at its end. If this takes
  long, the reload is asked for again every 30 s, and after 30 s the guard
  changes sides ([below](#the-guard)): It blocks the station, and the ports go
  back in. Seen in an emulator: The radio did not start again and netifd tried
  for minutes, with a good cable plugged in. When the station cannot be blocked
  (its name is not known, it is associated, or no `kmod-nft-bridge`) the ports stay
  out, and the log says so.
- The uplink cannot be removed from the config (a full flash): It stays, as
  the one path, with the ports held. The log says so once, and the next try is
  a minute later. When a cable with link is in the bridge all the same (the
  port does not leave it, or the bridge filters VLANs) the station is set down
  and stays down, and each pass sets it down again if a Wi-Fi reload has set
  it up. A network reload between the hold of a pass and a failed try leaves the
  station down as well, although the port is out again a pass later. It comes
  back with a later try, after one to two minutes. On a bridge that filters
  VLANs a cable that is plugged in and pulled again leaves the AP with no
  uplink, until the config can be written, a Wi-Fi reload sets the station up,
  or a cable has link.
- At boot `/etc/init.d/oxidair-early` (START=19, before the network)
  removes an uplink that is still in the config, for example after a power
  cut. The network would bridge it next to the cable, and the watcher starts
  last. The price: An AP that needs the mesh joins again after each boot, with
  the 20 s (or 42 s) wait and one more Wi-Fi reload.

The times both can still be bridged with a cable that has link, counted in
the test harness. With `kmod-nft-bridge`, which the package needs anyway, the
guard keeps them from being a loop. Without it they are one:

- A network reload puts the held ports back into `br-lan`, also in the middle
  of a join. The next pass takes them out again, after 2 s at most (while the
  watcher waits for the Wi-Fi to settle, 1 s). If a port then does not leave,
  the same pass sets the station down.
- The watcher starts with ports held and the station down, and sets it up once
  the ports are out. A network reload between the two: Up to 1 s, within the 2 s
  above.
- When `br-lan` filters VLANs nothing is held, so a cable that gets link is
  next to the uplink until the next pass, about 1 s, as in 0.5.2. A cable that
  gets link while a join is being set up is next to it for as long as the Wi-Fi
  reload that removes the uplink takes (4 s with a reload of 4 s), as in 0.5.2.
  While the uplink cannot be removed from the config, each Wi-Fi reload sets
  the station up next to the cable for 2 s at most.
- The watcher is killed, and a network reload (or, on a bridge that filters
  VLANs, a new cable) comes before procd has started it again: 1 s, plus the
  start of the first pass. In 0.5.2 a cable plugged in at that time was next
  to the uplink for 5 s. Without a reload the held ports stay out.
- [`Client::sync_mesh`](../crates/openwrt/src/mesh.rs) replaces `mesh.sh` (an upgrade) while the AP meshes without a
  cable: The old watcher puts the ports without link back and ends, and procd
  starts the new one 1 s later. A cable plugged in during this second is next
  to the uplink for up to 1 s, plus the start of the first pass. This is
  longer than in 0.5.2, which did not end the watcher and needed one pass at
  most. With a cable that has link the uplink is removed before the watcher
  ends.
- After a service stop without a cable (below), a cable plugged in later is
  next to the uplink with no limit, until the service or the AP starts again.
  As in 0.5.2. The same goes for a port with a cable that the config moves
  back to `br-lan` after the stop.
- At boot only if the early script could not write the config: Until the
  watcher starts (START=99) and has made its first pass.
- After a service stop next to a cable, when the uplink could not be removed
  from the config: The station is down and the ports are out, so the AP has no
  uplink. A Wi-Fi reload that sets the station up and a network reload that puts
  the ports back then bridge both with no limit, until the service or the AP
  starts again. On a bridge that filters VLANs the ports are never out: The AP
  stays on the cable, and one Wi-Fi reload is enough, as in 0.5.2. The next
  start of the service sets the station up again at once if the ports are out.
- After a service stop, when the station cannot be set down: `mesh.sh release`
  gives up after 60 s, leaves the ports out and says so in the log. A network
  reload after that bridges both with no limit, until the service or the AP
  starts again, as nothing runs that could take the ports out.

A watcher that is stopped (service stop, `mesh_uplink '0'`) next to a cable
with link removes the wireless uplink and puts the cable back into the
bridge, as nothing would be watching the two. Without such a cable the uplink
stays and the ports go back in. When the station is not gone within 9 s
(procd kills after 15 s) the ports stay out, in the list. The same goes for a
watcher that is killed. The list is `/var/run/oxidair/mesh.held` (a
directory only root can write). The next start goes on from there. If there is
none, `mesh.sh release` puts the ports back: The init script runs it when the
service has stopped, and [`Client::remove_mesh`](../crates/openwrt/src/mesh.rs) when `mesh_uplink` is off. It waits up to 60 s
for the station to go, and does nothing while a watcher runs.

**Compared with 0.5.2.** That version dropped the wireless uplink whenever a
cable had link, and joined only without one.

- Gained: An AP stays online over the mesh when its cable has link but the
  gateway does not answer through it (a switch that lost its own uplink, a
  port in the wrong VLAN). This needs the daemon on the AP and a `br-lan`
  that does not filter VLANs. Elsewhere the rule is that of 0.5.2.
- A device plugged into a meshing AP gets no network while the uplink is up.
  On 0.5.2 plugging it in removed the uplink, and the whole AP went offline
  with it. For Wi-Fi clients and the AP this is better, for that device
  nothing changes.
- Lost: When the router is down and the cable is good, 0.5.2 left the cable
  alone. Now each try over the mesh takes it out of the bridge, and with it
  the AP's Wi-Fi clients lose the wired network. Counted in a simulation
  without a parent in range: 186 s of the first 600 s, 248 s of the first
  1200 s, in tries of 60 s. With a parent on the same network the probe comes
  back and ends each try: 12 s of 600 s, 16 s of 1200 s, plus the time the radio
  takes to associate. When the probe does not come back each try lasts about
  a minute: 186 s of 600 s, 248 s of 1200 s.
- The AP can stay on the mesh although its cable is fine: When the mesh
  reaches the gateway, but the cable's gateway does not answer the ARP probe
  (a gateway on a tagged VLAN, a switch that drops requests from 0.0.0.0),
  nothing tells the watcher that the cable is back. The AP has network, and
  devices behind its cable have none. Restarting the service puts it back on
  the cable. Testing the cable for real would mean to take the uplink out of
  the bridge and put the cable in every now and then, which interrupts a mesh
  that works. This is not done.
- A cable that comes back is used once the gateway has answered through it,
  not as soon as it has link, and after the Wi-Fi has settled.

**Not measured.** Exit 3 against a real UniFi parent with the gateway off, how
long a radio is `pending`, and what netifd does with a held port when its link
returns.
The seconds above are from the test harness (`crates/openwrt/src/mesh_run_tests.rs`), which has
no real switch, bridge or radio.

**Bridge VLANs.** Taking a port out of `br-lan` and putting it back gives it
VLAN 1 only: On a bridge with `vlan_filtering`, the VLANs that `bridge-vlan`
sections put on the port are gone until the network is restarted (seen on
OpenWrt 25.12.6). This is why nothing is held on such a bridge.

[`Client::sync_mesh`](../crates/openwrt/src/mesh.rs) ends a running watcher when it has written a new `mesh.sh`, and
procd starts it again from the new file 1 s later.

Measured on a Linksys E4200 v2 (`mwl8k`) behind a UniFi switch, with the
switch port switched off and on, and moved to an empty VLAN and back, with an
earlier version of this watcher that did not hold the cable:

| Event | What happened |
|---|---|
| Port off | Uplink added after 20 s. The AP answered again 29 s after it stopped |
| Port on | Uplink removed 4 s after the link came up; 2 s without an answer |
| Port in an empty VLAN (link, no gateway) | Uplink added after 30 s without the gateway. The AP answered again 46 s after it stopped. Before this rule it stayed off the network for as long as the port was in that VLAN |
| Port back in the LAN | Uplink removed 40 s later, of which about 30 s are the switch's spanning tree before the port forwards |
| Boot on a cable with the uplink still in the config | Uplink removed as the watcher starts. The plan had 0 changes |

Why not the bridge's forwarding table: In that version, with both in the
bridge, every broadcast of the gateway arrived twice, and the entry kept the port of the
later copy, the wireless one. A watcher that waited for the gateway's MAC
on a wired port noticed a cable that had come alive after 21 s in one run
and 131 s in another.

A UniFi parent accepts a 4-address client that is not Ubiquiti firmware.
On a single-channel driver (ath10k) the AP's own 5 GHz service moves to the
parent's channel while meshed. 5 GHz clients drop once at the join and once
when the cable returns.

### The guard

A table of nft rules, `table bridge unifi_mesh`, drops each frame that comes in
or goes out through a wired port in `br-lan` or a VLAN's bridge (`br-uow<vid>`).
It is a second lock next to taking the ports out. What it is for: A network
reload that puts the ports back, a watcher that does not run, and a `br-lan` that
filters VLANs, where no port is taken out.

- The watcher loads it before it adds the uplink, and adds new ports on each
  pass. A port that is once in it stays, as netifd may not answer. The rules look
  at the bridge too, so a port that the config moves to another bridge works there.
- It goes when the uplink is out of the config and the Wi-Fi has settled, just
  before the ports go back in. With no port held (a bridge that filters VLANs)
  this is what gives the cable back, so there the return to the cable takes as
  long as elsewhere.
- An uplink that stays when the service stops keeps the guard: Nothing else
  would keep a cable that is plugged in later apart from it. That cable carries
  nothing until the service or the AP starts again.
- It changes sides when the uplink is out of the config and the Wi-Fi has not
  settled for 30 s: It then drops the frames of the station instead of those of
  the cable, and the cable is in use. A station that comes up all the same leads
  nowhere, and each pass sets it down. The guard goes when the Wi-Fi has settled.
  Until then the watcher adds no uplink.
- `oxidair wire-probe` asks past the bridge, so its answers arrive.
- When it does not load, the LAN goes over the mesh as before, without this second
  lock. The VLANs do not, and the log says so once.
- When the uplink cannot be removed from the config and no port is held (a bridge
  that filters VLANs), the station is down and the guard goes: The cable is the
  one path then.

`/var/run/oxidair/mesh.guard` is there as long as the rules can be, and
names the station when that is what they block. `mesh.station` next to it has the
station's last name for a watcher that starts anew.
`mesh.sh release` removes both. [`mesh_packets()`](../crates/openwrt/src/mesh_net_tests.rs) counts the copies of a broadcast
on real bridges, with the rules of the running script.

### VLANs over the wireless uplink

A UniFi AP carries the VLANs of its WLANs over the mesh as 802.1Q tags in the
4-address frames: In system_cfg the port `vwireap<N>.<vid>` is in the bridge
`br0.<vid>`, and `vlan.N` names `vwireap<N>`. The watcher does the same at run
time, for each bridge `br-uow<vid>` that there is, once per second:

1. The cable's port of that bridge (`<port>.<vid>`) is taken out. When it does
   not leave, this VLAN is not carried, and the others are.
2. `uowm<vid>`, an 802.1Q device on the station, goes into the bridge. Only with
   the guard loaded.

- Nothing of this is in UCI. The devices go with the station, so a Wi-Fi reload
  leaves nothing behind. The next pass makes them again.
- `br-uow<vid>` and its interface stay as they are, so WLANs, private keys with a
  VLAN, RADIUS VLANs and the guest portal need no change. The AP's address on a
  guest VLAN is kept, and its protection does not name a port
  ([Portal on a VLAN](#portal-on-a-vlan)).
- The way back is that of `br-lan`: The cable's ports go back in when the uplink is
  gone and the Wi-Fi has settled. A port that netifd does not name goes back on
  the next network reload.
- On a `br-lan` that filters VLANs the bridge of a VLAN is on `br-lan.<vid>`. That
  port stays in, as it leads to the ports of `br-lan`, which the guard blocks.
  Tagged frames from the station go to `uowm<vid>` before `br-lan` sees them.
- Whether the cable is the uplink is asked in the LAN only (`oxidair wire-probe`).
- A parent, or a switch behind it, that does not carry a VLAN costs that VLAN:
  Its clients get no address. Guests behind the portal stay cut off, as the AP has
  no address there. Nothing reports it.

Tested in an emulator (OpenWrt 25.12.7, `mac80211_hwsim`), with hostapd's
`wds_sta` as the parent AP: DHCP, internet and full-size frames on a VLAN, the
guest portal on a VLAN and in the LAN, the parent restarted, a restart of the AP
without a cable, and the way back to the cable. The watcher with the real netifd
on 23.05.6, 24.10.8 and 25.12.7, where a pair of virtual ports stood in for the
Wi-Fi: With both uplinks in the bridges and no watcher, two broadcasts stayed two
frames, and became more than 300,000 without the guard.

**Only real hardware with a UniFi AP as the parent can show:**

- That the parent takes the tagged frames of a child that does not run its
  firmware and puts them into its `br0.<vid>`. Its settings name the port
  (`vwireap<N>.<vid>`), and an untagged child was accepted.
- Which VLANs it carries: All of the site, or only those of the WLANs it has
  itself.
- That the Wi-Fi driver of this AP sends and receives tagged frames on a
  4-address station, also with its offloads on. The simulated driver does.
- What the controller shows for clients on a VLAN behind a meshing AP.

### The address of the station

A UniFi AP drops each data frame from a wireless uplink whose Ethernet sender is
the station itself (U7PG2 6.8.2, `umac.ko`, `ubnt_wlan_process`). WPA works, and so
do the Wi-Fi clients behind the station. But when `br-lan` has the same MAC address
as the station, this AP itself gets no DHCP answer and never reaches the controller.

On OpenWrt 23.05, 24.10 and 25.12 the station gets the first free address of its
radio (`macaddr_generate` in `/usr/share/hostap/common.uc`): One worked out from
the radio's address when a WLAN is on that radio, and the radio's own address when
none is. Some boards give a radio exactly the address of the Ethernet port, which
is that of `br-lan` (`ath10k_patch_mac` with `ethaddr` in the firmware scripts of
`ipq40xx`, for example). So the trouble needs such a board and no WLAN on 5 GHz.

The watcher compares the two each time a station appears, with the bridges of the
VLANs too, as the AP has an address there for the guest portal. When they are the
same it sets `macaddr` on `wireless.unifi_mesh` and reloads the Wi-Fi once:

- The address is one that OpenWrt's own generator (`wdev.uc get_macaddr`) gives for
  a high number (15 and down), so no WLAN of the radio gets it, and none that an
  interface or radio of this AP has.
- `/etc/oxidair/mesh.mac` keeps it for the next join, which then needs no
  second reload. `br-lan` keeps its address, as the controller knows the AP by it.
- When the driver does not take it, the log says so once, `oxidair -doctor` warns while
  the uplink is up, and it is not tried again until the watcher starts anew.

Not seen on hardware: Read in the firmware and in OpenWrt's scripts. Tested in an
emulator (OpenWrt 25.12.7, no WLAN on 5 GHz) behind a parent with an nft rule that
drops such frames: With one address for both the AP had no DHCP answer and a phone on
it had internet. With the watcher as it is both were online. OpenWrt does not give
the same address each time, as it leaves out those that it has given before.

### How the controller learns the wireless uplink

When the gateway's MAC is learned on the selected Ethernet port,
the inform keeps `uplink=eth0` and omits wireless client interfaces
from `vap_table`. A client on another network can be associated at
the same time. A cable with link alone is insufficient evidence,
since it could lead to a wired client.

From the decompiled controller (`devmgr.C.aoUDgXMlCqEvTSIrOtq`): For the
inform VAP whose `name` equals the inform's `uplink`, with `usage: "uplink"`,
`channel` != 0 and `up`, each station in its `sta_table` with
`rx_packets` > 0 is resolved to the parent device: The station's
`serialno` if it is a MAC, else the ESSID `(vwire|vport)-<12 hex>`. The
site mesh ESSID has 16 hex digits, so `serialno` is needed. The daemon sends
the parent BSSID as the one station. For netifd's `unifi_mesh` station it
also sends that BSSID as `uplink_bssid` (U7PG2 6.8.2 mcad 41dc04,
Network 10.6.109 `devmgr.gliBtHTTrWRd`, inform method at offset 209).

On the AP itself the daemon asks wpa_supplicant for the cached BSS of that
BSSID and SSID. It takes `serialno` from field `81` of the parent's vendor
element in a probe response or beacon. Two different answers are discarded.
In either direction the daemon checks the element and field lengths, the role
flag and the six-byte unicast address. A peer can claim an address. It only
goes into the inform, never into an access decision.

Without that information it matches the BSSID as in
[RF scan](#rf-scan-and-80211k-neighbour-list). For a station on another
bridge, matching also considers non-local MACs learned on that station's
bridge port. The device MAC must then be visible in ARP or a forwarding
table and match uniquely. No probes are sent.
The controller then sets `uplink.type=wireless`, `uplink_ap_mac`,
`is_mesh_v3`, signal and rates.

The label can stay "wire" while the controller still holds a fresher
topology entry for the AP from the switch that saw it wired
(`devmgr.o.mMObEXELV` merges stored LLDP/legacy entries over the device's
own uplink). Once the switch reports the port down, the next meshed inform
shows "wireless".

After the cable is back, the `eth0` row carries `signal 0` so the stored
uplink loses its mesh values (see [Ports](#ports-if_table-port_table)).

Reported on `mwl8k` (Marvell 88W8366, which has separate station and AP
firmware): A 4-address client alone on the radio associates and completes
the WPA handshake, but received frames never reach the interface. With an AP
interface on the same radio the driver keeps the AP firmware and the link
passes traffic. A WLAN on 5 GHz next to the uplink gives exactly that. A
site with no 5 GHz WLAN on such an AP would have a dead mesh link.

Reported on `ath12k` (TP-Link Archer BE800, OpenWrt snapshot): The uplink
associates with `4addr: on` and a good signal, but almost every data frame
fails and netifd logs `Not supported (-95)` when the station starts. It looks
like a limit of the driver's 4-address station mode.

### Mesh Parent

The device's `mesh_uplink_1` / `mesh_uplink_2` arrive as `mesh.serial1/2`, the MAC
addresses of the wanted parents. They are a preference, as on a UniFi AP: U7PG2
6.8.2 writes a network of priority 3 for the first, 2 for the second and always
one of priority 1 for any parent of the site.

OpenWrt has one network per station, so the watcher does it afterwards. The station
joins any parent of the site. `oxidair mesh-parent` (`crates/oxidair/src/meshparent.rs`) asks
wpa_supplicant on its control socket whom it has heard, and has it change with
`ROAM`:

- When: Soon after a join, with the scan of the join, soon after a parent was lost and
  another one found, with a new scan, and then after a scan every 20 minutes until the station is on the first wanted parent. A scan and a move
  interrupt the 5 GHz radio for a few seconds. On Auto only a failed path
  triggers a scan by the watcher.
- Which: The device that names itself in the vendor element of the beacon (field
  `81`). Without an element the BSSID has to be one that the device can have, by the
  rule that also names the parent in the inform ([`bssid_of_device`](../crates/openwrt/src/unifi.rs)). The first
  before the second, then the stronger. Not below -82 dBm, and only one that the
  last scan has heard, as wpa_supplicant remembers one that is gone for a while.
- Back: When the gateway answered before the move and does not within 30 passes after
  it, the station goes back.
- Bounds: After each move the next one waits for 20 minutes, then 40, up to 160. An
  hour on one parent starts it at 20 again. A new choice in the UniFi counts at once.
- The element comes from the air and proves nothing. It only decides which BSS
  with the site's SSID is tried. The parent has to know the passphrase.
- The daemon has to run on the AP. Otherwise any parent is taken, and the log says so.

**When a parent loses its network but stays on the air.** Without a cable the
watcher checks the gateway every five passes. Six misses in a row (neither ping
nor a valid ARP entry) start a directed scan. With a held cable the existing check starts
the scan after about 25 s of silence. A returning cable still takes precedence.
Without a known gateway or with site meshing disabled there is no such move.

Five passes later, if the gateway is still silent, `mesh-parent other` tries one
other BSSID. It must advertise the same SSID and WPA2-PSK/CCMP, have a signal of
at least −82 dBm and have been heard within 12 s and in the latest scan. The
wanted parents come first. With none in range the station stays put and can
scan again after 20 minutes. The move needs no UCI change or Wi-Fi reload.
If the new path also fails the watcher asks to return after 30 associated
passes. It tries no further move for the outage until the gateway answers again.
If association itself fails, the usual association timeout still applies.

Before, the wanted parents were a list of BSSID masks (`bssid_whitelist`). With both
gone the uplink never came up, and the mask refused a UAP-AC-Pro, which changes the
fourth byte of its address for a BSSID.

Tested in an emulator with two parents (hostapd): The first one was joined, and when
it was switched off the AP was online through the other one 5 s later. It went back
after the next scan. Network 10.6 shows the chooser (**Uplink Priority**) on an AP
that is meshed at the time and has **Mesh Connect** checked. In the emulator, with
Network 10.6.111 and two of these APs, the choice arrived as `mesh.serial1` and
**Auto** removed it again. **Not tested live** with a UniFi AP.

### Serving mesh children

With UCI `mesh_downlink '1'` (off by default) another AP of the site without a
cable can uplink to this one. Code: `crates/translate/src/meshdown.rs` (the VAP),
`crates/openwrt/src/meshdown.rs` (watcher, guard, inform).

**Tested** in an emulator with OpenWrt 25.12.7, simulated radios and a child made
of wpa_supplicant with a 4-address interface in a bridge. It found this AP by a
directed probe, and the reply had the full SSID and the element below. Devices
behind it had DHCP and traffic on the LAN, on VLAN 20 (full-size frames too) and on
guest VLAN 30 within a second of the join. Also tested: The cable pulled twice,
this AP becoming a child itself, a loop, a restart, an upgrade, the option off.
**Not tested**: A genuine UniFi AP as the child, any real radio, and OpenWrt 24.10
and 23.05 (there only that the guard loads and hostapd knows the commands).

**What a genuine child needs.** Read in the U7PG2 firmware 6.8.2 and the
classes of Network 10.6.111:

| | Where | |
|---|---|---|
| The controller sends the downlink VAP for each radio that is not 2.4 GHz to an AP with mesh version 3 (`wifi_caps` 1 and 2048) | config writer | VERIFIED |
| A UniFi AP adds a vendor element to its beacons, probes, probe responses and association frames: `dd`, length, `00156d 00 01 01`, a flag byte, `01 02`, the model's number (2 bytes, low byte first), then fields of type, length, value: `81` the device's MAC, `82` the number of children by name (version 2), `87` hops to the cable. Flags: `01` factory default, `08` mesh downlink, `10` isolated, `20` version 3 | `umac.ko` `ieee80211_add_ubnt_ie` | VERIFIED |
| An adopted child runs wpa_supplicant with the mesh SSID and passphrase. It ranks parents by signal + 127 + (255 >> hops), less below 21 dB over the noise. No hop field counts as 0 hops. A chosen parent (`mesh.serial1`/`2`) is known by field `81` | `wpad` | VERIFIED |
| A factory new child takes only parents with the element and the flags `08` and `20`, and needs a payload in it that the controller has the parent send for a while | `libubnt`, `mcad` | VERIFIED, not built |
| A parent without a cable takes its downlink VAP down, unless multi-hop is on | `syswrapper.sh` `configure_vap` | VERIFIED |
| Tagged networks are 802.1Q frames on `vwireap<N>.<vid>` in the VLAN's bridge | system_cfg (bridge ports) | INFERRED for the frames on the air |
| Whether a child's Wi-Fi driver leaves parents out by other signs, and whether it sends frames of its own MAC with 3 or 4 addresses | | UNKNOWN |

So nothing was found that keeps an adopted UniFi AP from joining, and nobody has
tried it.

**The VAP.** One wifi-iface `unifi_meshdown`, interface `uowmesh0`, on the first
5 GHz radio that the controller names, with `wds '1'`, hidden, WPA2/CCMP and the
element (`vendor_elements`). Only the network named in `mesh.essid` counts, with
`mesh.status=enabled` and without `connectivity.status=disabled` (meshing off for
the site: `mesh.*` still comes then). An incomplete setting, another security type,
a name or passphrase with other characters, or a WLAN of the same name takes the VAP
away. The passphrase opens the LAN and every VLAN, like a trunk cable. It is a
secret like the others.

**The bridges.** hostapd makes an interface `uowmesh0.sta<N>` for each child once
it has sent a 4-address frame, and netifd puts it into `br-lan`. The watcher adds a
VLAN device `uowd<N>v<vid>` on it to every bridge `br-uow<vid>`. Frames of a VLAN
that has no bridge here pass through `br-lan` with their tag, unless it filters
VLANs. What comes from a child is treated like what comes from the cable: The rules
that keep a [guest VLAN](#portal-on-a-vlan) away from the AP go by the bridge, so
they hold for a child's guests, and a guest of this AP does not reach one behind
the child.

**The watcher** `/etc/oxidair/mesh-down.sh` runs as its own procd instance,
so it goes on without the daemon. Once per second:

- Children are taken only while a wired port of `br-lan` has link, this AP is no
  mesh child (`wireless.unifi_mesh`), and the gateway answers a ping or ARP, asked
  every 5 s. A pulled cable ends it within 5 s, four looks without an answer (about
  25 s) as well. An AP without a default gateway cannot ask: A cable with link is
  enough.
- The switch is hostapd's own address filter. The VAP has an empty allow list
  (`macfilter 'allow'`), so after each start of the Wi-Fi it takes nobody and answers
  no probe. The watcher sets `macaddr_acl` to 0 while children are welcome, and to
  1, with a disconnect for all, otherwise. A Wi-Fi driver that answers probes by itself can
  still show the network then, but nobody can join it.
- **Never set an AP interface down and up instead**: hostapd of OpenWrt 25.12.7 does
  not start that VAP again (`Failed to set beacon parameters`) until the next Wi-Fi
  restart, and the kernel does not keep its group key.
- Before this AP joins the mesh itself, `mesh.sh` runs `mesh-down.sh off`.
- A service stop sends the children away.

**The guard**, nft table `bridge unifi_mesh_down`, lets no frame of a child in or
out unless the watcher has put its interface in the set `open`. It is loaded
before the apply that makes the VAP, and by the early script before the network.
If it does not load there is no VAP. The early script also removes a VAP that no
watcher will look after (`mesh_downlink '0'`, or the service is off).

The guard also ends a loop, as when a child has a cable too. It shuts the child's interface
for a minute, and again with each new sign:

- A frame from the child whose source is the gateway, the AP's bridge or one of its
  cable ports came around by another path. So that there is one, the watcher sends an ARP
  request out of the cables (`oxidair wire-probe`) in 10 passes after a child has come
  and every 10 s after that, and one out of the tagged ports of the VLAN bridges, for
  192.0.2.1, so that it tells guests nothing about the LAN.
- More than 500 broadcasts per second from it. That ends a storm that starts with a
  frame of another host. An address scan of that speed from behind a child does the same.

In the emulator a loop with a host that broadcasts ended within 5 s, on the LAN and
on a VLAN. A loop that only multicast frames go around lasts until the next request.

**The inform.** The VAP is a `vap_table` row with `usage: downlink`. The children
are its `sta_table`. The controller (`devmgr`) shows a child as meshing to this AP
when the row is `up` on a channel and the station has `rx_packets` above 0 and the
child's device MAC as `serialno`. On the AP itself the daemon asks hostapd
for `get_sta_ies` by station MAC. Only a child's association request counts
(flag `04`, field `81`). A probe request is no evidence of an association.
Without that information, including on older hostapd builds, it uses the
addresses learned on the child's interface, matched as for the
[wireless uplink](#how-the-controller-learns-the-wireless-uplink).
Without a match it sends none, and the controller works the device out from the
station's MAC. Children are no clients: Minimum RSSI, rate limits, the roaming
assistant and the experience score leave them alone, and no background scan runs on
a radio that has one.

Not built: More than one 5 GHz radio, children of children (an AP that meshes takes
none, a UniFi AP can), adoption of a factory new AP over the mesh, version 2 of the
mesh (`vwire-<serial>`), a limit on the number of children.

### Not built

- VLANs over the mesh on bridges that are not the daemon's (a `br-iot` of the
  user's own on `<port>.<vid>`). They have no network while the AP meshes.

## VLANs

Ordinary tagged WLANs need `kmod-nft-bridge` too. If the bridge rules
cannot load, new VLANs and their WLANs wait. An existing WLAN can keep
using its current VLAN without local protection. The daemon logs a warning
and `oxidair -doctor` flags a missing module. Other settings still apply.
The daemon checks again after 30 seconds, doubling up to ten minutes,
even during a rollback hold. It replans deferred WLANs once the rules
load and there is no outstanding rollback or refusal.

A WLAN on a tagged UniFi network (a VLAN ID set on the network) works: Its
clients get addresses on that VLAN. Code: `crates/translate/src/vlan.rs`.

### What the controller sends

For a WLAN on VLAN `<vid>`:

- `vlan.N.devname` / `vlan.N.id` for each interface that carries the VLAN
  (`eth0`, `eth1`, the element-adopt VAP, the mesh VAP).
- A second bridge `bridge.2.devname=br0.<vid>` whose ports are the WLAN's
  VAPs (`wifi0ap5`, `wifi1ap6`, ...) and `eth0.<vid>`, `eth1.<vid>`, ...
- `netconf.N.devname=br0.<vid>` with `ip=0.0.0.0`: The AP has no address on
  the VLAN. Its own VLAN is [another matter](#management-vlan-network-override).

A VAP's own `wireless.N` block has no VLAN key: Membership is the bridge
port list.

#### In-wall Ethernet ports

Network 10.6.109 routes Atheros and MediaTek APs to subclasses of
`config.XHjguBsIf` (`CjTLEUfgfDYCfBSnbyC`, dispatch offsets 1–56).
The switch block depends on model capabilities. These are effective
`system_cfg` keys. The UI can offer different settings by model.

| Controller output | What the daemon does |
|---|---|
| `switch.port.P.name` | Reports the label in [port_table](#ports-if_table-port_table) |
| `switch.port.P.status`, `opmode` | Removes a disabled downlink from br-lan. No mirroring, aggregation or routing |
| `switch.status`, `switch.vlan.status`, `switch.vlan.N.id`, `status`, `mode`, `switch.vlan.N.port.P.mode`, `switch.port.P.pvid` | Translates native, tagged and excluded membership on managed bridge ports |
| `switch.dot1x.status`, `switch.port.P.dot1x.mode` | No wired authenticator. With 802.1X on, a managed downlink with a mode other than `force_authorized` stays off |
| `switch.port.P.autoneg`, `speed`, `duplex`, `flowctrl`, `egress_rate_limit_kbps` | Leaves them to OpenWrt and notes the request. Restoring UCI alone cannot guarantee the previous PHY settings after a reload |
| `switch.jumboframes`, `poe_passthrough.status` | No MTU or power changes |

The shared firmware parser (`ubntbox`) includes `switch.port.P.isolation`
and `stormctrl.*`. In this controller version the writers for those are in
`jocpX`, selected for a UniFi switch (USW, dispatch offsets 95–116).
No such writer was found on the in-wall AP path. Neither control is
implemented here.

`ubntconf.FYYpPfQAeOM` writes `untagged` for the native network and
`tagged` or `exclude` for the rest. The controller's "all" profile omits
port overrides. A port with `opmode=switch` and no overrides uses enabled
VLANs' global modes. A different PVID takes the native slot. Explicit
profiles never inherit extra tagged networks from global modes. A native
VLAN 1 with all tagged networks excluded still needs filtering. With
only Default in Network 10.6.111, Block All sets the port's own
`untagged` mode on VLAN 1. Allow All uses the global mode alone.
VLAN 1 can be tagged on a downlink. The uplink keeps it untagged.

With native VLAN 1 and all tags allowed on every port, a plain `br-lan`
already does the job. If another port needs filtering, each "all" port
gets the enabled tagged networks, including those without a WLAN on this
AP. The plan notes when port settings turn filtering on, since multicast
enhancement on the LAN is then unavailable.

### OpenWrt

- `network.uowvlan<vid>`: A bridge device `br-uow<vid>` with port
  `<port>.<vid>` (an 802.1Q device on the cable port: `-uplink-port` when
  set, else the first `br-lan` port). If that port is switched off or the
  current VLAN parent was removed, the detected uplink takes its place.
  `br-lan` is not changed for Wi-Fi-only
  VLANs: A VLAN device on a DSA port in a bridge without VLAN filtering
  receives the tagged frames.
- `network.uow<vid>`: Interface on that bridge, `proto none`: No address and
  no DHCP, DNS or RA from the AP. Only for the guest portal the AP takes an
  address there at run time ([Portal on a VLAN](#portal-on-a-vlan)).
- The WLAN's wifi-ifaces get `network uow<vid>`.
- In apply mode the early init script loads the local bridge rules for
  `br-uow*` before the network starts. The daemon checks them every 10 seconds.
  After the last VLAN goes the table is idle until reboot. Log-only mode
  leaves it alone.
- While the AP uplinks over Wi-Fi, a tagged device on the station takes the place
  of `<port>.<vid>`, at run time only
  ([VLANs over the wireless uplink](#vlans-over-the-wireless-uplink)).
- Switch-port management activates only when the uplink port is known from
  `-uplink-port` or the gateway's `br-lan` FDB entry (the daemon caches the
  last known port while the gateway is absent from ARP/FDB, and never acts on
  the `lan*` fallback guess).
- Disabled downlink ports (`switch.port.<p>.status=disabled` or
  `switch.port.<p>.opmode=disabled`) are removed from `br-lan` even when
  `switch.status` is not enabled, and recorded in `br-lan`'s
  `uow_removed_ports` UCI list option so they commit and roll back with
  `/etc/config/network`. Only ports recorded there (or left in legacy
  `uowvlan*` bridges) are restored to `br-lan` when no longer disabled,
  unless referenced elsewhere in UCI. Restoration waits until the AP
  knows both the uplink and the number of the downlink. A missing port
  map also leaves existing bridge VLAN memberships in place.
- When `switch.status=enabled`, `switch.vlan.status=enabled`, and at least
  one active downlink changes the native VLAN or excludes a network,
  `br-lan` switches to OpenWrt `bridge-vlan` (`vlan_filtering=1`) and
  `network.lan` uses `br-lan.1` so DSA switches (such as `qca8k`) keep all
  ports in one hardware bridge rather than splitting ports across separate
  non-VLAN-filtering bridges. Per-VLAN `network.uowbv<vid>` (`bridge-vlan`)
  sections configure `<uplink>:u*` on VLAN 1, `<uplink>:t` on tagged VLANs,
  and `<ifname>:u*` / `<ifname>:t` on downlink ports. Wi-Fi VLAN bridges
  (`br-uow<vid>`) attach to `br-lan.<vid>` while wired-only VLANs are
  hardware-switched inside `br-lan`. If `br-lan` already has non-`uow`
  `bridge-vlan` sections or another UCI section uses `br-lan` directly,
  `bridge-vlan` management is skipped with a note. On such a bridge a
  Wi-Fi VLAN uses `br-lan.<vid>` when the user's own `bridge-vlan` carries
  that VLAN or the bridge is already there, else `<port>.<vid>`.
  The known uplink port is never removed from `br-lan` or VLAN 1.
  OpenWrt 25.12 puts the interface's name into the DHCP client identifier. With
  this change the DHCP server may therefore give the AP another address, and with
  the change back the old one (seen in the emulator). The controller knows the AP
  by its MAC address and goes on with it.
- `uow*` (`uow<vid>`, `uowvlan<vid>`, `uowbv<vid>`) sections are deleted
  again when the VLAN goes away, and disabling `switch.vlan.status` or
  returning all downlinks to native VLAN 1 without exclusions reverts `br-lan` (`vlan_filtering`
  removed, `network.lan` back on `br-lan`, Wi-Fi bridges back on
  `<port>.<vid>`).

### Management VLAN (Network Override)

Code: `crates/translate/src/management.rs`.

**What the controller sends** (recorded from Network 10.6.111 for a U7PG2 and a
U6IW, the same for both): `br0` stays the bridge with the AP's address (`netconf.1`,
`dhcpc.1` or `route.1` and `resolv`). Its port is `eth0.<vid>` now, and the WLANs
of that VLAN are in it. `eth0` and the untagged WLANs are in `br-trunk`. So the
VLAN is the tag of the cable port in `br0`. A VLAN without a WLAN is sent in the same way. With
the portal and an untagged guest WLAN the firmware also asks for an address on
`br-trunk`.

**OpenWrt:** `network.lan` is the interface with the AP's address and stays so. Its
DHCP client, its firewall zone and everything of the user's that names `lan` go
with it. It moves to a bridge of its own:

| UCI | |
|---|---|
| `network.uowmgmt` | Bridge device `br-oxmgmt` with the port `<port>.<vid>`, or `br-lan.<vid>` on a `br-lan` that [filters VLANs](#in-wall-ethernet-ports). It has the MAC address of `br-lan`, by which the controller knows the AP |
| `network.lan.device` | `br-oxmgmt` |
| `network.uowlan` | `br-lan` (or `br-lan.1`) with `proto none`. The untagged WLANs have `network uowlan` |
| `network.uow<vid>` | `br-oxmgmt`, when the VLAN has WLANs. Their sections do not change |
| `ipv6 0` on the device `br-lan` | No link-local address there. `uow_ipv6` marks it as ours |

Without the override all of it goes, and the settings are the ones from before. The
name does not start with `br-uow`, as the rules for those bridges keep everybody
away from the AP.

- **The port** is `uplink_port`, else the one that the gateway is behind, else the only
  port of `br-lan`. It is not guessed, other than for WLANs. The cable has to stay in
  that port.
- **The kernel** takes packets for any address of the AP on each interface. So a
  host of the untagged network could reach the AP around the router. The table
  `inet unifi_lan` drops what arrives on `br-lan` for an address that is not on
  `br-lan`. It is right in both states, so nothing has to remove it after a rollback.
- **Guests:** The rules for `br-lan` are those for the bridge with the AP's address and
  its gateway, `br-oxmgmt` now. `br-lan` is treated as the bridges of the VLANs
  are. A guest WLAN in the AP's own VLAN works with and without the portal. With the
  portal, guests on the untagged network are cut off, as the AP has no address there.
  Give that WLAN a VLAN. The plan has a note. The AP can have an address for the
  [portal](#portal-on-a-vlan) in the VLAN that becomes its own. It usually gets the
  same one again, so the apply removes the routing rule for it (`leave_guest_vlan`).
- **The Wi-Fi restarts once**, each time the address moves: netifd puts a WLAN into
  `lan` while `lan` still has its old bridge, which then stays without a port. Seen on
  24.10.8 each time. So the Wi-Fi goes down before the network reload, also in a rollback
  (`WIFI_OUT` in [apply.rs](../crates/openwrt/src/apply.rs)).

**Left off**, with a note in the plan and the other settings applied:

- With `mesh_uplink` or `mesh_downlink`. The watchers ask for the gateway on
  the ports of `br-lan`, and a station in `lan` would close a loop on `br-oxmgmt`. The
  watchers stay quiet while this bridge is there. Switching mesh on brings
  the address back to the LAN.
- On a router with a `swconfig` switch: It drops tags that it has no VLAN for, and the
  daemon does not write its settings.
- When `br-lan` has `bridge-vlan` sections of the user's, or another section uses
  `br-lan`, `<port>.<vid>` or our names, or `lan` is not on `br-lan` or has no address.
- When the port is not known, or the VLAN or the fixed address is not usable.

The IP settings are for the chosen network. While the AP is not in it they are left alone.

**Safety:** The change goes through the [same steps](#how-a-change-is-applied) as any other:
backups on flash, the timer, the health check, recovery at boot. The health check wants a connection to
the controller that starts from an address of the new bridge. Another
interface of the AP proves nothing. The refusal in `network-refused.txt` holds the
VLAN too: Another VLAN, or the old network, is a new request. Until then the plan
keeps the present network (`keep_management`) and applies the rest.
A fixed address is refused as before when only the address changes. Together with a
move it is tried, as the address must be another one there.

**After Remove** the AP stays in its VLAN, as its other settings stay. Remove
Network Override first when the package is to go or the AP is to move to a network
without that VLAN. By hand: `uci set network.lan.device=br-lan`, delete
`network.uowlan`, `network.uowmgmt` and the options `ipv6` and `uow_ipv6` of
`br-lan`, set `network lan` for the WLANs with `uowlan`, commit and restart.

### Enterprise WLANs

With apply enabled, an upgrade can reload Wi-Fi and bring a previously
skipped Enterprise WLAN on air. Check the controller's assignments first.

The controller sends `aaa.N.wpa.key.1.mgmt=WPA-EAP` even for WPA3-only.
For CCMP the daemon sets `encryption=wpa2`, or `wpa3` when
`aaa.N.wpa3.support=enabled`, or `wpa3-mixed` when
`aaa.N.wpa3.transition` is also enabled. WPA3-only needs mandatory PMF.
The daemon checks hostapd and the active netifd script, and looks for
CCMP and (with PMF) CMAC in `iw phy` on the radio serving the WLAN.
Stock `iw` can omit the cipher list. In that case the cipher check is
skipped. Install `iw-full` to get the list. If the AP snapshot or hostapd probe fails,
planning continues for other WLANs. Existing Enterprise WLANs keep their
settings and VLAN mappings. Their schedule and minimum data rate still
count. New ones stay off. The daemon reads the capabilities again after
30 seconds, then at growing intervals of up to 5 minutes, and plans again
once a read succeeds and shows a radio. It logs the cause when it starts waiting and one
line when it is done. With PMF, an omitted management cipher means
AES-128-CMAC, so a conflicting local override is cleared.

During a netifd restart the AP can answer with an empty radio list.
The daemon then skips the whole plan and retries at the same intervals.
This keeps existing WLANs, RADIUS settings, schedules and MAC lists in
place until the radios return. A radio reported as switched off counts
as present. Guest rules that are loaded stay as well, with their bindings and
logins, and no guest is disconnected. New guest settings wait for the next plan.
The names in the rules stay until that plan has run, as a WLAN that the
controller has changed or removed is on the air until then. After a restart of
the daemon the rules that are there are neither replaced nor removed before the
plan, which runs as soon as a read shows the radios. The portal grants are not
refreshed in that time. They lapse after a few seconds, and the logins are kept.

After at least 90 seconds with no radios, a device with no wifi-device or wifi-iface
in UCI can still take its management address, time zone, NTP, syslog and SNMP
settings. After this apply the daemon checks that `ubus call system board`
answers, since the device may have no `network.wireless` object. The checks
of the controller and console and the rollback timer still apply. Neither
the wired apply nor its rollback requests a Wi-Fi restart. The daemon keeps
checking for radios and plans the WLANs when they appear.

`aaa.N.radius.auth.1` supplies the address, port and shared secret of
one authentication server. `aaa.N.radius.acct.1` optionally supplies
one accounting server. Use IP addresses and explicit ports. Secrets with
control characters, surrounding whitespace, single quotes or backslashes
leave the WLAN off. Protect UCI backups as for PPSK. OpenWrt 25.12.7 can
write the accounting settings twice for one UCI entry. Check delivery
at the server.

Only EAP key management selects Enterprise. RADIUS MAC authentication
on an open or Personal WLAN does not. It is not built: A Personal WLAN stays
on with a note in the log, an open one stays off. So does a WLAN with RADIUS
over TLS, and one with `wpa=2` and a RADIUS authentication server but no key
management. The `uow_radius` option on each
wifi-iface lists the names of RADIUS options written by the daemon.
Only those options are removed when the WLAN goes away or changes
security. Unmarked settings, including those from earlier test builds,
are treated as local. A conflicting local value leaves the WLAN off.

With `aaa.N.dynamic_vlan=1` a client without a VLAN assignment uses the
native network. With `2` the server must assign a VLAN. Both need an
untagged WLAN and AP/VLAN support on that radio. Each tagged VLAN already
planned for a WLAN or PPSK gets a `wifi-vlan` section on the Enterprise
BSS. Only bridges with an uplink in the plan count. With no such VLANs
the WLAN stays off. Check DHCP and isolation
on each network, including what happens with an unmapped VLAN ID.

The WLAN stays off for guest policies, Suite B 192, an integrated EAP
server or local long-form RADIUS options that override the UCI aliases.
Fast transition stays off for Enterprise WLANs.

### Not built

- Separate `<port>.<vid>` devices on multiple cable ports for one WLAN.
  Tagged downlinks use [bridge VLAN filtering](#in-wall-ethernet-ports).
- VLANs known only to the RADIUS server (see [Enterprise WLANs](#enterprise-wlans)).
- Configuring individual `swconfig` jacks or a legacy LAN defined by
  `network.lan.ifname='br-lan'`. The daemon can still report switch ports.
- Port settings from controllers that omit the `switch.vlan.*` and
  `switch.port.*` keys in `system_cfg`.

## Guest WLANs and the guest portal

Code: `crates/translate/src/guest.rs`, `crates/openwrt/src/guest.rs`,
`crates/openwrt/src/guest_arp.rs`, `crates/openwrt/src/guestifs.rs`,
`crates/openwrt/src/guestkick.rs`, `crates/openwrt/src/guest_vlan.rs`,
`crates/device/src/portal.rs`,
`crates/oxidair/src/guest.rs`, `crates/oxidair/src/guest_binding.rs`, `crates/oxidair/src/portal.rs`.

### Isolation

For a WLAN with "guest network" on, system_cfg marks its VAPs
(`aaa.N.is_guest=true`) and sends what a UAP runs: About 46 `ebtables.N.cmd`
lines (GUESTIN / GUESTOUT chains: EAPOL, ARP and DHCP allowed; DNS
redirected to the AP; `guest_pre_allow` allowed; IPv6, broadcast and
`guest_restricted` dropped; unauthorized guests' web traffic redirected),
a few `iptables.N.cmd` lines, `ipset` (`guest_restricted` = 224.0.0.0/4 and
the private ranges, `guest_pre_allow`, `guest_authorized_mac`) and
`redirector` (the portal URL).

The `unifi_guest` nftables bridge table filters guest interfaces. It
requires bridge filtering and connection tracking. DHCP passes, EAPOL only to
the AP itself.
On `br-lan` the AP forwards DNS through a separate dnsmasq on port 5300.
Pre-allowed ranges pass. IPv6 and restricted destinations are dropped. In
both lists, ranges inside other ranges and duplicates are left out before the
rules are written, as nft refuses overlapping ranges. Nothing goes to more
than one host at once but DHCP and ARP: Frames to a group of MAC addresses are
dropped, and packets to 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 and
224.0.0.0/3, which no router takes. What is for the AP has a chain of its own,
`guest_ap`: DNS, DHCP, the portal and its callback, whatever address of the AP
a guest uses. What the AP only passes on as a router, because its own DHCP
server names it as one, goes by the same rules as the way past it, and not to other guests. The table
`inet unifi_guest_port` tells the two apart by a mark. It also drops IP packets
in frames to 01:80:c2:00:00:00 to 0f, where none belong. The bridge allows
established or related IPv4 return traffic and drops unsolicited IPv4. These
rules are runtime only and disappear with the last guest WLAN.

Prefer a routed guest VLAN. On the shared `br-lan` bridge the AP needs
a learned port and neighbor entry for the default gateway of `br-lan`, and
an address in its subnet. It pings the gateway before it reads them. If the
bridge still does not know the port it flushes the neighbor entry and pings
again, so the gateway has to answer an ARP request. A gateway that drops
pings is found too. Until all is known the guests on this bridge stay cut
off, DHCP included. The log says so once per configuration. The daemon
looks again after 30 seconds and doubles the wait up to 10 minutes. It
only loads the rules again when the gateway is there, so guests on other
bridges are not interrupted meanwhile. An AP whose default route does not
go through `br-lan` or `br-lan.1` never opens the shared bridge. A guest
interface is never taken as the gateway's port.

The gateway's port is the station while the AP uplinks over Wi-Fi
([Mesh](#mesh-wireless-uplink)). When the station appears in or goes from
`network.wireless status`, the daemon looks for the gateway after 2, 4, 8, ...
seconds and puts the new port into the set `gateway_port`. Until then guests on
`br-lan` cannot ask for the gateway's MAC address.

Guest frames other than IPv4, ARP and EAPOL are dropped on arrival. That
includes frames with a VLAN tag, VLAN 0 as well. A bridge that filters VLANs
would remove the tag after the source checks had missed the packet. The
802.2 update frame that the Wi-Fi driver sends for a new station is dropped
too, so the bridge learns the port of a guest that roamed here from its
first IPv4, ARP or EAPOL frame.

Any host in the subnet of `br-lan` that is not a guest interface of this AP
may serve DHCP: The gateway, a relay, another server or the AP itself. There
is no DHCP snooping for the LAN side: A wired host or a client of an
ordinary WLAN can act as DHCP server for the guests, as it can for every
other client of the LAN. Replies only pass to a guest that sent the matching
request within the last minute. Replies from outside the subnet are dropped,
and so are guests' requests to servers there: A guest could otherwise ask a
server of its own on the internet for any address. No reply can give a guest
the address of the gateway, the AP, a DNS server, the portal host or a DHCP
server. A reply without an address (DHCPINFORM) binds nothing.

Behind a DHCP relay a client sends its first renewal straight to the server.
If that server is outside the subnet the request is dropped. The client then
asks by broadcast late in its lease (after 7/8 of it by default), the relay
answers and the binding is renewed. With a lease of more than about 4.5 days
the binding ends before that, and the guest is cut off until then.
The AP drops DHCP server replies that a guest sends, so its guests cannot
serve DHCP to the guests of another AP either. A client request and
matching ACK establish the MAC and IPv4 pair. The ACK must start its
options with the DHCP message type.

A binding ends after 24 hours in which nothing renewed it. An IPv4 packet with
the bound MAC and address starts the 24 hours again, unless it is a DHCP
request: There the server's ACK does. ARP alone does not. At the latest a
binding ends 4 days after the last matching ACK, whatever the guest sends.
Only an ACK starts the 4 days again. The rules keep two sets for this,
`guest_leases` (24 hours) and `guest_lease_caps` (4 days), and a binding
counts only while it is in both.

The server's lease time plays no part, as the rules cannot read it reliably.
An active binding can outlive the original lease: A guest that keeps sending
can keep an address after its lease has ended, up to 4 days after the last
ACK, even if the server has given the address to another client by then. It
can never use an address that no server gave it.

A release does not end a binding either. A guest can take an address, release
it and keep the binding for up to 4 days by sending from it. Meanwhile it can
answer ARP requests for that address from the gateway, the AP and the servers
named below, so their traffic for a later holder of the address can reach the
guest instead. The later holder can be an ordinary LAN client, as the guests
share the address pool with the LAN. With the earlier fixed limit this window
was 24 hours.

The other way round, a guest that is silent for 24 hours, or that gets no ACK
for 4 days, loses access until its next DHCP exchange, even if its lease still
runs. A client that renews at half the lease meets the second limit with
leases of more than 8 days.

Each set holds 4096 bindings. A guest can fill them: It can collect many
addresses with one MAC address by request and release, or keep changing its
MAC address. New guests then get a lease but no access until entries expire.
Entries in the cap set stay for 4 days, also after that guest has left.
Existing bindings still renew. A restart of the AP clears both sets, as do
the changes below.

A DHCP server that has answered a guest stays known for 4 days after its last
ACK, as long as the binding can last. The guest needs its MAC address to renew.

A sync retains bindings when only the restricted ranges, the pre-allowed
ranges, the names of the guest interfaces or the gateway's port changed. No rule
that learns or checks a binding reads these ranges or the port. Any other change of the rules clears the
bindings, their caps, the learned servers and the VLAN hosts: The gateway's
address or MAC address, the subnet, the AP's addresses, the VLAN
bridges, the portal, or the rules of another version. The list of DNS servers
and the portal host count too, as no guest may hold the address of a server.
They are also cleared when a guest interface was there without rules: Its
guests could have put something in them.

A client that stays associated keeps using its lease and would have no access
until it renews it. After the sets were cleared, or the first rules loaded,
the daemon disconnects the stations of the guest WLANs on `br-lan` once
(`del_client`, reason 3, no ban), so that they rejoin and ask for a lease.
It checks the SSID in hostapd first, so an ordinary WLAN that has the name of a
guest interface is left alone. When this happens:

- Not from the moment the rules are loaded before an apply until the apply is
  confirmed, rolled back or given up. With some drivers the stations stay
  associated while the Wi-Fi reloads and an interface is renamed. A guest that
  rejoins before the rename can get its lease where no rule sees it. The guests
  are without access until then: The check of an apply that reloads the
  Wi-Fi takes at least 20 seconds, with a radar check up to a few minutes.
- When netifd has reported the same guest interfaces, as UCI has them, for 5
  seconds. When it never does, 30 seconds after the reload or the last
  change of the names.
- While the gateway is not known the daemon waits, as there is no DHCP either.
- For 2 minutes from the clearing, or from the end of the apply around it, a
  guest WLAN waits for its interface name, and for hostapd to serve it under
  that name with its SSID. Then it is given up. When it is off or gone it is
  given up at once.

Clearings before the disconnect count as one. A disconnect that fails is not
tried again. Where the reload drops the stations anyway they can be
disconnected once more, although they have a new lease by then. A restart of
the daemon between the clearing and the disconnect loses it: The guests then
have no access until they renew their lease or reconnect.

The log says how many guests were disconnected, with what failed, or
`nobody was disconnected` and why: No stations, not served by hostapd, another
SSID, no interface name in time, off or gone, or on a VLAN bridge. It also has
a line for each change of the interface names in the rules.

A guest on `br-lan` that is associated while the AP has no neighbour entry for it
keeps its login and has no access until the entry is back with the same address.
The kernel drops the entries when the AP loses its own address for a moment, as
when it changes from the cable to a [wireless uplink](#mesh-wireless-uplink).

The daemon forgets the portal login of a disconnected guest. On hardware the
controller sent it again when the guest rejoined: The AP reports the guest in
`sta_table` with `authorized` false, and `authorize-guest` brings the login
back. If a controller does not send it, the guest logs in again.

While the AP knows the gateway's MAC address, guest frames from that address
are dropped, so an ordinary frame cannot move the gateway to a guest port in
the bridge's table. A table that closes the guest network because the AP's
settings could not be read has no such rule.

Known limits:

- The bridge learns from a frame to `01:80:c2:00:00:0e` (LLDP) before any
  rule sees it. With such frames a guest that uses the gateway's MAC address
  can still move the gateway to its own port (seen on kernel 6.12, the other
  `01:80:c2:00:00:0x` addresses were stopped). If the rules are loaded at such
  a moment the guests on `br-lan` are cut off until the gateway is found
  again, which can be up to 10 minutes after the frames stop, and are then
  disconnected once.
- With a lease of more than 8 days a client that renews at half time loses
  access 4 days after its last ACK until it renews. The daemon does not
  disconnect it then.

An AP reboot or roaming to this AP requires a new DHCP exchange. Bindings are
local to each AP, and many clients do not repeat DHCP when they roam within
one SSID. Such a guest has no access on the new AP until it does. Static IPv4
guests on this bridge cannot use this path.

Shared-LAN guest ARP is limited to the AP, the gateway, the LAN's DNS
servers as the AP knows them, the portal host and the DHCP servers that
have answered a guest. A guest needs the MAC address of a DNS server on its
own subnet before it can send the query that the AP intercepts. What guests
may send to these hosts does not change. Other pre-allowed hosts on the
same subnet cannot be resolved. The bridge tracks requests for ten seconds
and only passes corresponding replies. Tagged guest networks on separate
`br-uow` bridges use their own DHCP and gateway infrastructure. Apply
inter-network access rules at their router.

The AP intercepts DNS and web traffic on a `br-uow` bridge only with the portal
on and before the login ([Portal on a VLAN](#portal-on-a-vlan)). Otherwise
guests on a VLAN ask their network's own DNS server. Public
servers are reachable anyway, with the portal on after the login. A server with
a private address is in the restricted ranges, so port 53 (UDP and TCP) is
opened to hosts that the AP sees in the guests' own network: The bridge notes
the MAC and IPv4 address of each host whose ARP reaches a guest port from
outside the guest ports, for an hour after the last ARP or DNS packet, and both
must match. While the host's address is in the restricted ranges all its other
ports stay closed, the router's own pages included. A private DNS server in
another network is reachable only if the AP uses it too or the controller's
pre-authorization list names it. On a network whose router answers ARP for
other networks (proxy ARP) port 53 opens to those as well.

A guest of another AP arrives on the uplink and does not count as a guest
here. If it takes the router's MAC address and sends an ARP request with a
private sender address, it opens port 53 of that address behind the router
to the guests of this AP, until an hour after the last use. The router must
block what guests may not reach.

When the bindings are cleared the learned hosts are too. DNS to a private server
on the guest VLAN then fails until the router's next ARP. In a test it came
back by itself after about 30 seconds.

`br-lan` may have several subnets. The rules use the AP's address in the
gateway's subnet, as the kernel asks for a guest's MAC address from there.
The DNS forwarder listens on the first address, where nft `redirect` sends
the queries.

### When the rules are loaded

The rules name interfaces, and a rule can be loaded before its interface
exists. OpenWrt (23.05 and later) numbers a radio's AP interfaces in the
order of their UCI sections and skips the disabled ones (`phy0-ap0`,
`phy0-ap1`), so the names after an apply can be worked out from the plan.

- Before an apply: For the guest interfaces there are and for the names the
  guest WLANs get. When the present names of a radio are not as worked out,
  all its names count that no ordinary WLAN holds. The rules of a VLAN
  bridge that the apply creates come with the sync after it. Until then its
  guests are cut off.
- At the start of the AP: The daemon comes last, and its first reading takes a
  while. So it keeps rules that cut the guest interfaces off in
  `/etc/oxidair/guest-boot.nft` (root only), and
  `/etc/init.d/oxidair-early` (START=19) loads them before the network
  and the Wi-Fi start. With the portal on they also protect the AP on the
  guest VLANs. The daemon replaces them with its first load. It writes
  the file when the names have settled and only when it changes, and removes
  it with the last guest WLAN. After a failure (a full flash) it tries again
  an hour later. The script leaves the guests alone when nobody would let them
  in: The service is not enabled, `apply` is 0, or there is no daemon or no
  settings of a controller (`system_cfg.txt`). A daemon that cannot start, for
  example without a route to the controller, leaves them cut off. An ordinary
  WLAN that has a name in the file since is cut off until the first load.
- While the Wi-Fi restarts: The daemon reads the names from netifd every
  second. The SSID and the radio decide which are guests', also for an
  interface whose section is gone from UCI. It adds a new name of a guest
  WLAN at once. It takes a name out only when netifd has every WLAN that is
  on in UCI under the expected name and SSID and no other, as netifd reports
  old names for a while, and has the same guest interfaces for 5 seconds, as
  the kernel can rename an interface later than netifd reports it. After 30
  seconds it no longer waits for that. The rules still cover the next
  name and any old name that the kernel still has while netifd has no
  settled interface for it. The change is one transaction on the set
  `guest_ifs`. Before a rollback the names from before it are added again.
- An ordinary WLAN whose name a guest WLAN takes over has guest rules from
  before the apply on. When it stays on under another name, that lasts until
  about 5 to 8 seconds after netifd has the new names. This is the price for never leaving a guest without rules under its
  old name. The same goes for a change by a schedule or by hand. When
  the apply switches it off, it lasts until the interface is gone. With
  a netifd that took up to 55 seconds for this, a simulation saw 53 seconds.
- On the AP with `apply` on, the daemon listens for nftables changes while
  it has guest, VLAN or mesh rules to look after. When a table goes away,
  it checks whether the same transaction put it back. If the guest table
  is gone, it cuts the guest interfaces off as at boot, then the main loop
  loads the full rules. The regular checks continue even when the kernel
  cannot send notifications.
- Replacing all the firewall rules from outside the daemon still leaves a
  gap. In two runs on the OpenWrt 25.12.7 emulator, a phone making repeated
  TCP connections on a guest VLAN measured 0.15 and 0.20 seconds from the
  start of the first successful connection to the end of the last, against
  13 and 18 seconds with the regular checks alone. These times vary with
  load. A firewall restart on that version left the guest tables in place.
- Every 10 seconds in the main loop the daemon checks for the guest table.
  It also checks interface names every 10 seconds, and every 2 seconds while names are kept or
  guests are to be disconnected, and for up to 5 minutes while netifd lags
  behind UCI (for good with a section on a radio that does
  not exist, then every 10 seconds again): The names are read again, for a WLAN schedule
  or a Wi-Fi restart by hand. On a radio with a schedule the plan gives
  guest WLANs their own interface names (`option ifname`, `wlan-uow0` and
  so on). An existing name stays. A guest WLAN that is off by its schedule
  keeps its name under the rules.
- When the guest interface list cannot be read before an apply, the plan
  waits for the next radio reading, including its schedules.
- When neither the rules nor the cut-off can be loaded before an apply: The
  sections of the guest WLANs that would get a name without rules are
  switched off (`disabled=1`), and their schedules are left out. A guest WLAN
  on the air whose name the apply changes is switched off too, for 30 seconds
  or more, as it would come back without rules. The log says once
  `GUEST: [...] stay off`. The daemon tries the rules every 30 seconds
  without touching the Wi-Fi, and switches the WLANs on when they load. When
  that apply fails it is tried again every 6 minutes. To get out of this,
  repair what the `GUEST FAILED` line names (see what `nft` says on the AP),
  or switch the guest WLAN off in the controller.
- An ordinary WLAN can have guest rules for longer: While nft fails and it
  has a guest WLAN's old name (a simulation saw 351 seconds). When the rules
  of the last guest WLAN could not be deleted, until the next change. When the
  controller takes a guest WLAN away and someone switches its section on by
  hand within 6 minutes, as long as it is on. When the controller has the same
  SSID on one radio for a guest and an ordinary WLAN and both are on, always.
- After a failure: Tried again with the next reading while an apply waits for
  the Wi-Fi, and otherwise every 30 seconds. When the AP cannot be read,
  loaded rules of the same settings stay in force. After a rollback and
  restart, if the held settings have no guests, the daemon keeps the
  previous rules when they still cover all known guest interfaces.
  Otherwise it tries to cut off the guest interfaces it knows.

### What a guest can reach, by the state of the daemon

For guest WLANs whose rules fit the interface names. The list of what is not
closed is in rule 6 of the [security model](#security-model). "Basic" stands for:
DHCP, DNS, the portal's TCP ports, pre-allowed destinations, and plain HTTP is
sent to the login page. "Full" is IPv4 without the restricted ranges, without
other guests of this AP, without the AP itself and without IPv6. A guest WLAN
without a portal has no login. For a guest on a VLAN the page is refused in the
first seconds of a daemon, before its redirector listens. Which frames pass is
in the [table below](#what-a-guest-can-send).

| State of the daemon | Before the login | After the login | Without a portal |
|---|---|---|---|
| AP starts, rules not loaded yet | Nothing, no DHCP either (`guest-boot.nft`) | The same. The association of the login is gone with the restart | Nothing |
| Daemon starts while the AP runs (restart, update) | Basic by the rules in the kernel. A login is refused until the first load | Ends within 6 s. Back after the first load when the association is the same | Full, not interrupted |
| Runs | Basic | Full, renewed every 2 s for 6 s at most | Full |
| Applies settings | Basic by the new rules, loaded before the apply. A login gets "busy" (503) after 5 s | Ends within 6 s and is back after the check, 20 s to a few minutes | Full by the new rules, gone while the radio restarts |
| Rolls back | As before, by the rules of both settings: The names of both, pre-allowed only what both allow | As above | As above |
| Settings refused, waits for new ones | Basic by the last confirmed settings. Logins work | Full | Full |
| AP rolls back by its timer, the daemon is dead | Basic under the names that the rules have. A guest WLAN that gets another name by it has no rules until the daemon is back | As before the login | Full under those names |
| Crashed (`procd` starts it again after 10 s) | Basic, but a login is refused and a guest on a VLAN is not sent to the login page | Ends within 6 s, back as after a restart | Full |
| Service stopped | As crashed, until it starts | Ends within 6 s | Full |
| **Service disabled or `apply` off, then the AP restarts** | **No rules: An ordinary client of its network** | The same | The same |
| Removed in the controller | Basic by the last settings. The callback is closed, its token is changed, so nobody can log in | Ends at once | Full |
| Controller does not answer | Basic. The login page is the controller's and does not open | Full until the login expires | Full |
| Package removed, also after a restart of the AP | Nothing: `remove.sh` has switched the guest WLANs off | The same | The same |
| OpenWrt updated, package not installed again yet | Nothing: `oxidair-guests` switches the guest WLANs off before the network starts | The same | The same |
| Rules cannot be loaded | Nothing (cut off). When that fails as well: The rules from before, and a new guest WLAN is kept off | The same | The same |
| Tables deleted by somebody else | No rules for a fraction of a second, then nothing until the daemon has loaded them | The same | The same |
| Gateway of `br-lan` not known | Nothing on `br-lan`, no DHCP either. VLANs are not concerned | The same | The same |
| AP has no address on the guest VLAN | Nothing on that VLAN | The same | Not concerned |
| No `kmod-nft-bridge` | No rules, the log says `GUEST FAILED` | The same | The same |

One line is open on purpose: The daemon is the one that lets guests in, so the
early script cuts them off only when a daemon will start
([`guests_off`](../packaging/files/etc/init.d/oxidair-early)). Switch the
guest WLANs off in the controller and wait until the AP has done it before you
disable the service. Removing the package switches them off by itself
([remove.sh](../packaging/files/usr/lib/oxidair/remove.sh)), and so does the
first start after an OpenWrt update, which deletes the package
([how](packaging.md#an-openwrt-update)).

### What a guest can send

Measured with [`guest_reach_packets()`](../crates/openwrt/src/guest_reach_net_tests.rs),
which sends one frame of each kind and looks who hears it. "Access" is a guest
with a login, or on a guest WLAN without a portal.

| A guest sends | On `br-lan` | On a guest VLAN |
|---|---|---|
| DHCP request | To all, and to the hosts of the subnet | To all. Before the login otherwise only to hosts that the AP has heard of there |
| ARP | To the gateway, the AP and known servers, with the address of its lease | To all: It is the guests' own network |
| DNS | To the AP's forwarder | To the server of that network. Before the login the AP answers for any other one |
| HTTP before the login | To the login page | The same |
| The portal's ports, pre-allowed addresses | Yes | Yes |
| IPv4 to a single host, before the login | No | No |
| The same with access | If the controller does not restrict the address | The same, other hosts of that VLAN included |
| The same with the IPv4 address of somebody else | No | No with the portal. Without one the AP does not know the address |
| IPv4 to all or to a group, by the MAC or the IP address | No | No |
| IPv6 of any kind, neighbour discovery included | No | No |
| EAPOL | Only to the AP | Only to the AP |
| LLDP, spanning tree, any other type, any VLAN tag | No | No |
| Fragments | As the rule for the whole packet. Without a login none | The same |
| To the AP on any of its addresses | DNS, DHCP, login page, callback | The same, without DHCP |
| To another guest of this AP | No | No |

A home network with public addresses is not in the controller's default list of
restricted ranges. Add it there, as with a UniFi AP.

### Portal

The controller sends one portal setting for all guest WLANs of the AP. It
counts for guests on `br-lan` and for those on a VLAN, where the AP needs an
address of its own: See [Portal on a VLAN](#portal-on-a-vlan).

With the site's guest portal on, unauthorized guests may only reach DHCP,
DNS, pre-allowed destinations, the TCP destination of `redirector.url`
(default 80 for HTTP and 443 for HTTPS) and individual TCP destinations
from the controller's GUESTIN accept rules. Without those rules the standard
UniFi URL on 8880 or 8843 gets 8880, 8843, 8881 and 8444. Other HTTP traffic
is redirected to a small redirector on the AP that sends them to
`redirector.url?id=<mac>&ap=<ap mac>&t=<unix>&url=<orig>&ssid=<ssid>`.

With `portal_use_hostname` the URL keeps its DNS name. The daemon on the AP
looks up the exact name before loading the rules and every 30 seconds while
idle. It waits up to two seconds and uses only unicast IPv4 answers. The
guests use the DNS paths described above and need the same answers as the AP.
For a private portal address, check the name with `nslookup` on the AP as
well as on a guest. OpenWrt's dnsmasq can discard private addresses from
upstream DNS. A matching entry in the AP's `/etc/hosts` lets the AP resolve
a fixed address without turning off DNS rebind protection. Guests still
need the record on their own DNS server.
No answer removes the portal exceptions. A changed set of portal addresses
replaces the rules and can make guests renew DHCP on the shared LAN. A
daemon running remotely cannot resolve the name on behalf of the AP.

For social logins the same lookup also reads exact names from
`guest_pre_allow` and from `dnsmasq.N.ipset.M.domain.K` for the allow set
(`name.1`). Only TCP ports 80 and 443 to the returned addresses pass. This
includes other sites on a shared address. Wildcards and subdomains are not
expanded. All lookups share the two-second budget, with the portal first.
Updating web addresses outside the shared LAN leaves DHCP bindings in place.
On the shared subnet they also count as servers for ARP and DHCP.

After a successful portal login the controller does **not** send
`authorize-guest` (that command is only for re-authorization and expiry;
`devmgr.taPwkNVbOeTvvcxIise`). It redirects the browser to
`http://<host>:8882/redirect?ec=<cookie>`, where the host is the console's
address, not the AP's. So the AP intercepts guests' TCP 8882 whatever the
destination and answers it on its own `:8882` (`-portal-listen`).

The listener runs only for an adopted AP applying portal policy on an active
guest interface. The AP marks intercepted IPv4 callbacks with `0x10000001`.
A Linux socket filter checks that mark before accepting a connection.
Direct connections and ordinary HTTP redirect traffic cannot occupy callback
slots. If the filter cannot attach the listener stays closed. A remote
daemon cannot receive these marks from a different host. Run the listener
on the AP and reserve the mark for this path.

The listener allows 16 concurrent connections in total,
two per source IP and eight opens per source per one-second window. A device
with several addresses gets four connections and 16 opens per second for all of
them. Its MAC comes from the frame that opened the connection (`TCP_SAVE_SYN`).
Connections without a known MAC have the limit per address, and eight
connections for all of them together. The listener
tracks up to 64 addresses and 64 devices and evicts the oldest idle record when
full. Clients behind one NAT share a quota, and so do the guests behind one
repeater. The redirector for guests on a VLAN has the same limits and slots of
its own, so it takes none from the callback. The listener disables keep-alive,
sets read and write deadlines, and accepts GET requests with a request target
up to 8 KiB and cookie up to 4096 bytes. The inform loop processes up to four
queued requests, skips repeated grants, and limits new grants to five per
second and 512 active portal clients. If the queue is full or a long apply
keeps the inform loop busy for five seconds, the portal returns HTTP 503
with `Retry-After: 5`. Expired requests still in the queue are discarded.
A listener bind failure schedules a retry on a successful inform at least
30 seconds later. Remote reboot recovery honors log-only mode and leaves
the listener closed in that mode. A grant already active in the firewall
remains valid in memory if saving it fails. It may be lost on restart.

The cookie: The guest context as JSON plus `\n` (`mac`, `ap`, `url`, `ssid`,
`t`, `expire` in Unix seconds, `kicks`, ...), AES-128-CBC with PKCS#5
padding, key = IV = the hex-decoded **`guest_token`**, base64url without
padding. The AP makes up the token (32 upper-case hex digits, kept in its
state as a secret) and reports it with `guest_kicks` after adoption. The
controller copies both to the device record. Without the token the login
can never reach the AP.

The AP decrypts the cookie, checks `ap` is its own MAC and that it has not
expired, installs the grant and redirects to `url`. The timeout uses whole seconds rounded down. The daemon declines
a grant with less than one second left and ignores expired controller
deadlines even when the same command includes a duration. When the
controller sends no duration (an `authorize-guest` without an end time and
without `minutes`), the grant lasts eight hours on the AP unless the
controller revokes it. A short grant can therefore outlast its time if the
controller goes offline before it revokes the grant.

CBC does not show that a cookie was altered, so:

- The text must be one JSON object, no top-level key twice, with `mac` and
  `ap` as one MAC each and `expire` as a whole number or a text of digits
  only.
- The text must be valid UTF-8. A real login with a non-ASCII SSID was
  tested on a Linksys MX8500 with an iPhone.
- When `/proc/net/arp` has a MAC for the sender's address on the interface
  that the sender is connected to, the cookie must name it. Without an entry
  the check of the association below decides. On a guest VLAN any host can
  write into that table with an ARP packet. There the MAC of the frame that
  opened the connection counts (`TCP_SAVE_SYN`, kernel 5.10).
- Every refused cookie gets a 302 back to the configured login page.
  Only the client and AP MACs and time are added when the client is known.
  The reason is only in the AP's
  log, at most 5 lines at once and then one a minute. HTTP 503 means that the
  cookie was valid and no grant was made, for example without a matching
  association. It does not count as refused.
- A guest has 5 refused requests in 15 minutes, then the AP redirects it without
  reading the cookie until the 15 minutes are over, also with a valid cookie. What counts is the
  MAC in `/proc/net/arp`, so a new address gives no new tries. Without an
  entry the address counts. Guests behind one repeater or NAT share the
  tries. The last refused cookie again (a page loaded again) does not count.
  For that the daemon keeps 16 bytes of its SHA-256 in memory.
- Over all guests, first tries are limited to 300 at once and one per 3 s,
  further tries to 20 at once and one per 10 s. A valid cookie takes nothing
  from either.
  - The first tries run out with more than 300 new clients that send wrong
    cookies, then more than one every 3 s. New guests are refused while that
    lasts. One device can do it by changing its MAC, slowly, as each MAC
    needs a DHCP lease.
  - Each client has 4 further tries, so 5 hostile clients can use them up for
    a moment and about 23 can keep them used up. A guest with an earlier
    refusal can then be redirected on a valid cookie until the budget refills.
    New guests are not affected.
- The counts outlive a restart of the listener, not of the
  daemon.

A new grant requires an authorized hostapd association on a guest
interface and the association start time
reported by `iw` in AP boot time. Only neighbors on the bridge of that
interface count: A client that was on another network before still has an
entry there. The callback source must match the
neighbor IP. With two addresses for one station on `br-lan`, a new login
uses the connection's address only when the saved SYN identifies the station.
A renewal retains the address of the login. The firewall matches the
interface, MAC and IPv4 together.
The daemon records the boot ID and association start time with the grant.
Restarting the daemon retains access only for an unchanged association.
A reconnect, roam or missing neighbor can require a fresh login. Guests of
an interface that hostapd does not serve at the moment keep their login
without access. After a failed read of the associations or a failed
firewall update the daemon keeps the logins and renews the entries when it
works again. If that happens while a guest is being removed, all guests
lose access until then.

The inform loop rechecks active grants every two seconds while idle
and before collecting an AP report. While waiting for the local collection
command it also serves login requests and rechecks grants every two seconds.
Each firewall entry expires within six seconds without renewal. A long
apply can interrupt access. A change between checks can leave a short
interval of access until the next check or timeout. These checks cannot
authenticate an individual device on an open or shared-password WLAN.
Use individual credentials such as 802.1X where that guarantee matters.

On a VLAN the neighbor table does not count for a login. The kernel forgets a
guest that the AP has no traffic with, and any host there can forge an entry. A
new login takes the address of its connection, and a refresh keeps it while the
association is the same. A guest with a new address logs in again. Only when the
controller lets in a guest without a login on this AP, a clear neighbor entry is
needed.

When a login ends by expiry or `unauthorize-guest`, the daemon disconnects
the station so the phone can discover the portal on rejoining. Renewing a
login leaves the station connected.

On `unauthorize-guest` the daemon removes the grant and rotates the AP's
portal token. It discards the old listener queue. Outstanding redirects
on this AP expire, including logins in progress. Other active grants
remain valid. New logins can resume once the controller sees the new token.

### When the controller stops answering

Network 10.6.111 reads `config.selfrun_guest_mode` (default `pass`) and
sends `selfrun_guest_mode=pass` or `selfrun_guest_mode=off` in `mgmt_cfg`.
The AP stores it as `mgmt.selfrun_guest_mode`. Firmware 6.8.2 enters
SelfRun after at least three failed informs and at least 60 seconds
since the first counted failure. With the guest portal enabled,
`syswrapper.sh` brings the guest interfaces down for `off`. For any other
value it bypasses guest authorization. On leaving SelfRun it brings the
interfaces back up or restores the authorization check.

The daemon ignores this setting. If the controller stops answering, the
portal stays in force and existing logins still expire.

### Portal on a VLAN

Before removing the package or installing a version without portal VLAN
support, turn off the affected WLANs in UniFi and wait until they are off
on the AP. Keep them off and reboot the AP after the change. The reboot
clears the per-bridge DHCP client and DNS forwarder, the /32 address,
the routing rule at priority 990 and its routes, and the runtime nftables
tables. A service restart alone does not clear them.

On OpenWrt 25.12 apk uses the incoming package's upgrade scripts even
for a downgrade. The outgoing package has no removal step there. An
older version cannot coordinate the shutdown of this version's guest
interfaces and rules. Removing the rules on every daemon stop would
also remove protection during a restart. Use the same reboot procedure
with opkg.

Not run on real hardware yet. Tested with packets in containers with the
userland of OpenWrt 23.05.6, 24.10.8 and 25.12.7 ([`guest_vlan_packets()`](../crates/openwrt/src/guest_vlan_net_tests.rs)), and on
OpenWrt 25.12.7 in QEMU with simulated radios (`mac80211_hwsim`) and a stand-in
for the controller.

With the portal on, guests of a WLAN on a tagged network get what guests on
`br-lan` get: DHCP, DNS (their own network's server) and the controller's portal
ports before the login, and plain HTTP goes to the redirector on the AP. The
router has to let the guest VLAN reach the portal's TCP ports, including
8444 for the HTTPS redirect. Port 8882 never leaves the AP. A guest's DHCP
requests pass as broadcast
and to hosts of its own network: Port 67 of any other host would be a way out
before the login. Behind a DHCP relay a client renews late, by broadcast.

DNS goes to a server in the guests' own network. For any other one, such as a
public server that the VLAN's DHCP names, the AP answers before the login: With
port 53 closed there would be no login page, and an open one would be a way
out. A `dnsmasq` for the bridge asks the AP's own DNS servers, as for `br-lan`.
A UniFi AP does this for all DNS of its guests while the portal is on (firmware
6.8.2), here a guest with a login asks its server directly.

The redirector for a VLAN is in the daemon (port 8086), not in `uhttpd`. It
names the client's MAC to the controller, and the controller lets that MAC in.
On a VLAN any guest can write its own MAC for another one's address into the
AP's neighbor table. The daemon takes it from the frame that opened the
connection.

An nft `redirect` drops a packet that arrives on an interface without an IPv4
address, so the AP takes one on `br-uow<vid>`, from the VLAN's DHCP server. A
VLAN without one keeps its guests cut off.

**Why not `proto dhcp`.** UCI stays at `proto none`, and the daemon runs
busybox's `udhcpc` itself:

- With `proto dhcp` the address is there at boot before the daemon has loaded
  its rules, and also when the daemon does not start at all.
- netifd uses what the server sends before anybody can check it. With
  `defaultroute 0` and `peerdns 0` its script (`/lib/netifd/dhcp.script`) still
  sets the server's classless routes and passes its NTP servers on. On a guest
  VLAN any host can be that server.
- A switch between the two is a network change that takes part in apply and
  rollback.

What netifd does with an address that it has not set, the same on the three
releases: `network reload` leaves it, also when `br-lan` or the VLAN bridge gets
another port. `ifdown` and `ifup` of the interface and a restart of netifd make
the bridge again, without the address. It comes back only by the daemon.

**The order** ([`Client::guest_vlans`](../crates/openwrt/src/guest_vlan.rs), after each load of the guest rules and then every 10
seconds, or every 2 while a VLAN waits):

1. The protection: The tables `inet` and `bridge` `unifi_guest_vlan`. What
   arrives on the bridge is dropped, IPv4 and IPv6, for every address of the
   AP. Nothing is routed from or to the bridge. The AP sends nothing there but
   answers. It does not depend on OpenWrt's firewall. A packet of the portal
   passes by the mark that the guest rules set on frames from a guest interface
   of this AP. A host on the cable, such as a guest of another AP, cannot have
   it.
2. The DHCP client. It sets nothing. Its script writes the address and netmask
   to a file in `/var/run/oxidair/guest-vlan`, and removes the address
   when the lease ends. Routes, DNS servers and every other option are ignored.
3. The daemon checks the lease ([`lease_problem`](../crates/openwrt/src/guest_vlan.rs)). It takes no address in the
   AP's LAN or another network that the AP is in already, and not the address of
   its gateway, a DNS server, the controller or any other host that the
   controller's settings name.
4. The address, as a /32: With its netmask the kernel would also take the
   broadcast address of a network that the server has made up. What the AP
   sends from it uses a routing table of its own, by a rule for this source
   address. That table has the VLAN's network and nothing else. The AP's own
   routes and DNS servers stay as they are. Each VLAN has its table (990 to
   1021), so the server of one cannot disturb another with an overlapping
   network.
5. When all of this has been read back, the bridge goes into the set
   `guest_vlans` of the guest rules, and its guests are let in.

Guests who joined while their VLAN was closed, for example at the start of the
AP, got no address. They are disconnected once when it opens, so that they ask
again.

When a part is missing or does not fit, the bridge is taken out of the set
first. The script of the DHCP client does so itself when the lease ends, also
without a daemon. The rules name only the set, so a VLAN that waits changes
nothing for guests on `br-lan` or on another VLAN: Their bindings, logins and
rules stay.

After a crash of the daemon the protection stays, as it is in the kernel. The
lease is renewed, and logins lapse after a few seconds. After a restart of the AP
there is no address until the daemon has loaded the protection, and guests are
cut off from the start ([When the rules are loaded](#when-the-rules-are-loaded)).

With the portal off, or without a guest WLAN on a VLAN, the client, the address,
the routes and then the protection are removed. When the controller has both
again they come back.

OpenWrt's firewall, when it is on, refuses packets from an interface without a
zone. The daemon adds one rule for the marked packets to the chain `input` of
`fw4`, and adds it again after a reload of the firewall.

The log has a line for each change:
`GUEST: Guests on VLAN 77 can use the portal, the AP has the address ... there`
or `GUEST: Guests on VLAN 77 are cut off: ...` with the reason.

Known limits:

- The guest VLAN needs its own subnet and a DHCP server. The AP uses one address
  of it.
- A guest with an address outside the subnet of the AP's lease gets no portal.
- The daemon checks the protection every 10 seconds and also listens for
  the removal of its tables (see [When the rules are loaded](#when-the-rules-are-loaded)).
- When the controller extends a login of a guest whose address has changed, the
  login keeps the old address. The guest logs in again on the login page.
- With `net.bridge.bridge-nf-call-iptables=1` (`kmod-br-netfilter`, off in
  OpenWrt) the kernel sends bridged packets through the protection too: The
  guests on VLANs are cut off.
- Any host on the VLAN can keep the portal there from working: As a DHCP server,
  with forged ARP packets, or with many connections. It ends no login. The
  AP's neighbor table, which `br-lan` shares, is protected by limits: 10 ARP
  requests for the AP's address and 50 new portal connections a second.
- When the DHCP servers of two guest VLANs offer the AP the same address, the
  second VLAN stays cut off.
- On an open WLAN a device can take a new MAC address and with it new tries for
  the portal's cookie. On a VLAN it needs no DHCP lease for that.
- After a network change that makes the bridge again, guests who are logged in
  keep their login, but have no access until the AP has its address back.

## RF scan and 802.11k neighbour list

Code: `crates/openwrt/src/scan.rs`, `crates/openwrt/src/rrm.rs`, `crates/oxidair/src/scan.rs`.

### What the controller reads

From the decompiled controller (`UQKIrjV`, `DRUVu`, `gliBtHTTrWRd`):

- `radio_table[i].scan_table`: `bssid`, `essid`, `channel`, `bw`, `freq`,
  `center_freq`, `rssi` (signal + 95), `signal`, `security` (`open`, `wep`,
  `wpapsk`, `wpaeap`), `age` (seconds), `band`, `is_unifi`, `serialno`.
  Old rows are dropped. Non-UniFi rows younger than 30 s feed the rogue AP
  list (`stat/rogueap`). **A non-UniFi row whose ESSID is one of the site's
  WLANs raises a rogue-AP alarm**. `is_unifi` + `serialno` (device MAC)
  mark a sibling. So the daemon leaves out its own BSSIDs and site-SSID rows
  it cannot match to a LAN device. A BSSID belongs to a device when its
  second and third bytes are the device MAC's and of the last three bytes
  at most one differs, higher by 1-15. The first byte does not count
  (UAP-AC-Pro `48:a1:01:20:00:10` has `52:a1:01:21:00:10`, U7 Lite
  `70:e5:f6:30:00:10` has `76:e5:f6:30:00:11`). The LAN devices are the
  MACs in the ARP table and the br-lan FDB: The ARP table holds only the
  hosts the AP talks to itself, so it rarely has the other APs.
- `radio_table[i].spectrum_table`: `[{channel, width, center_freq,
  utilization, interference}]`, with `spectrum_table_time` = age in
  seconds. Served by `stat/spectrum-scan/<mac>`. Top-level
  `spectrum_scanning` is true while scanning.

### Scanning on OpenWrt

`iw dev X survey dump; iw dev X scan ap-force; iw dev X survey dump` per
radio, a few channels per step so clients get the radio back in between.
Utilization = busy / active per 20 MHz channel (the in-use channel's counters
are cumulative, so the difference is used); 40/80 MHz blocks when all their
channels were seen. Results are taken from each step's output (the kernel
drops BSS entries after about 30 s).

- `cmd scan` / `spectrum-scan` from the controller scan every radio.
- A background scan every 15 minutes runs only on radios with no clients and
  no mesh uplink: Going off-channel, even briefly, makes clients leave.
- A **spare radio** (a phy with no network interface) is used first: The
  daemon adds a listen-only interface `uowscan0` there, with no UCI change
  and no Wi-Fi reload, and the collector hides it from the controller.
  Every Wi-Fi reload of an apply deletes it first: The radio may be about
  to get an AP interface, and the daemon adds it again on a radio that is
  still free.
- An RF scan on a radio with clients disconnects them, as on a real UAP.

ath10k limits seen: A full-band scan from an AP-mode 5 GHz interface may only
find the own channel (hence the small steps). The 2.4 GHz radio reported
survey data only for channel 1 and the channel in use.

### 802.11k neighbour list

With a WLAN's 802.11k on (`aaa.N.11k.status=enabled` or `-force-11k`
sets `ieee80211k 1`), hostapd starts with its own BSS. The daemon updates
`rrm_nr_set` after a Wi-Fi reload, after a scan and every five minutes.
It keeps the interface's own entry first, then configured peers, this AP's
other radios on the same SSID and recent scan hints. Local entries use
`rrm_nr_get_own` when available. The fallback and configured entries use
the 20 MHz operating class, channel and HT/VHT PHY.

When enabling 802.11k on OpenWrt with shell Wi-Fi scripts, the daemon
restarts Wi-Fi. On 23.05.6 a reload after switching 802.11k off and
back on could leave hostapd without its own entry. Clients could still
join but requests for a neighbour report failed.

On upgrade, existing scans can now add remote BSSes to 802.11k reports and
802.11v candidate lists. This requires 802.11k or both BSS transition
and Roaming Assistant on the WLAN. To keep only local radios and configured peers,
set `option scan_neighbors '0'` in `/etc/config/oxidair` and restart
the service (`-no-scan-neighbors`). This option changes no Wi-Fi settings.

- A hint requires an infrastructure BSS with the same SSID, a valid channel
  and compatible authentication. Open must match open. For RSN the scan
  must show CCMP and the same PSK/SAE choices, or 802.1X for enterprise.
  Unknown authentication is skipped. A beacon cannot prove site membership
  or a shared key. The report leaves key scope and security bits clear.
  Scan results never set fast roaming policy, keys or access rights.
- From 2.4 GHz the daemon adds the two strongest observations per band
  (2.4 and 5 GHz). From 5 GHz it adds the three strongest on 5 GHz.
  Pins take priority and reserve their BSSID even without a frequency.
- No extra scan runs. A radio that sees only its own channel can miss the
  other AP altogether. With clients or a mesh uplink and no spare radio,
  a background scan can be skipped indefinitely. At the next successful
  list update observations at least one hour old expire, including the
  kernel's reported age. Restarting the daemon loses the observations.

For a fixed list or independently verified fast roaming limits, an
administrator can put a JSON array in `roaming_peers.json` in the private
state directory and restart the daemon. For example,

```json
[{"ssid":"example","bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK","SAE","FT/SAE"]}]
```

Use independently verified settings. Omit `freq` (primary MHz) for a peer
without a fixed channel, or omit `akms` to leave fast roaming unchanged.
Key types can have the names of `iw` (`PSK`, `FT/PSK`) or of hostapd
(`WPA-PSK`, `FT-PSK`). An entry without an SSID or with unusable `akms` is
skipped. An entry with a bad or missing BSSID or a bad frequency (6 GHz is
not supported) still limits fast roaming but is not listed as a neighbour.
The log says so for each, and the other entries count.
Without this file no peer limits apply.

### Roaming Assistant

The daemon checks authorized clients at the existing inform cadence. The
U7PG2 driver samples once per second. Five fresh readings on OpenWrt
usually take longer and the delay depends on the inform interval. The
threshold is in dBm or a positive RSSI above noise (subtract 95).
An absent threshold on an enabled VAP now means −75 dBm.

A reading needs new receive traffic or a last frame younger than the
elapsed time since the previous reading. An idle time of 15 seconds,
recovery or a missing signal resets the count. Changing BSS, replacing
an interface, a drop in receive counters, a restart of the connected
time or a missing station clears the association's history. A failed
collection cannot count a previous snapshot again.

A client advertising BSS transition (extended capabilities bit 19)
gets at most one request per minute. The daemon takes up to six other
APs on the same SSID from the neighbour list and skips the request
if none remain. In that case it waits five seconds before looking again
for that client. It sets the abridged and disassociation-imminent flags
but leaves out the timer. The client can decline and stay. The U7PG2
can cancel a pending disconnect on a refusal. OpenWrt's hostapd timer
can instead disconnect the client and clear its PMKSA entry. Minimum
RSSI remains a separate hard limit.

## 802.11r: Fast roaming with UniFi APs

With Fast Roaming on, a client moves between this AP and genuine UniFi APs
without a new login, in both directions. Code: `crates/ftrelay`,
[`Plan::plan_ft`](../crates/translate/src/translate.rs), `crates/oxidair/src/ft.rs`.

### Why it does not work by itself

To roam fast, the AP a client moves to needs a key (PMK-R1) from the AP of
the client's last full login (the R0KH). Both vendors run hostapd and fetch
that key with hostapd's RRB-OUI frames (EtherType 0x88b7, OUI 00:13:74,
subtype 0x0001), encrypted with a key all APs of the WLAN share. Three
things differ:

- **The frame.** UniFi's hostapd sends from the AP's Ethernet address, not
  from the BSSID, and carries both BSSIDs after the frame type. Each side
  drops the other's frames as too short:

  ```
  upstream: 00 13 74 00 01 | type | auth_len | auth TLVs | encrypted
  UniFi:    00 13 74 00 01 | type | src BSSID | dst BSSID | auth_len | auth TLVs | encrypted
  ```

- **The mobility domain.** UniFi firmware uses the first two bytes of
  SHA-1("salt" + the SSID padded with zeros to 32 bytes). OpenWrt uses the start
  of MD5(SSID). A client only tries a fast roam inside one domain.
- **The key.** The controller makes one per WLAN and sends it as
  `aaa.N.iapp_key`. OpenWrt derives its own from the password.

The frame difference was found and documented by
[rrb-unifi](https://github.com/d-malinowski/unifi-openwrt-roaming). The
layouts were checked here against frames of a UniFi Express 7.

### Settings

For a WLAN with `aaa.N.ft.status=enabled` and an `iapp_key`, when the relay
can run:

| UCI option | Value |
|---|---|
| `mobility_domain` | UniFi's, from the SSID |
| `ft_psk_generate_local` | `0`: Keys are fetched, not computed from the password (UniFi APs never compute them) |
| `pmk_r1_push` | `1` |
| `r0kh`, `r1kh` | The two wildcard entries with the controller's key, as UniFi firmware writes them. hostapd learns each UniFi BSS from the first exchange |

**Mixed sites.** A UniFi AP may offer FT-SAE but omit FT-PSK on the same
WLAN. A client that alternates between FT and a regular login may then
try to reuse stale keys. For these sites, specify the peer's key types
in `roaming_peers.json` as described above. The relay withholds FT-PSK
or FT-SAE only if a configured peer lists the corresponding base type
without its FT variant. The old scan-derived `ft_peers.json` is ignored.
An upgrade may therefore restore controller-requested FT key types.

In the U7PG2 6.8.2 WPA2/WPA3 transition path, Fast Roaming adds
FT-SAE and leaves out FT-PSK. By default the daemon offers both on
a mixed WLAN using the relay. To match that specific peer, list
`"akms":["PSK","SAE","FT/SAE"]` for it in `roaming_peers.json`.

The shell Wi-Fi scripts on OpenWrt 23.05 and 24.10 cannot pass a
list of key types to hostapd. On a mixed WPA2/WPA3 WLAN, if a configured
peer rules out either FT type, the daemon leaves fast roaming off for
that WLAN and logs why. Clients can still join with WPA2 or WPA3.

A test on OpenWrt 25.12.7 used two simulated stations on VLAN 20 and a
second hostapd advertising the U7PG2 key types. With both FT types on
OpenWrt, the PSK station moved to the peer but stayed there on two
return attempts. With the peer's key types configured, it moved both
ways using ordinary WPA2-PSK. The SAE station negotiated FT-SAE,
but did not reach the requested BSS on every attempt. This did not
show an improvement in both directions. The peer used upstream
hostapd's key exchange. Nothing ran on real hardware in this comparison.

`nasid` stays OpenWrt's default, the BSSID without colons, which is what
UniFi APs use too. Without the relay, or with Fast Roaming off, these
options are deleted again and OpenWrt's defaults apply: The AP is then in a
mobility domain of its own, and clients do a normal login when they move
between it and a UniFi AP.

### The relay

hostapd keeps its normal interface for these frames, the bridge of the
WLAN's network (`ft_iface`, OpenWrt's default).

- **Out:** A raw socket on the bridge sees hostapd's frames as they leave.
  The relay sends each again in UniFi's layout, from the bridge's own
  address, to everyone. The destination BSSID inside the UniFi payload
  selects the intended AP. The relay does not learn Ethernet destinations
  from unauthenticated key-exchange frames. The originals leave too. UniFi
  APs drop them.
- **In:** A frame in UniFi's layout is rebuilt in upstream's, with the two
  BSSIDs as its Ethernet addresses, and written into one end of a veth pair
  whose other end is a port of the bridge. It arrives at the bridge like a
  frame from the network, addressed to the BSSID, and goes up to hostapd's
  socket. A broadcast becomes one copy per BSS of that bridge. The bridge
  floods nothing into that port.

The pair (`uowft0`/`uowfp0`, one per bridge) is made by the daemon at run
time with netlink and removed when it stops. When `ft_iface` is a bridge
VLAN subinterface (such as `br-lan.1` under `vlan_filtering=1`), the veth
port attaches to the parent bridge with that VLAN marked PVID + untagged
while the tap socket stays on `br-lan.1`. Every 15 seconds the daemon reads
hostapd's running configuration again and repairs the port if a network
reload took it out of the bridge or recreated the VLAN subinterface.
Translating needs no key.

**Why this layout.** The other way to do it is to point hostapd at a veth
of its own (`ft_iface` in the Wi-Fi configuration) and relay between that
and the LAN. Then the Wi-Fi configuration depends on an interface that only
exists while extra packages are installed: After a firmware upgrade that
drops them, hostapd cannot start the BSS, and the AP has no Wi-Fi until
someone repairs it over a cable. Here nothing in `/etc/config` names
anything the relay makes. Without the daemon or without `kmod-veth` the
Wi-Fi starts as on any OpenWrt AP. Only the key exchange with UniFi APs
stops, and the next plan takes the UniFi settings out again.

A loopback interface as `ft_iface` needs no kernel module at all, but
hostapd then hears its own frames and can learn a peer at its own address.

### Roam announcements

A client says nothing to the AP it leaves. UniFi APs therefore broadcast
"this client is mine now" at every association (EtherType 0x890d to
01:80:c2:00:00:1c), and the AP that had it drops it at once:

```
01 f0 1a 00 | sender BSSID (6) | wlan id (2) | AES key wrap (32) | 20 zero bytes
wrapped:      time in seconds (LE32) | client MAC (6) | 14 zero bytes
```

The wlan id is the mobility domain, the key (RFC 3394 key wrap) the WLAN's
`iapp_key`. The daemon listens for `AP-STA-CONNECTED` and
`AP-STA-DISCONNECTED` directly on each served BSS's hostapd control socket.
It checks the socket and directory ownership and uses a connected Unix
datagram socket for each subscription. OpenWrt can renumber a BSS without
renaming its control socket or changing the address on the air. The relay
matches the live interface address against the BSSID from `GET_CONFIG`
on the socket before subscribing and keeps the current interface name for
station events. After subscribing it lists the clients that are already on
the BSS (`STA-FIRST`, `STA-NEXT`) with their join time (`connected_time`)
and records them. After a reload of its own the daemon subscribes when the
Wi-Fi is up again, 20 seconds later or more. Clients that came back before
that are known here but were not announced, so the AP they left may keep a
stale entry until its own timers remove it.
System log messages cannot trigger
announcements. The relay tracks up to 2,048 associations and clears the
BSS's entries on teardown. When hostapd replaces its control socket or
the WLAN key changes, the next sync opens a fresh subscription. If
several keys share a mobility domain, the relay tries each distinct key
on that bridge at most once. A roam only removes an association on the
same bridge, mobility domain and key if the wrapped timestamp is strictly
newer than the local join. Announcements have one-second resolution.
An ambiguous same-second move, a timestamp more than 30 seconds ahead or a
message more than 60 seconds old leaves cleanup to hostapd. The 30 seconds
are what the daemon tolerates between the AP's clock and the controller's
(see the time row in [Mapping](#mapping)). Keep AP clocks synchronized.
The announcement that last dropped a client cannot drop it again, so a copy
of one stamped ahead does no harm to a client that came back.
The sender field alone cannot establish the order of two associations.

### Tested

OpenWrt 25.12.6 (TP-Link OnHub) and a UniFi Express 7, WPA2/WPA3 WLAN:

- 178 ordered roams of a WPA3 test client across the four radios, first
  login on either AP: All fast. Typically 120 to 150 ms, at most 240 ms;
  470 ms for the first roam after a Wi-Fi restart of the OpenWrt AP.
- With replies sent as broadcast, 32 of 32 roams were fast against a UniFi
  Express 7 (a Linux test client, FT-SAE).
- A walk with a WPA3 laptop, both ways: Fast. One lost ping (0.2 s) one
  way; 2.2 s the other, spent before the roam, while the client held on to
  a weak 6 GHz signal.
- With the daemon stopped, roams went on with the keys both sides had.

### Not built, not tested

- FT over the DS (`ft_over_ds` stays 0, the UniFi default).
- Several OpenWrt APs with the relay, more than one UniFi AP, WLANs on a
  VLAN bridge (built: One pair per bridge; not tested).
- Phones.

Switch: `option ft_relay '0'` in `/etc/config/oxidair`.
`option ft_verbose '1'` logs every relayed frame.

### WPA2 private pre-shared keys

A controller may send an ordinary wpa.psk alongside an enabled
aaa.N.wpa.psk_file even when vlan.status is disabled. The ordinary key
must never become a fallback. With dynamic_vlan=1 each numbered psk
creates a wifi-station scoped to the BSS. A key without vlanid uses the native network
only when the WLAN itself is untagged. On a tagged WLAN that combination
leaves the WLAN off because the intended network is unclear. Guest PPSK
WLANs stay off because guest rules cover only the parent interface.
Legacy shell scripts (23.05) that require an explicit PSK file before
setting the default path also leave PPSK WLANs off.

Tagged keys require AP/VLAN in the output of `iw phy` for that radio.
If the radio does not list it, the affected WLAN stays off. If the radios
cannot be read at that moment, the check is skipped. A configured
rate limit leaves the WLAN on with a warning that clients on tagged keys
are outside the limit.

Each distinct tagged ID (2 through 4094) also creates a
wifi-vlan linked to the existing uow VLAN bridge planner. OpenWrt
generates the per-BSS key files. Keys are stored in wireless UCI like
ordinary passphrases. Protect configuration backups accordingly.

The uowppsk_ section prefix is reserved for generated entries. A change
to these entries reloads Wi-Fi through the normal apply and rollback path.
Malformed records, duplicate keys, unsupported security modes and keys
with surrounding whitespace, single quotes or backslashes leave the
affected BSS disabled. Only use this with netifd and hostapd builds that
support per-station keys and AP/VLAN interfaces. Check client DHCP leases
on each network after applying. The AP health check cannot verify VLAN
isolation.
