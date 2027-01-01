#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Before the package is removed (not before an upgrade): Nobody loads the rules
# for the guests any more, after a restart of the AP they would have the LAN. So
# their WLANs go off the air. The daemon switches them on again when it is back.
# The logins that UniFi made on this router go as well.
D=/etc/oxidair

say() { echo "oxidair: $*"; logger -t oxidair "$*"; }

/etc/init.d/oxidair stop 2>/dev/null
n=0
while pgrep -f '^/usr/bin/oxidair ' >/dev/null && [ $n -lt 20 ]; do sleep 1; n=$((n + 1)); done

# The timer of an unconfirmed change would bring the old settings back later, the
# guests' among them. So it does that now: the same script without the waiting
for f in $D/pending-*; do
	t=/var/run/oxidair/rollback-${f##*-}.sh
	[ -f "$f" ] && [ -f "$t" ] || continue
	say "the last change was not confirmed, the settings from before it are put back"
	sh -c "$(sed '/^sleep [0-9]*$/d' "$t")" </dev/null >/dev/null 2>&1
done

# UniFi's device logins have all rights on this router (users.rs), and nobody changes
# them or takes them away any more. The daemon makes them again when it is back. Only
# cat notices a full flash, and root has to stay. The list of these logins is emptied
logins=$(awk -F: '$3 == 0 && $5 == "UniFi device admin" && $1 != "root" { print $1 }' /etc/passwd)
without_logins() { # FILE MODE
	(umask 077; LOGINS=$logins awk -F: 'BEGIN { n = split(ENVIRON["LOGINS"], l, "\n"); for (i = 1; i <= n; i++) ours[l[i]] = 1 }
		!($1 in ours)' "$1" | cat > "$1.oxidair") && grep -q '^root:' "$1.oxidair" && chmod "$2" "$1.oxidair" &&
		{ fsync "$1.oxidair" 2>/dev/null || sync; } && mv "$1.oxidair" "$1" && return 0
	: > "$1.oxidair"
	return 1
}
if [ -n "$logins" ]; then
	if without_logins /etc/passwd 644 && without_logins /etc/shadow 600; then
		: > $D/users
		say "the logins that UniFi made on this router are gone:" $logins
	else say "the logins that UniFi made on this router are still there. Is the flash full? Take them out of /etc/passwd and /etc/shadow:" $logins; fi
fi

# The guest WLANs by SSID, and those with rules for the next start by interface
ifs=$(sed -n 's/^\tset guest_ifs .*elements = {\(.*\)}.*/\1/p' $D/guest-boot.nft 2>/dev/null | grep -o '"[^"]*"' | tr -d '"')
on_rules=$(for i in $ifs; do
	ubus call network.wireless status 2>/dev/null | jsonfilter -e "@.*.interfaces[@.ifname='$i'].section" 2>/dev/null
done)

. /usr/lib/oxidair/guests-off.sh
guest_wlans_off "$(echo $on_rules)" || { say "the guest WLANs could not be switched off. Do it by hand: uci set wireless.SECTION.disabled=1 for$off"; exit 1; }
[ -n "$off" ] || exit 0
wifi reload
say "the guest WLANs are switched off, without Oxidair nothing keeps guests out of your network. To switch them on all the same: for s in$off; do uci set wireless.\$s.disabled=0; done; uci commit wireless; wifi reload"
