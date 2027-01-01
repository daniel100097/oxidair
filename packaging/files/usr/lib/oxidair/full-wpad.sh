#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# The full wpad or hostapd in the place of the basic one that OpenWrt's images have.
# It also puts one in order that does not run, or that is missing.
#
#   full-wpad.sh        does it in the background, so it goes on when the SSH
#                       session ends, and shows what it does. Started a second
#                       time it shows the same one
#   full-wpad.sh boot   at boot, before the Wi-Fi starts: A power cut came in the
#                       middle, so what was there before comes back from its copy
#
# Exit code: 0 the full one runs, 1 it stays as it was, 2 there is no Wi-Fi.
#
# Nothing is removed before every file for the way there and the way back is on
# the router and has the checksum of the signed lists. From then on no network is
# needed, and what the way back needs lies on the flash as well.
SELF=/usr/lib/oxidair/full-wpad.sh
# Only root can write to /var/run
R=/var/run/oxidair-wpad
# The way back: packages, the lists of what is installed, and "names"
BACK=/usr/lib/oxidair/wpad-back
# The full build takes 1900 kB, the basic one 1112 kB (not compressed)
SPACE=3072
MEMORY=16384

say() { echo "oxidair: $*"; logger -t oxidair "$*"; }
# What the package manager says is only of interest when it fails
quiet() { "$@" >> $R/details 2>&1; }
why() { tail -n 6 $R/details | sed 's/^/    /'; }

runs() { hostapd -v 2>&1 | grep -q 'hostapd v'; }
installed() {
	local f
	for f in /lib/apk/packages/wpad*.list /lib/apk/packages/hostapd*.list /usr/lib/opkg/info/wpad*.list /usr/lib/opkg/info/hostapd*.list; do
		case $f in *hostapd-common.list|*hostapd-utils.list) continue ;; esac
		[ -e "$f" ] && { f=${f##*/}; echo "${f%.list}"; return; }
	done
}
# df puts a long device name on its own line
free_kb() { { df -k "$1" 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { print f+0 }'; }
memory() {
	local tmp
	tmp=$(free_kb $R)
	awk -v tmp="$tmp" '/^MemAvailable:/ { m = $2 } END { print (m+0 < tmp ? m+0 : tmp) }' /proc/meminfo
}
# Those that are on the air, not those that are just stopping or starting
radios() { ubus call network.wireless status 2>/dev/null | jsonfilter -e '@[@.up=true].pending' 2>/dev/null | grep -c false; }

# The package manager. fetch is one pass over all files, and true when nothing was
# missing or damaged any more. put NEW OLD works with these files alone
if command -v apk >/dev/null; then
	pm() { apk --wait 60 --cache-dir $R/files "$@"; }
	lists() { quiet pm update; }
	# One transaction, so apk has to be allowed to drop the other one
	change() { # NEW OLD OPTION...
		local new=$1 old=$2; shift 2
		if [ "$new" = "$old" ]; then pm add "$@" --force-reinstall "$new"
		else pm add "$@" "$new" ${old:+"!$old"}; fi
	}
	fetch() {
		local f names
		change "$new" "$old" --simulate > $R/plan 2>> $R/details || return 1
		names=$(sed -n 's/^([0-9 ]*\/[0-9 ]*) [DIRU][a-z]* \([^ ]*\) .*/\1/p' $R/plan)
		# as apk names them in its cache
		quiet pm fetch -o $R/files --pkgname-spec '${name}-${version}.${hash:8}.apk' $names $old hostapd-common || return 1
		for f in $R/files/*.apk; do
			quiet apk verify --allow-untrusted "$f" || { rm -f "$f"; return 1; }
		done
		quiet change "$new" "$old" --no-network --simulate
	}
	put() {
		quiet change "$1" "$2" --no-network || return 1
		# The list of wanted packages needs no "not that one" now
		[ "$1" = "$2" ] || [ -z "$2" ] || quiet pm --no-network del "$2"
	}
	DB=/etc/apk/world
	put_copies() { # NEW OLD
		quiet apk --wait 60 add --no-network --allow-untrusted --force-reinstall $BACK/*.apk $([ "$1" = "$2" ] || echo "!$1")
		# apk has noted the files there, and not the names
		cp $BACK/world $DB.new && mv $DB.new $DB
	}
	unpack() {
		rm -rf $BACK/x; mkdir $BACK/x
		quiet apk extract --allow-untrusted --destination $BACK/x $BACK/"$1"-[0-9]*.apk && cp -a $BACK/x/. /
		rm -rf $BACK/x
	}
else
	pm() { opkg --tmp-dir $R/x --cache $R/files "$@"; }
	# OpenWrt's wget can wait for ever when the server is gone. apk has a time limit
	# of its own. Only for downloads: Nothing is changed when this ends them
	limited() {
		local pid size last= still=0
		opkg --tmp-dir $R/x --cache $R/files "$@" & pid=$!
		while kill -0 $pid 2>/dev/null; do
			sleep 1
			size=$(du -sk $R 2>/dev/null)
			if [ "$size" = "$last" ]; then still=$((still + 1)); else still=0 last=$size; fi
			[ $still -lt 60 ] || { echo "No progress for $still s"; kill $pid $(pgrep -P $pid); }
		done 2>/dev/null
		wait $pid
	}
	lists() { quiet limited update; }
	# opkg compares a file that it has with the signed list and loads a damaged one
	# again. Never use --force-reinstall here: It removes the package even with
	# --download-only. --force-depends allows the conflict with the basic one
	fetch() {
		: > $R/plan
		{ [ "$new" = "$old" ] || limited --download-only --force-depends install "$new"; } >> $R/plan 2>&1 &&
			(cd $R/x && limited download ${old:-$new} hostapd-common) >> $R/plan 2>&1
		set -- $?
		cat $R/plan >> $R/details
		[ "$1" = 0 ] && ! grep -q '^Downloading' $R/plan
	}
	# Another opkg can run, of the page in LuCI for instance. They do not wait for each other
	patient() {
		local n=0
		until quiet "$@"; do
			[ $n -lt 30 ] && tail -n 3 $R/details | grep -q 'Could not lock' || return 1
			sleep 2; n=$((n + 1))
		done
	}
	# A file on the command line would not do: opkg takes the package from the feed
	# all the same when the list has the same version
	put() {
		[ -z "$2" ] || patient opkg remove "$2"
		patient pm install "$1"
	}
	DB=/usr/lib/opkg/status
	put_copies() {
		# opkg writes this file in place, a power cut can leave a part of it
		cp $BACK/status $DB.new && mv $DB.new $DB
		[ "$1" = "$2" ] || patient opkg remove "$1"
		patient opkg --force-reinstall install $BACK/*.ipk
	}
	unpack() { tar -xzOf $BACK/"$1"_[0-9]*.ipk ./data.tar.gz | tar -xz -C / -f -; }
fi

# Whole or not at all: $BACK.new does not count, and boot only deletes it
keep_copies() { # NEW OLD
	# From a time when neither started
	[ ! -s $BACK/names ] || return 0
	rm -rf $BACK.new
	mkdir -p $BACK.new && cp $R/files/"$2"[-_][0-9]* $R/files/hostapd-common[-_][0-9]* $DB $BACK.new/ &&
		echo "$1 $2" > $BACK.new/names && [ -s $BACK.new/names ] && sync && mv $BACK.new $BACK && sync && return 0
	rm -rf $BACK.new
	return 1
}
drop_copies() { [ ! -d $BACK ] || { mv $BACK $BACK.new; sync; rm -rf $BACK.new; }; }

# The program runs, and as many radios are up as before
starts() {
	local n=0
	runs || return 1
	# Removing the package has stopped the service. OpenWrt does not notice that it
	# is back, so its wifi up is needed as well
	quiet /etc/init.d/wpad enable
	quiet /etc/init.d/wpad restart
	sleep 2
	quiet wifi up
	sleep 3
	while [ $n -lt 60 ]; do
		{ [ -z "$ran" ] || pidof hostapd >/dev/null; } && [ "$(radios)" -ge "$up" ] && return 0
		sleep 2; n=$((n + 1))
	done
	return 1
}

go_back() {
	[ -n "$old" ] || { say "$new could not be installed, or it does not start, and there was none before it. There is no Wi-Fi. Try again with a network cable: sh $SELF"; why; return 2; }
	say "$new could not be installed, or it does not start. $old comes back"; why
	put "$old" "$new"
	runs || { quiet unpack "$old"; }
	sync
	if starts; then
		drop_copies; say "$old is back and the Wi-Fi is on, as before"
		return 1
	fi
	if runs; then
		drop_copies; say "$old is back, but not every radio has started. Look at: logread | grep -E 'hostapd|netifd'"
		return 2
	fi
	say "There is no Wi-Fi. Leave the network cable in, free some flash space and start it again: sh $SELF. At the next restart of the router it is tried again as well, with $BACK"
	return 2
}

swap() {
	local old new ok free f n ran up
	old=$(installed)
	ok=; runs && ok=1
	case $old in
		'') new=wpad-mbedtls ;;
		*-basic*) new=${old%%-basic*}${old#*-basic} ;;
		*) new=$old; [ -z "$ok" ] || { say "$old is a full one and runs. There is nothing to do"; return 0; } ;;
	esac
	free=$(free_kb /overlay)
	if [ "$free" -lt $SPACE ]; then
		[ -z "$ok" ] || { say "Not started: The swap needs $SPACE kB of free flash space, and $free kB are free. Nothing was changed"; return 1; }
		new=${old:-wpad-basic-mbedtls}
	fi
	n=$(memory)
	[ "$n" -ge $MEMORY ] || { say "Not started: It needs $((MEMORY / 1024)) MB of free memory, and $((n / 1024)) MB are free. Nothing was changed"; return 1; }
	for f in /etc/oxidair/pending-* /etc/oxidair/restoring-*; do
		[ ! -f "$f" ] || [ -z "$ok" ] || { say "Not started: New settings from UniFi are being tried out. Start it again in ten minutes. Nothing was changed"; return 1; }
	done

	if [ "$new" = "$old" ]; then say "$old does not run. It is installed again"
	elif [ -n "$old" ]; then say "$new takes the place of $old"
	else say "There is no wpad. $new is installed"; fi
	say "1. Download. Nothing changes until all of it is here"
	n=1
	until lists; do
		# One of a feed that is not needed may be missing. Without the right one
		# there is no checksum, and no download
		[ $n -lt 3 ] || { say "Not every package list has arrived. It goes on with the others"; break; }
		n=$((n + 1)); say "Not every package list has arrived, attempt $n of 3"; sleep 3
	done
	# The last pass finds everything here, so two of them are normal
	n=1
	until fetch; do
		[ $n -lt 5 ] || { say "The download failed. Does the router reach the internet? Nothing was changed. Try again later"; why; return 1; }
		[ $n = 1 ] || say "Not everything has arrived yet, attempt $n of 4"
		n=$((n + 1)); sleep 1
	done
	[ -z "$old" ] || keep_copies "$new" "$old" || [ -z "$ok" ] || { say "The flash has no room for the way back. Nothing was changed"; return 1; }

	say "2. Exchange. No network is needed from here on. The Wi-Fi goes off for a minute or two"
	up=0 ran=
	[ -z "$ok" ] || { up=$(radios); ran=$(pidof hostapd); }
	put "$new" "$old"
	# Not its word alone: opkg reports success on a full flash
	sync
	[ "$(installed)" = "$new" ] && starts || { go_back; return; }
	drop_copies
	say "$new is installed and runs. The Wi-Fi is on again"
	if /etc/init.d/oxidair running 2>/dev/null; then
		say "3. Oxidair restarts, so that it uses what the new one can do"
		quiet /etc/init.d/oxidair restart
	fi
	return 0
}

run() {
	exec </dev/null >> $R/log 2>&1 9> $R/lock
	flock 9
	# It waited for another one
	[ ! -e $R/end ] || exit 0
	: > $R/details
	rm -rf $R/files $R/x; mkdir -p $R/files $R/x
	# without the lock for what stays behind
	swap 9>&-
	echo $? > $R/end.new
	rm -rf $R/files $R/x
	mv $R/end.new $R/end
}

unused() { flock -n $R/lock true; }
start() {
	(umask 077; mkdir -p $R) && : >> $R/log || exit 1
	unused || { echo "oxidair: It runs already. This is what it does:"; return; }
	rm -f $R/end $R/pid; : > $R/log
	# A session of its own. 23.05 has no setsid
	start-stop-daemon -S -b -m -p $R/pid -x /bin/sh -- $SELF run
	echo "oxidair: It goes on when this window is closed. The end is then in: logread -e oxidair"
}
follow() {
	local seen=0 lines end idle=0
	while :; do
		end=; [ ! -e $R/end ] || end=$(cat $R/end)
		lines=$(wc -l < $R/log)
		[ "$lines" -le $seen ] || { sed -n "$((seen + 1)),${lines}p" $R/log; seen=$lines; }
		[ -z "$end" ] || exit "$end"
		if unused; then idle=$((idle + 1)); else idle=0; fi
		[ $idle -lt 10 ] || { echo "oxidair: It was ended in the middle. Start it again: sh $SELF"; exit 2; }
		sleep 1
	done
}

boot() {
	local new old
	rm -rf $BACK.new
	[ -d $BACK ] || return 0
	read -r new old < $BACK/names
	mkdir -p $R /var/lock; : > $R/details
	put_copies "$new" "$old"
	runs || quiet unpack "$old"
	sync
	if runs; then
		drop_copies
		logger -t oxidair -p daemon.warn "The change from $old to $new was interrupted. $old is back. Start it again: sh $SELF"
	else
		logger -t oxidair -p daemon.err "The change from $old to $new was interrupted, and $old could not be put back. There is no Wi-Fi. Is the flash full? With a network cable: sh $SELF"
	fi
}

case "$1" in
	'') start; follow ;;
	run|boot) "$1" ;;
	*) echo "usage: $0 [boot]" >&2; exit 2 ;;
esac
