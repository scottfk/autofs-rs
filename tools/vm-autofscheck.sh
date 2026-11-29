#!/bin/sh
# 20261129 - Created by Claude (claude.ai, Anthropic) - scottfk
#
# vm-autofscheck.sh - the phase 7 rehearsal, run as root on the test VM
# (hydra-autofs-test) with autofs installed from a package and the peer VM
# (hydra-nfs-peer, nfs-b at 10.77.0.2) exporting over NFS.  autofs runs as a
# service, set up as on hydra: the /net program map (auto.netv4, which mounts
# a host's NFSv4 root), browse_mode no, NFSv4 by default, and the misc device.
# The expiry timeout is 20 seconds instead of hydra's 300, and the daemon
# logs at debug level, so a run is short and its log can be compared.
#
# Usage: vm-autofscheck.sh STEP TAG
#   setup        configure autofs as on hydra (once per install)
#   start TAG    clear the output, start autofs
#   walk TAG     walk into /net/nfs-b, list it, record the mounts
#   reload TAG   rc-service autofs reload; walk again
#   expire TAG   wait (up to 120 s) for the mounts to expire
#   away TAG     walk while nfs-b's NFS server is stopped (by the driver)
#   back TAG     walk after it is back: first in the negative-cache window,
#                then after it
#   stop TAG     stop autofs, record what is left; copy the daemon's log
# Each step appends to /root/autofs-rehearsal/TAG/steps; the daemon logs
# through syslog (metalog, /var/log/everything/current).
set -u
STEP=$1
TAG=${2:-}
O=/root/autofs-rehearsal/$TAG
LOG=/var/log/everything/current

note() { echo "$*" >> "$O/steps"; }
walk() { r=0; out=$(timeout 60 ls "$1" 2>&1) || r=$?; note "ls $1: $r: $(echo $out | tr "\n" " ")"; }
# Owners as names: NFSv4 maps them through rpc.idmapd (nfs-b exports its
# NFSv4 root, /srv/nfs, with files owned by alice, bob, root and 4242).
owners() { note "owners: $(timeout 60 ls -l /net/nfs-b 2>&1 | awk "NR > 1 { print \$3 \":\" \$4 \" \" \$9 }" | tr "\n" " ")"; }
snap() { grep -E " /net" /proc/mounts | sed -E "s/(fd|pgrp|pipe_ino)=[0-9]+/\1=N/g; s/,(addr|clientaddr)=[0-9.]+//g" | sort >> "$O/steps"; note --; }
pid() { cat /var/run/autofs.pid 2>/dev/null; }

case $STEP in
setup)
	grep -q " nfs-b$" /etc/hosts || echo "10.77.0.2 nfs-b" >> /etc/hosts
	printf "[ autofs ]\ntimeout = 20\nbrowse_mode = no\nmount_nfs_default_protocol = 4\n[ amd ]\ndismount_interval = 300\n" > /etc/autofs/autofs.conf
	printf "/net\t/etc/autofs/auto.netv4\n" > /etc/autofs/auto.master
	cp /root/autofs-rehearsal/auto.netv4 /etc/autofs/auto.netv4
	chmod 755 /etc/autofs/auto.netv4
	printf "USE_MISC_DEVICE=\"yes\"\nOPTIONS=\"-d\"\n" > /etc/conf.d/autofs
	;;
start)
	rm -rf "$O"
	mkdir -p "$O"
	ls -l /usr/sbin/automount | sed "s/.* \/usr/\/usr/" >> "$O/steps"
	note "modules: $(ls /usr/lib64/autofs 2>/dev/null | wc -l)"
	logger -t autofscheck "start $TAG"
	rc-service autofs start > "$O/rc" 2>&1
	note "start: $?"
	n=0; while ! grep -q " /net autofs " /proc/mounts && [ $n -lt 100 ]; do n=$((n+1)); sleep 0.1; done
	sleep 1
	snap
	;;
walk)
	walk /net/nfs-b
	owners
	snap
	;;
reload)
	sleep 1.1
	rc-service autofs reload >> "$O/rc" 2>&1
	note "reload: $?"
	sleep 2
	owners
	snap
	;;
expire)
	n=0; while grep -q " /net/nfs-b " /proc/mounts && [ $n -lt 120 ]; do n=$((n+1)); sleep 1; done
	note "expired: $(grep -q " /net/nfs-b " /proc/mounts && echo no || echo yes)"
	snap
	;;
away)
	walk /net/nfs-b
	snap
	;;
back)
	walk /net/nfs-b
	note "waiting out the negative cache"
	sleep 65
	walk /net/nfs-b
	owners
	snap
	;;
stop)
	p=$(pid)
	rc-service autofs stop >> "$O/rc" 2>&1
	note "stop: $?"
	n=0; while [ -n "$p" ] && kill -0 "$p" 2>/dev/null && [ $n -lt 100 ]; do n=$((n+1)); sleep 0.1; done
	note "running: $([ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo yes || echo no)"
	snap
	logger -t autofscheck "stop $TAG"
	sleep 1
	# The daemon's log between this run's markers, without syslog's stamps.
	# (metalog: "Mon DD HH:MM:SS [automount] message").
	awk -v s="[autofscheck] start $TAG" -v e="[autofscheck] stop $TAG" \
		'index($0, s) { on = 1; next } index($0, e) { on = 0 } on && / \[automount\] /' "$LOG" |
		sed -E "s/^.{15} \[automount\] //" > "$O/log"
	note "log lines: $(wc -l < "$O/log")"
	;;
*)
	echo "unknown step $STEP" >&2
	exit 2
	;;
esac
