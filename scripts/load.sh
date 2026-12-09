#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Yiping Tan
#
# Load build/pmscan.ko, passing kernel symbol addresses from /proc/kallsyms as a
# fallback and cross-check for the module's own lookup.
#
# Usage: sudo scripts/load.sh [PARAM=VALUE...]    e.g. max_entries=16384
set -eu

[ "$(id -u)" -eq 0 ] || { echo "load.sh: run as root (sudo)" >&2; exit 1; }

# CDPATH= : a relative path must not be looked up through CDPATH (cd would print it too)
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
ko="$here/build/pmscan.ko"
[ -f "$ko" ] || { echo "load.sh: $ko not found, run make first" >&2; exit 1; }

# vmlinux symbols only (module symbols carry a 4th "[module]" column)
sym() { awk -v s="$1" '$3 == s && NF == 3 { print "0x" $1; exit }' /proc/kallsyms; }

mm=$(sym init_mm)
lock=$(sym mmlist_lock)
pgd=$(sym init_top_pgt)
[ -n "$pgd" ] || pgd=$(sym swapper_pg_dir)

# Pass NAME=VALUE only for a symbol that was found and is not hidden (all zeros):
# an empty or zero address would make insmod fail or be ignored.
params=""
param() {
	case "$2" in
	0x*[!0]*) params="$params $1=$2" ;;
	esac
}
param init_mm_addr "$mm"
param mmlist_lock_addr "$lock"
param swapper_pgd_addr "$pgd"
if [ -z "$params" ]; then
	echo "load.sh: kallsyms addresses hidden; the module will try kallsyms itself" \
		"(not possible on IBT/CFI kernels: swap walker then disabled)" >&2
else
	echo "load.sh: init_mm=${mm:-?} mmlist_lock=${lock:-?} swapper_pg_dir=${pgd:-?}"
fi

if grep -q '^pmscan ' /proc/modules; then
	echo "load.sh: unloading previous instance"
	rmmod pmscan
fi

# a marker no earlier load can have left in the log (hex digits and '-' only).
# Best effort: with kernel.printk_devkmsg=off, opening /dev/kmsg fails (EPERM,
# root included), and under set -e a failed redirection would end the script.
marker="pmscan_load_$(cat /proc/sys/kernel/random/uuid)"
{ echo "$marker" > /dev/kmsg; } 2>/dev/null || :
rc=0
# shellcheck disable=SC2086  # params is intentionally word-split
insmod "$ko" $params "$@" || rc=$?

# the module's own messages, also (above all) when insmod failed
log=$(dmesg 2>/dev/null) || log=""
if printf '%s\n' "$log" | grep -q "$marker"; then
	lines=$(printf '%s\n' "$log" | sed -n "/$marker/,\$p" | grep 'pmscan:' | head -n 30)
else
	# no marker in the log: it could not be written (kernel.printk_devkmsg=off),
	# or it is gone (ring buffer overwritten, or dmesg failed). The last
	# pmscan: lines instead, which may include earlier loads
	lines=$(printf '%s\n' "$log" | grep 'pmscan:' | tail -n 30)
fi
[ -z "$lines" ] || printf '%s\n' "$lines"
if [ "$rc" -ne 0 ]; then
	if [ -n "$lines" ]; then
		echo "load.sh: insmod failed (exit $rc); see the pmscan: lines above" >&2
	else
		echo "load.sh: insmod failed (exit $rc); no pmscan: lines in the kernel log" >&2
	fi
	exit "$rc"
fi
echo "..."
echo "full load log : sudo dmesg | grep pmscan:"
echo "live data     : sudo cat /proc/pmscan/{version,anchors,tasks,lru,swap,xcheck}"
echo "processes     : sudo $here/pmscan ps"
echo "loaded code   : sudo $here/pmscan libs PID"
echo "exe from RAM  : sudo $here/pmscan extract PID   (-> ./pmscan_output/NAME.PID/)"
