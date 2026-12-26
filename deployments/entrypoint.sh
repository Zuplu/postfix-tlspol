#!/bin/sh
# Copyright (c) 2024-2026 Zuplu
# SPDX-License-Identifier: MIT

set -eu
unbound_pid=""
tlspol_pid=""
upki_pid=""
upki_job=""

# PID 1 schedules one fetch or one timer at a time. Neither is required
# for readiness, and both can be stopped directly during shutdown.
start_upki_fetch() {
	SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt /tlspol-bin/upki fetch &
	upki_pid="$!"
	upki_job=fetch
}

schedule_upki() {
	if [ -z "$upki_pid" ] || kill -0 "$upki_pid" 2>/dev/null; then
		return
	fi
	if [ "$upki_job" = fetch ]; then
		wait "$upki_pid" || echo "WARNING: UPKI refresh failed. Retrying in two hours." >&2
		sleep 7200 &
		upki_pid="$!"
		upki_job=timer
	else
		wait "$upki_pid" || true
		start_upki_fetch
	fi
}

stop_children() {
	for pid in "$upki_pid" "$tlspol_pid" "$unbound_pid"; do
		if [ -n "$pid" ]; then
			kill -TERM "$pid" 2>/dev/null || true
		fi
	done
	for pid in "$upki_pid" "$tlspol_pid" "$unbound_pid"; do
		if [ -n "$pid" ]; then
			wait "$pid" 2>/dev/null || true
		fi
	done
}

# shellcheck disable=SC2329 # Invoked by the signal trap below.
shutdown() {
	trap - TERM INT QUIT
	stop_children
	exit 0
}

# shellcheck disable=SC2329 # Invoked by the signal trap below.
reload() {
	if [ -n "$tlspol_pid" ]; then
		kill -HUP "$tlspol_pid" 2>/dev/null || true
	fi
}

trap shutdown TERM INT QUIT
trap reload HUP

# The image leaves /var/lib/unbound absent unless the old volume is mounted.
anchor=/data/unbound/trusted-key.key
legacy=/var/lib/unbound/trusted-key.key
if [ -d /var/lib/unbound ]; then
	echo "WARNING: The separate /var/lib/unbound mount is deprecated. Remove it after verifying migration to /data/unbound." >&2
fi
if [ -L /data/unbound ] || [ -L "$anchor" ]; then
	echo "ERROR: Unbound state under /data must not use symbolic links." >&2
	exit 1
fi
mkdir -p /data/unbound
chmod 0700 /data/unbound
if [ ! -s "$anchor" ]; then
	source_key=/etc/unbound/trusted-key.initial
	if [ -d /var/lib/unbound ] && [ ! -x /var/lib/unbound ]; then
		echo "ERROR: Cannot access /var/lib/unbound to migrate the DNSSEC trust anchor." >&2
		exit 1
	fi
	if [ -s "$legacy" ]; then
		source_key="$legacy"
	fi
	# Keep the old volume intact. Publish only a complete copy on /data.
	tmp=$(/bin/busybox mktemp "$anchor.XXXXXX")
	trap '/bin/busybox rm -f "$tmp"' EXIT
	cp "$source_key" "$tmp"
	mv "$tmp" "$anchor"
	trap - EXIT
	if [ "$source_key" = "$legacy" ]; then
		echo "Migrated the Unbound DNSSEC trust anchor to $anchor." >&2
	fi
fi
chmod 0600 "$anchor"
if [ "${1:-}" = --migrate-unbound ]; then
	exit 0
fi

# Upgrade from old container with persistent config.yaml
if [ -e /data/config.yaml ]; then
	mv /data/config.yaml /data/config.yaml.bak
	echo "WARNING: /data/config.yaml is deprecated and removed. See /etc/postfix-tlspol/config.yaml (which will be overridden on each update as it is maintained by the container)"
fi

/tlspol-bin/unbound -d -c /etc/unbound/unbound.conf &
unbound_pid="$!"
ready=0
for _ in $(seq 1 30); do
  if nslookup -type=SOA . 127.0.0.1:8053 >/dev/null 2>&1; then
    ready=1
    break
	fi
	if ! kill -0 "$unbound_pid" 2>/dev/null; then
		status=1
		if wait "$unbound_pid"; then
			status=1
		else
			status="$?"
		fi
		echo "ERROR: Unbound exited before becoming ready (status $status)." >&2
		exit "$status"
	fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: Unbound started but recursive DNS did not become ready. Check container outbound DNS access." >&2
  kill "$unbound_pid" 2>/dev/null || true
  wait "$unbound_pid" 2>/dev/null || true
  exit 1
fi
cd /data
if [ -d /var/cache/upki ]; then
	# A host-managed mount takes precedence over any previous local cache.
	export XDG_CACHE_HOME=/var/cache
elif [ "${TLSPOL_UPKI_FETCH:-1}" != 0 ]; then
	start_upki_fetch
fi
/tlspol-bin/postfix-tlspol -config /etc/postfix-tlspol/config.yaml &
tlspol_pid="$!"

while kill -0 "$unbound_pid" 2>/dev/null && kill -0 "$tlspol_pid" 2>/dev/null; do
	schedule_upki
	sleep 1 &
	wait "$!" || true
done

if ! kill -0 "$unbound_pid" 2>/dev/null; then
	failed_name="Unbound"
	failed_pid="$unbound_pid"
else
	failed_name="postfix-tlspol"
	failed_pid="$tlspol_pid"
fi
status=1
if wait "$failed_pid"; then
	status=1
else
	status="$?"
fi
echo "ERROR: $failed_name exited unexpectedly (status $status)." >&2
stop_children
exit "$status"
