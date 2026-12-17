#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

root="${1:-..}"
init="$root/files/etc/init.d/xpon-wan"

sh -n "$init"
grep -q 'USE_PROCD=1' "$init"
grep -q 'mkdir -p /var/run/xpon-wan' "$init"
grep -q 'chown root:root /var/run/xpon-wan' "$init"
grep -q 'chmod 0700 /var/run/xpon-wan' "$init"
grep -q 'procd_set_param command /usr/sbin/xpon-wan' "$init"
grep -q 'procd_set_param respawn' "$init"
grep -q 'procd_set_param term_timeout 15' "$init"
grep -q 'procd_add_reload_trigger xpon-wan network' "$init"
printf '%s\n' 'xpon-wan procd lifecycle: OK'
