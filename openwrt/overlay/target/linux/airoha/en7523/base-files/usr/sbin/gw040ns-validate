#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# One-shot hardware validation script for VNPT iGate GW040-NS (v1.2.0-gw040ns)
# Checks GPON O5, OMCI, optical safety, WAN BQL, TX/RX dataplane counters,
# SMP IRQ balance, firewall flow offloading, DSA bridge offload, and MTD safety.

set -u

pass=0
warn=0
fail=0

ok()   { pass=$((pass + 1)); printf "[PASS] %s\n" "$1"; }
note() { warn=$((warn + 1)); printf "[WARN] %s\n" "$1"; }
bad()  { fail=$((fail + 1)); printf "[FAIL] %s\n" "$1"; }

echo "================================================================"
echo " VNPT iGate GW040-NS — v1.2.0 Hardware Validation Report"
echo " Kernel: $(uname -r) | Date: $(date)"
echo "================================================================"

echo "--- 1. GPON O5, OMCI & Optical Safety ---"
omci_out=$(omcictl status 2>/dev/null || true)
gpon_state=$(echo "$omci_out" | awk '/^state:/{print $2}')
omci_op=$(echo "$omci_out" | awk '/^agent-operational:/{print $2}')
bosa_alarm=$(echo "$omci_out" | awk '/^bosa-alarms:/{print $2}')
bosa_temp=$(echo "$omci_out" | awk '/^bosa-temperature-mc:/{print $2}')
bosa_tx=$(echo "$omci_out" | awk '/^bosa-tx-power-nw:/{print $2}')
bosa_rx=$(echo "$omci_out" | awk '/^bosa-rx-power-nw:/{print $2}')
olt_eff=$(echo "$omci_out" | awk '/^olt-profile-effective-name:/{print $2}')

[ "$gpon_state" = "5" ] && ok "GPON state = O5 ($gpon_state)" || bad "GPON state = ${gpon_state:-unknown} (expected 5)"
[ "$omci_op" = "1" ] && ok "OMCI agent operational (profile=${olt_eff:-unknown})" || bad "OMCI agent-operational = ${omci_op:-0}"
[ "$bosa_alarm" = "0" ] && ok "Optical alarms = 0 (temp=${bosa_temp:-?}mC tx=${bosa_tx:-?}nW rx=${bosa_rx:-?}nW)" || note "Optical alarms = ${bosa_alarm:-unknown} (temp=${bosa_temp:-?}mC)"

echo "--- 2. WAN BQL Configuration (eth1/queues/tx-*) ---"
bql_bad=0
bql_cnt=0
for q in /sys/class/net/eth1/queues/tx-*/byte_queue_limits; do
	[ -d "$q" ] || continue
	bql_cnt=$((bql_cnt + 1))
	qname=$(basename "$(dirname "$q")")
	lmin=$(cat "$q/limit_min" 2>/dev/null || echo 0)
	lim=$(cat "$q/limit" 2>/dev/null || echo 0)
	inf=$(cat "$q/inflight" 2>/dev/null || echo 0)
	printf "  %s: limit_min=%s limit=%s inflight=%s\n" "$qname" "$lmin" "$lim" "$inf"
	[ "$lmin" -ge 32768 ] 2>/dev/null || bql_bad=$((bql_bad + 1))
done
if [ "$bql_cnt" -ge 8 ] && [ "$bql_bad" -eq 0 ]; then
	ok "All $bql_cnt WAN TX queues have BQL limit_min >= 32768"
else
	bad "WAN BQL mismatch (queues=$bql_cnt below_32k=$bql_bad)"
fi

echo "--- 3. GPON Dataplane & QDMA Counters (ethtool -S eth1) ---"
if command -v ethtool >/dev/null 2>&1; then
	stats=$(ethtool -S eth1 2>/dev/null || true)
	get_stat() { echo "$stats" | awk -v k="$1:" '$1 == k {print $2; exit}'; }
	enq=$(get_stat xpon_tx_qdma_enq)
	oam=$(get_stat xpon_tx_oam)
	done_cnt=$(get_stat xpon_tx_qdma_done)
	qdrop=$(get_stat xpon_tx_qdma_drop)
	dma_drop=$(get_stat xpon_tx_drop_dma)
	busy=$(get_stat xpon_tx_busy)
	qstop=$(get_stat xpon_tx_queue_stop)
	bqlstop=$(get_stat xpon_tx_bql_stop)
	cbatch=$(get_stat xpon_tx_completion_batches)
	cpkts=$(get_stat xpon_tx_completion_packets)
	cmax=$(get_stat xpon_tx_completion_max_batch)
	hwm=$(get_stat xpon_tx_ring_high_watermark)
	csum_p=$(get_stat xpon_tx_checksum_partial)
	echo "  enq=${enq:-0} oam=${oam:-0} done=${done_cnt:-0} qdrop=${qdrop:-0} dma_drop=${dma_drop:-0} busy=${busy:-0}"
	echo "  qstop=${qstop:-0} bql_stop=${bqlstop:-0} batches=${cbatch:-0} pkts=${cpkts:-0} max_batch=${cmax:-0} hwm=${hwm:-0} csum_partial=${csum_p:-0}"
	[ "${qdrop:-1}" = "0" ] && [ "${dma_drop:-1}" = "0" ] && [ "${busy:-1}" = "0" ] && \
		ok "Zero QDMA drops, DMA drops, and ring busy events" || \
		bad "Non-zero QDMA/DMA error counters (qdrop=$qdrop dma_drop=$dma_drop busy=$busy)"
	[ "${csum_p:-1}" = "0" ] && ok "Zero unsupported CHECKSUM_PARTIAL on GPON WAN" || note "xpon_tx_checksum_partial=$csum_p"
else
	note "ethtool not installed"
fi

echo "--- 4. SMP IRQ Distribution & Firewall Flow Offload ---"
grep -E 'airoha_eth\.0|airoha_eth\.4|mt7915e|xpon-mac' /proc/interrupts 2>/dev/null | sed 's/^/  /'
fw_sw=$(uci -q get firewall.@defaults[0].flow_offloading || echo 0)
fw_hw=$(uci -q get firewall.@defaults[0].flow_offloading_hw || echo 0)
[ "$fw_sw" = "1" ] && [ "$fw_hw" = "0" ] && \
	ok "Software flow offload enabled (hw_offload safely disabled on xPON)" || \
	note "Firewall offload: sw=$fw_sw hw=$fw_hw"

echo "--- 5. DSA LAN Switch Offload, Memory & Protected MTD ---"
if command -v bridge >/dev/null 2>&1; then
	bridge link show 2>/dev/null | grep -E 'lan[1-4]' | sed 's/^/  /'
fi
ct_cnt=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
ct_max=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 0)
mem_free=$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
echo "  MemAvailable=${mem_free} MiB | Conntrack=${ct_cnt}/${ct_max}"
[ "$mem_free" -ge 150 ] && ok "Healthy available memory (${mem_free} MiB)" || note "Low available memory (${mem_free} MiB)"
if grep -q '"tclinux"' /proc/mtd && grep -q '"reservearea"' /proc/mtd && grep -q '"bootflag"' /proc/mtd; then
	ok "Dual-slot MTD layout intact (tclinux, reservearea, bootflag present)"
else
	bad "Unexpected /proc/mtd layout"
fi

echo "================================================================"
echo " Summary: PASS=$pass  WARN=$warn  FAIL=$fail"
echo "================================================================"
[ "$fail" -eq 0 ]
