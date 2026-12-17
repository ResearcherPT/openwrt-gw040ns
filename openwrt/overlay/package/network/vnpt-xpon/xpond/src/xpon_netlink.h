/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_XPON_NETLINK_H
#define XPOND_XPON_NETLINK_H

#include <stddef.h>
#include <stdint.h>

struct xpon_nl_client;

struct xpon_nl_attribute {
	uint16_t type;
	const void *data;
	size_t length;
	const struct xpon_nl_attribute *children;
	size_t child_count;
};

struct xpon_nl_status {
	uint64_t capabilities;
	uint64_t activation_epoch;
	uint64_t ploamd_rx;
	uint64_t ploamu_tx;
	uint64_t rx_drops;
	uint64_t tx_drops;
	uint64_t qdma_resets;
	uint64_t grant_done;
	uint64_t bwmap_errors;
	uint64_t fifo_errors;
	uint64_t gem_interleave_errors;
	uint64_t tx_late;
	uint64_t alignment_underrun;
	uint64_t pop_up_irqs;
	uint64_t fec_stop_events;
	uint64_t optical_watchdog_resets;
	uint64_t ber_intervals;
	uint64_t bip_errors;
	uint64_t rei_tx;
	uint64_t fec_corrected_bytes;
	uint64_t fec_corrected_codewords;
	uint64_t fec_uncorrectable_codewords;
	uint64_t fec_total_codewords;
	uint64_t fec_seconds;
	uint64_t graph_commits;
	uint64_t graph_rollbacks;
	uint64_t reconcile_events;
	uint32_t generation;
	uint32_t flags;
	uint32_t tcont_count;
	uint32_t gem_count;
	uint32_t endpoint_count;
	uint32_t max_tconts;
	uint32_t max_gems;
	uint32_t max_queues;
	uint32_t max_schedulers;
	uint32_t max_traffic_descriptors;
	uint16_t abi_version;
	uint16_t omcc_port_id;
	int16_t ddmi_temperature;
	uint16_t ddmi_voltage;
	uint16_t ddmi_bias_current;
	uint16_t ddmi_tx_power;
	uint16_t ddmi_rx_power;
	uint8_t state;
	uint8_t onu_id;
	uint8_t omcc_valid;
	uint8_t calibration_valid;
	uint8_t los_valid;
	uint8_t los;
	uint8_t lof;
	uint8_t rogue;
	uint8_t carrier;
	uint8_t optical_fault;
	uint8_t ddmi_valid;
	uint8_t ddmi_alarm;
};

struct xpon_nl_client *xpon_nl_open(void);
void xpon_nl_close(struct xpon_nl_client *client);
int xpon_nl_command(struct xpon_nl_client *client, uint8_t command,
	const struct xpon_nl_attribute *attributes, size_t count);
int xpon_nl_get_caps(struct xpon_nl_client *client,
	struct xpon_nl_status *status);
int xpon_nl_get_status(struct xpon_nl_client *client,
	struct xpon_nl_status *status);

#endif
