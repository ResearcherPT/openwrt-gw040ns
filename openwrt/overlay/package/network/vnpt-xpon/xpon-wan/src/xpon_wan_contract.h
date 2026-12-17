/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPON_WAN_CONTRACT_H
#define XPON_WAN_CONTRACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define XW_ABI_VERSION 1U
#define XW_MAX_SERVICES 32U
#define XW_MAX_PACKET 8192U
#define XW_DEVICE_LEN 16U
#define XW_ERROR_LEN 160U

enum xw_event {
	XW_EVENT_PREPARE = 1,
	XW_EVENT_COMMIT,
	XW_EVENT_ABORT,
	XW_EVENT_FENCE,
	/*
	 * SUSPEND is a transient, exact-generation carrier fence.  It removes
	 * runtime handoffs while retaining their canonical desired snapshot.
	 * RECOVER must repeat that snapshot byte-for-byte (apart from the event).
	 */
	XW_EVENT_SUSPEND,
	XW_EVENT_RECOVER,
};

enum xw_owner {
	XW_OWNER_VEIP = 1,
	XW_OWNER_PPTP = 2,
};

struct xw_service {
	uint32_t service_id;
	enum xw_owner owner;
	uint8_t port;
	char device[XW_DEVICE_LEN];
};

struct xw_snapshot {
	enum xw_event event;
	uint64_t generation;
	uint64_t activation_epoch;
	size_t service_count;
	struct xw_service service[XW_MAX_SERVICES];
};

/*
 * One SOCK_SEQPACKET payload is a complete, canonical snapshot:
 *
 * XPON-WAN/1 PREPARE <generation> <activation_epoch> <count>
 * SERVICE <8-lowercase-hex-id> <VEIP|PPTP> <port>
 * ...
 * END
 *
 * COMMIT repeats the exact PREPARE payload with only the event changed.
 * SUSPEND carries no services and must identify the active generation/epoch.
 * RECOVER carries the exact snapshot retained by SUSPEND.  FENCE is terminal:
 * it carries no services and prevents replay of the fenced generation.
 * Services are sorted by service_id.  The handoff device is derived as
 * xps%08x; a peer cannot inject an arbitrary local netdev name.
 */
int xw_snapshot_parse(const char *packet, size_t packet_len,
		      struct xw_snapshot *snapshot,
		      char error[XW_ERROR_LEN]);
int xw_snapshot_format(const struct xw_snapshot *snapshot,
		       char *packet, size_t packet_size);
bool xw_snapshot_equal(const struct xw_snapshot *left,
		       const struct xw_snapshot *right,
		       bool compare_event);
const char *xw_event_name(enum xw_event event);
const char *xw_owner_name(enum xw_owner owner);

#endif
