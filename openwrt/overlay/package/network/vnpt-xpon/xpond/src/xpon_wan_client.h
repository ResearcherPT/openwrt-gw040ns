/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_XPON_WAN_CLIENT_H
#define XPOND_XPON_WAN_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "service_plan.h"

#define XPON_WAN_SOCKET_PATH "/var/run/xpon-wan/control.sock"
#define XPON_WAN_MAX_PACKET 8192

struct xpon_wan_identity {
	uint64_t device;
	uint64_t inode;
};

enum xpon_wan_event {
	XPON_WAN_PREPARE = 1,
	XPON_WAN_COMMIT,
	XPON_WAN_ABORT,
	XPON_WAN_FENCE,
	/*
	 * SUSPEND/RECOVER mirror XW_EVENT_SUSPEND/XW_EVENT_RECOVER in
	 * xpon_wan_contract.h byte-for-byte.  SUSPEND is a transient,
	 * exact-generation carrier fence used for QDMA_RESET/RESET_PENDING or
	 * LOS recovery that keeps generation/epoch/graph; it carries no
	 * services.  RECOVER must replay the exact retained snapshot.  FENCE
	 * remains the terminal, anti-replay action and must never be reused
	 * for a transient reset.
	 */
	XPON_WAN_SUSPEND,
	XPON_WAN_RECOVER,
};

int xpon_wan_format(uint8_t event, uint32_t generation,
	uint64_t activation_epoch, const struct xpon_plan_handoff *handoffs,
	size_t count, char *packet, size_t capacity);
int xpon_wan_validate_reply(const char *reply, size_t reply_length,
	uint8_t event, uint32_t generation, uint64_t activation_epoch,
	size_t count);
int xpon_wan_notify(const char *socket_path, uint8_t event,
	uint32_t generation, uint64_t activation_epoch,
	const struct xpon_plan_handoff *handoffs, size_t count);
int xpon_wan_preflight(const char *socket_path,
	struct xpon_wan_identity *identity);

#endif
