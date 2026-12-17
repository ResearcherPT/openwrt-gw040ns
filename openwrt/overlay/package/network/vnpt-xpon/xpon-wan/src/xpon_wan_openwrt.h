/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPON_WAN_OPENWRT_H
#define XPON_WAN_OPENWRT_H

#include "xpon_wan_core.h"

#include <libubus.h>

#define XW_PATH_LEN 128U

struct xw_openwrt;

/*
 * A request is processed synchronously, but its work budget is owned by the
 * daemon rather than inferred from the number of services.  Every potentially
 * blocking ubus/rtnetlink operation checks this deadline before it starts.
 * The producer uses a strictly larger reply deadline, so the daemon either
 * replies or stops issuing mutations before the producer can time out.
 */
/*
 * These bounds remain below xpond's fixed reply deadlines by at least
 * 750 ms.  That margin belongs to persistence, the response write and the
 * producer; it is not consumed by service-count-dependent WAN work.
 */
#define XW_PREPARE_WORK_BUDGET_MS 1250U
#define XW_COMMIT_WORK_BUDGET_MS 3250U
#define XW_ABORT_WORK_BUDGET_MS 500U
#define XW_FENCE_WORK_BUDGET_MS 9000U
#define XW_SUSPEND_WORK_BUDGET_MS 3250U
#define XW_RECOVER_WORK_BUDGET_MS 4250U

struct xw_openwrt_config {
	bool enabled;
	char socket_path[XW_PATH_LEN];
	char snapshot_path[XW_PATH_LEN];
};

struct xw_openwrt_service_status {
	bool applied;
	bool netdev_present;
	bool admin_up;
	bool carrier;
	bool bridge_attached;
	bool main_dynamic;
	bool main_armed;
	bool main_available;
	bool ipv6_dynamic;
	bool ipv6_armed;
	bool ipv6_up;
	bool ipv6_pending;
	bool ipv6_available;
	bool netifd_up;
	bool netifd_pending;
};

int xw_openwrt_create(struct xw_openwrt **backend,
		      struct xw_openwrt_config *config,
		      char error[XW_ERROR_LEN]);
void xw_openwrt_destroy(struct xw_openwrt *backend);
const struct xw_backend_ops *xw_openwrt_ops(void);
struct ubus_context *xw_openwrt_ubus(struct xw_openwrt *backend);
int xw_openwrt_begin_request(struct xw_openwrt *backend,
			     enum xw_event event,
			     char error[XW_ERROR_LEN]);
void xw_openwrt_end_request(struct xw_openwrt *backend);
int xw_openwrt_cleanup_owned(struct xw_openwrt *backend,
			     char error[XW_ERROR_LEN]);
const char *xw_openwrt_service_mode(struct xw_openwrt *backend,
				    const struct xw_service *service);
int xw_openwrt_service_status(struct xw_openwrt *backend,
			      const struct xw_service *service,
			      struct xw_openwrt_service_status *status);

#endif
