/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPON_WAN_CORE_H
#define XPON_WAN_CORE_H

#include "xpon_wan_contract.h"

struct xw_backend_ops {
	/* Reserve snapshot-wide local selectors without publishing them. */
	int (*reserve)(void *context, const struct xw_snapshot *snapshot,
		       char error[XW_ERROR_LEN]);
	void (*finish_reservation)(void *context, bool publish);
	int (*validate)(void *context, const struct xw_service *service,
			char error[XW_ERROR_LEN]);
	int (*activate)(void *context, const struct xw_service *service,
			char error[XW_ERROR_LEN]);
	int (*deactivate)(void *context, const struct xw_service *service,
			  char error[XW_ERROR_LEN]);
	int (*verify)(void *context, const struct xw_service *service,
		      bool expected_active, char error[XW_ERROR_LEN]);
	/*
	 * cleanup() may own and verify the complete xpsXXXXXXXX/netifd namespace.
	 * An
	 * authoritative cleanup makes the redundant per-service FENCE pass both
	 * unnecessary and harmful to a bounded multi-service transaction.
	 */
	bool cleanup_authoritative;
	int (*cleanup)(void *context, char error[XW_ERROR_LEN]);
	/* Drop local auto-policy bindings only after a successful terminal FENCE. */
	void (*forget)(void *context);
};

struct xw_core {
	const struct xw_backend_ops *ops;
	void *backend_context;
	struct xw_snapshot staged;
	struct xw_snapshot active;
	struct xw_snapshot suspended;
	bool has_staged;
	bool has_active;
	bool has_suspended;
	bool has_reservation;
	bool degraded;
	bool has_watermark;
	uint64_t watermark_generation;
	uint64_t watermark_epoch;
};

void xw_core_init(struct xw_core *core, const struct xw_backend_ops *ops,
		  void *backend_context);
int xw_core_prepare(struct xw_core *core, const struct xw_snapshot *snapshot,
		    char error[XW_ERROR_LEN]);
int xw_core_commit(struct xw_core *core, const struct xw_snapshot *snapshot,
		   char error[XW_ERROR_LEN]);
int xw_core_abort(struct xw_core *core, const struct xw_snapshot *snapshot,
		  char error[XW_ERROR_LEN]);
int xw_core_fence(struct xw_core *core, const struct xw_snapshot *snapshot,
		  char error[XW_ERROR_LEN]);
int xw_core_suspend(struct xw_core *core, const struct xw_snapshot *snapshot,
		    char error[XW_ERROR_LEN]);
int xw_core_resume(struct xw_core *core, const struct xw_snapshot *snapshot,
		   char error[XW_ERROR_LEN]);
/* Persistence/crash helpers; never accept an arbitrary producer replay. */
int xw_core_restore_active(struct xw_core *core,
			   const struct xw_snapshot *snapshot,
			   char error[XW_ERROR_LEN]);
int xw_core_seed_suspended(struct xw_core *core,
			   const struct xw_snapshot *snapshot,
			   char error[XW_ERROR_LEN]);
int xw_core_seed_watermark(struct xw_core *core, uint64_t generation,
			   uint64_t activation_epoch,
			   char error[XW_ERROR_LEN]);

#endif
