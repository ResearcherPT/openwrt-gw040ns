/* SPDX-License-Identifier: GPL-2.0-only */
#include "xpon_wan_core.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static void xw_advance_watermark(struct xw_core *core, uint64_t generation,
				 uint64_t activation_epoch);

static void xw_copy_active(struct xw_core *core,
			   const struct xw_snapshot *snapshot)
{
	core->active = *snapshot;
	core->active.event = XW_EVENT_COMMIT;
	core->has_active = true;
	memset(&core->suspended, 0, sizeof(core->suspended));
	core->has_suspended = false;
	core->degraded = false;
	xw_advance_watermark(core, snapshot->generation,
			     snapshot->activation_epoch);
}

static void xw_advance_watermark(struct xw_core *core, uint64_t generation,
				 uint64_t activation_epoch)
{
	if (!activation_epoch)
		return;
	if (!core->has_watermark ||
	    activation_epoch > core->watermark_epoch ||
	    (activation_epoch == core->watermark_epoch &&
	     generation > core->watermark_generation)) {
		core->has_watermark = true;
		core->watermark_epoch = activation_epoch;
		core->watermark_generation = generation;
	}
}

int xw_core_seed_watermark(struct xw_core *core, uint64_t generation,
			   uint64_t activation_epoch,
			   char error[XW_ERROR_LEN])
{
	if (!core || !activation_epoch)
		return -EINVAL;
	if (core->has_watermark &&
	    (activation_epoch < core->watermark_epoch ||
	     (activation_epoch == core->watermark_epoch &&
	      generation < core->watermark_generation))) {
		snprintf(error, XW_ERROR_LEN, "stale runtime watermark");
		return -ESTALE;
	}
	xw_advance_watermark(core, generation, activation_epoch);
	return 0;
}

void xw_core_init(struct xw_core *core, const struct xw_backend_ops *ops,
		  void *backend_context)
{
	memset(core, 0, sizeof(*core));
	core->ops = ops;
	core->backend_context = backend_context;
}

static int xw_validate_services(struct xw_core *core,
				const struct xw_snapshot *snapshot,
				char error[XW_ERROR_LEN])
{
	size_t index;
	int ret;

	if (!core->ops || !core->ops->reserve ||
	    !core->ops->finish_reservation || !core->ops->validate ||
	    !core->ops->activate ||
	    !core->ops->deactivate || !core->ops->verify ||
	    !core->ops->cleanup)
		return -EINVAL;
	for (index = 0; index < snapshot->service_count; index++) {
		ret = core->ops->validate(core->backend_context,
					  &snapshot->service[index], error);
		if (ret)
			return ret;
	}
	return 0;
}

static void xw_finish_reservation(struct xw_core *core, bool publish)
{
	if (!core->has_reservation)
		return;
	core->ops->finish_reservation(core->backend_context, publish);
	core->has_reservation = false;
}

static int xw_reserve_and_validate(struct xw_core *core,
				   const struct xw_snapshot *snapshot,
				   char error[XW_ERROR_LEN])
{
	int ret;

	if (core->has_reservation) {
		snprintf(error, XW_ERROR_LEN,
			 "another local policy reservation is active");
		return -EBUSY;
	}
	if (!core->ops || !core->ops->reserve ||
	    !core->ops->finish_reservation)
		return -EINVAL;
	ret = core->ops->reserve(core->backend_context, snapshot, error);
	if (ret)
		return ret;
	core->has_reservation = true;
	ret = xw_validate_services(core, snapshot, error);
	if (ret)
		xw_finish_reservation(core, false);
	return ret;
}

int xw_core_prepare(struct xw_core *core, const struct xw_snapshot *snapshot,
		    char error[XW_ERROR_LEN])
{
	int ret;

	if (!core || !snapshot || snapshot->event != XW_EVENT_PREPARE)
		return -EINVAL;
	if (core->degraded) {
		snprintf(error, XW_ERROR_LEN,
			 "adapter is degraded; FENCE is required");
		return -EIO;
	}
	if (!snapshot->activation_epoch) {
		snprintf(error, XW_ERROR_LEN, "activation epoch must be non-zero");
		return -EINVAL;
	}
	if (core->has_watermark &&
	    (snapshot->activation_epoch < core->watermark_epoch ||
	     (snapshot->activation_epoch == core->watermark_epoch &&
	      snapshot->generation < core->watermark_generation))) {
		snprintf(error, XW_ERROR_LEN, "stale epoch or generation");
		return -ESTALE;
	}
	/*
	 * A FENCE watermark means that exact generation was deliberately made
	 * inactive.  With no active/staged graph, accepting it again would let a
	 * delayed PREPARE resurrect resources after LOS, reset or crash cleanup.
	 * An active graph may still receive an idempotent equal-generation replay;
	 * its full snapshot equality is checked below.
	 */
	if (core->has_suspended) {
		snprintf(error, XW_ERROR_LEN,
			 "WAN graph is suspended; RECOVER or FENCE is required");
		return -EBUSY;
	}
	if (core->has_watermark && !core->has_active && !core->has_staged &&
	    !core->has_suspended &&
	    snapshot->activation_epoch == core->watermark_epoch &&
	    snapshot->generation == core->watermark_generation) {
		snprintf(error, XW_ERROR_LEN,
			 "fenced generation cannot be replayed");
		return -ESTALE;
	}
	if (core->has_staged) {
		struct xw_snapshot staged = core->staged;

		staged.event = XW_EVENT_PREPARE;
		if (!xw_snapshot_equal(&staged, snapshot, true)) {
			snprintf(error, XW_ERROR_LEN,
				 "another transaction is already staged");
			return -EBUSY;
		}
		if (!core->has_reservation)
			return xw_reserve_and_validate(core, snapshot, error);
		return 0;
	}
	if (core->has_active &&
	    snapshot->activation_epoch == core->active.activation_epoch) {
		if (snapshot->generation < core->active.generation) {
			snprintf(error, XW_ERROR_LEN, "stale generation");
			return -ESTALE;
		}
		if (snapshot->generation == core->active.generation) {
			struct xw_snapshot active = core->active;

			active.event = XW_EVENT_PREPARE;
			if (!xw_snapshot_equal(&active, snapshot, true)) {
				snprintf(error, XW_ERROR_LEN,
					 "generation collision");
				return -EEXIST;
			}
		}
	}
	ret = xw_reserve_and_validate(core, snapshot, error);
	if (ret)
		return ret;
	core->staged = *snapshot;
	core->has_staged = true;
	return 0;
}

static const struct xw_service *
xw_find_service(const struct xw_snapshot *snapshot, uint32_t service_id)
{
	size_t index;

	for (index = 0; index < snapshot->service_count; index++) {
		if (snapshot->service[index].service_id == service_id)
			return &snapshot->service[index];
	}
	return NULL;
}

static bool xw_service_equal(const struct xw_service *left,
			     const struct xw_service *right)
{
	return left && right && left->service_id == right->service_id &&
	       left->owner == right->owner && left->port == right->port;
}

static int xw_deactivate_checked(struct xw_core *core,
				 const struct xw_service *service,
				 char error[XW_ERROR_LEN])
{
	char mutation_error[XW_ERROR_LEN] = "";
	int mutation_ret;
	int verify_ret;

	mutation_ret = core->ops->deactivate(core->backend_context, service,
					     mutation_error);
	verify_ret = core->ops->verify(core->backend_context, service, false,
				      error);
	if (!verify_ret)
		return 0;
	core->degraded = true;
	if (mutation_ret && mutation_error[0])
		snprintf(error, XW_ERROR_LEN, "%s", mutation_error);
	return mutation_ret ? mutation_ret : verify_ret;
}

static int xw_activate_checked(struct xw_core *core,
			       const struct xw_service *service,
			       char error[XW_ERROR_LEN])
{
	char ignored[XW_ERROR_LEN] = "";
	int ret;

	ret = core->ops->activate(core->backend_context, service, error);
	if (!ret)
		ret = core->ops->verify(core->backend_context, service, true,
					error);
	if (!ret)
		return 0;

	/*
	 * An activate error may be post-mutation.  Always compensate the
	 * failing operation itself, not only the operations before it, and
	 * mark degraded unless the inactive state can be proven.
	 */
	core->ops->deactivate(core->backend_context, service, ignored);
	if (core->ops->verify(core->backend_context, service, false, ignored))
		core->degraded = true;
	return ret;
}

static int xw_remove_all(struct xw_core *core,
			 const struct xw_snapshot *snapshot,
			 char error[XW_ERROR_LEN])
{
	size_t index = snapshot->service_count;
	int first_error = 0;
	char local_error[XW_ERROR_LEN] = "";

	while (index) {
		int ret;

		index--;
		ret = xw_deactivate_checked(core, &snapshot->service[index],
					   local_error);
		if (ret && !first_error) {
			first_error = ret;
			snprintf(error, XW_ERROR_LEN, "%s",
				 local_error[0] ? local_error :
				 "backend deactivate failed");
		}
	}
	return first_error;
}

static int xw_activate_all(struct xw_core *core,
			   const struct xw_snapshot *snapshot,
			   char error[XW_ERROR_LEN])
{
	size_t index;
	int ret;

	for (index = 0; index < snapshot->service_count; index++) {
		ret = xw_activate_checked(core, &snapshot->service[index],
					 error);
		if (ret) {
			char ignored[XW_ERROR_LEN] = "";

			while (index) {
				index--;
				if (xw_deactivate_checked(
					    core, &snapshot->service[index],
					    ignored))
					core->degraded = true;
			}
			return ret;
		}
	}
	return 0;
}

static int xw_verify_all_active(struct xw_core *core,
				const struct xw_snapshot *snapshot,
				char error[XW_ERROR_LEN])
{
	size_t index;
	int ret;

	for (index = 0; index < snapshot->service_count; index++) {
		ret = core->ops->verify(core->backend_context,
					&snapshot->service[index], true, error);
		if (ret) {
			core->degraded = true;
			return ret;
		}
	}
	return 0;
}

static int xw_reconcile_same_epoch(struct xw_core *core,
				    const struct xw_snapshot *next,
				    char error[XW_ERROR_LEN])
{
	const struct xw_snapshot *old = &core->active;
	const struct xw_service *match;
	size_t added[XW_MAX_SERVICES];
	size_t removed[XW_MAX_SERVICES];
	size_t added_count = 0;
	size_t removed_count = 0;
	size_t index;
	int ret;
	bool rollback_proven = true;
	char ignored[XW_ERROR_LEN] = "";

	for (index = 0; index < next->service_count; index++) {
		match = xw_find_service(old, next->service[index].service_id);
		if (match && !xw_service_equal(match, &next->service[index])) {
			snprintf(error, XW_ERROR_LEN,
				 "service id collision %08x",
				 next->service[index].service_id);
			return -EEXIST;
		}
		if (!match) {
			ret = xw_activate_checked(core, &next->service[index],
						 error);
			if (ret)
				goto rollback_added;
			added[added_count++] = index;
		}
	}

	for (index = 0; index < old->service_count; index++) {
		if (xw_find_service(next, old->service[index].service_id))
			continue;
		ret = xw_deactivate_checked(core, &old->service[index],
					   error);
		if (ret)
			goto rollback_removed;
		removed[removed_count++] = index;
	}
	/* Unchanged handoffs can disappear asynchronously on LOS. */
	ret = xw_verify_all_active(core, next, error);
	if (ret)
		goto rollback_removed;
	return 0;

rollback_removed:
	while (removed_count) {
		removed_count--;
		if (xw_activate_checked(
			    core, &old->service[removed[removed_count]], ignored))
			rollback_proven = false;
	}
rollback_added:
	while (added_count) {
		added_count--;
		if (xw_deactivate_checked(
			    core, &next->service[added[added_count]], ignored))
			rollback_proven = false;
	}
	/* A deactivate error often means the old handoff simply remained active.
	 * Prove both halves of the pre-COMMIT state after compensation: every
	 * service absent from the old graph must be inactive (including the exact
	 * activation which originally failed), then every old service must be
	 * active.  This avoids both a leaked new handoff and poisoning a healthy
	 * old WAN solely because one removal was rejected before mutation. */
	for (index = 0; rollback_proven && index < next->service_count; index++) {
		if (xw_find_service(old, next->service[index].service_id))
			continue;
		if (core->ops->verify(core->backend_context,
				      &next->service[index], false, ignored))
			rollback_proven = false;
	}
	if (rollback_proven) {
		core->degraded = false;
		if (xw_verify_all_active(core, old, ignored))
			rollback_proven = false;
	}
	if (!rollback_proven)
		core->degraded = true;
	return ret;
}

int xw_core_commit(struct xw_core *core, const struct xw_snapshot *snapshot,
		   char error[XW_ERROR_LEN])
{
	struct xw_snapshot expected;
	int ret;

	if (!core || !snapshot || snapshot->event != XW_EVENT_COMMIT)
		return -EINVAL;
	if (core->degraded) {
		snprintf(error, XW_ERROR_LEN,
			 "uncertain WAN mutation requires terminal FENCE");
		return -EIO;
	}
	if (!core->has_staged) {
		if (core->has_active) {
			expected = core->active;
			expected.event = XW_EVENT_COMMIT;
			if (xw_snapshot_equal(&expected, snapshot, true))
				return xw_verify_all_active(core, &core->active,
							    error);
		}
		snprintf(error, XW_ERROR_LEN, "COMMIT without PREPARE");
		return -EPROTO;
	}
	expected = core->staged;
	expected.event = XW_EVENT_COMMIT;
	if (!xw_snapshot_equal(&expected, snapshot, true)) {
		snprintf(error, XW_ERROR_LEN, "COMMIT differs from PREPARE");
		return -EPROTO;
	}

	if (core->has_active &&
	    xw_snapshot_equal(&core->active, snapshot, false)) {
		/*
		 * A duplicate COMMIT can arrive after LOS made netifd remove a
		 * dynamic interface.  Snapshot equality proves intent, not runtime;
		 * never ACK the replay until carrier and every owned handoff verify.
		 */
		ret = xw_verify_all_active(core, &core->active, error);
		if (ret) {
			xw_finish_reservation(core, false);
			return ret;
		}
		xw_finish_reservation(core, true);
		core->has_staged = false;
		return 0;
	}

	if (!core->has_active) {
		ret = xw_activate_all(core, snapshot, error);
		if (ret) {
			xw_finish_reservation(core, false);
			return ret;
		}
	} else if (core->active.activation_epoch !=
		   snapshot->activation_epoch) {
		/*
		 * Resources from a previous activation epoch must never be
		 * replayed after PON reset.  Fence them before activating the
		 * new epoch; an error leaves the adapter deliberately fenced.
		 */
		ret = xw_remove_all(core, &core->active, error);
		if (ret) {
			xw_finish_reservation(core, false);
			core->degraded = true;
			return ret;
		}
		core->has_active = false;
		ret = xw_activate_all(core, snapshot, error);
		if (ret) {
			xw_finish_reservation(core, false);
			core->degraded = true;
			return ret;
		}
	} else {
		ret = xw_reconcile_same_epoch(core, snapshot, error);
		if (ret) {
			xw_finish_reservation(core, false);
			return ret;
		}
	}

	xw_finish_reservation(core, true);
	xw_copy_active(core, snapshot);
	core->has_staged = false;
	return 0;
}

int xw_core_abort(struct xw_core *core, const struct xw_snapshot *snapshot,
		  char error[XW_ERROR_LEN])
{
	if (!core || !snapshot || snapshot->event != XW_EVENT_ABORT)
		return -EINVAL;
	if (core->degraded) {
		snprintf(error, XW_ERROR_LEN,
			 "uncertain WAN mutation requires FENCE, not ABORT");
		return -EIO;
	}
	if (!core->has_staged)
		return 0;
	if (snapshot->generation != core->staged.generation ||
	    snapshot->activation_epoch != core->staged.activation_epoch) {
		snprintf(error, XW_ERROR_LEN, "ABORT does not match PREPARE");
		return -EPROTO;
	}
	xw_finish_reservation(core, false);
	core->has_staged = false;
	return 0;
}

int xw_core_fence(struct xw_core *core, const struct xw_snapshot *snapshot,
		  char error[XW_ERROR_LEN])
{
	struct xw_snapshot staged;
	struct xw_snapshot suspended;
	bool had_staged;
	bool had_suspended;
	bool namespace_closed = false;
	char local_error[XW_ERROR_LEN] = "";
	int first_error = 0;
	int ret;

	if (!core || !snapshot || snapshot->event != XW_EVENT_FENCE)
		return -EINVAL;
	staged = core->staged;
	suspended = core->suspended;
	had_staged = core->has_staged;
	had_suspended = core->has_suspended;
	xw_finish_reservation(core, false);
	core->has_staged = false;
	/*
	 * A failed COMMIT can leave a compensated-but-unproven resource from
	 * the staged graph while `active` still describes the previous graph
	 * (or no graph).  FENCE therefore tears down the union.  Operations
	 * are idempotent, so overlap between staged and active is deliberate.
	 * Global cleanup runs first because only FENCE owns the complete xps*
	 * namespace; ordinary per-service rollback must not detach an unknown
	 * bridge master.  A backend which cannot make that sweep authoritative
	 * falls back to per-service calls over the known union.
	 */
	ret = core->ops && core->ops->cleanup ?
		core->ops->cleanup(core->backend_context, local_error) : -EINVAL;
	if (ret) {
		first_error = ret;
		snprintf(error, XW_ERROR_LEN, "%s",
			 local_error[0] ? local_error :
			 "global WAN cleanup failed");
	} else if (core->ops->cleanup_authoritative) {
		/* The backend proved that every owned dynamic object and every
		 * service handoff is closed.  Repeating per-service remove/status
		 * cycles only consumes the bounded FENCE budget and cannot add proof. */
		namespace_closed = true;
	}
	if (!namespace_closed && had_staged) {
		local_error[0] = '\0';
		ret = xw_remove_all(core, &staged, local_error);
		if (ret && !first_error) {
			first_error = ret;
			snprintf(error, XW_ERROR_LEN, "%s",
				 local_error[0] ? local_error :
				 "staged graph fence failed");
		}
	}
	if (!namespace_closed && core->has_active) {
		local_error[0] = '\0';
		ret = xw_remove_all(core, &core->active, local_error);
		if (ret && !first_error) {
			first_error = ret;
			snprintf(error, XW_ERROR_LEN, "%s",
				 local_error[0] ? local_error :
				 "active graph fence failed");
		}
	}
	if (!namespace_closed && had_suspended) {
		local_error[0] = '\0';
		ret = xw_remove_all(core, &suspended, local_error);
		if (ret && !first_error) {
			first_error = ret;
			snprintf(error, XW_ERROR_LEN, "%s",
				 local_error[0] ? local_error :
				 "suspended graph fence failed");
		}
	}
	if (first_error) {
		core->staged = staged;
		core->has_staged = had_staged;
		core->suspended = suspended;
		core->has_suspended = had_suspended;
		core->degraded = true;
		return first_error;
	}
	if (had_staged)
		xw_advance_watermark(core, staged.generation,
				     staged.activation_epoch);
	if (core->has_active)
		xw_advance_watermark(core, core->active.generation,
				     core->active.activation_epoch);
	if (had_suspended)
		xw_advance_watermark(core, suspended.generation,
				     suspended.activation_epoch);
	xw_advance_watermark(core, snapshot->generation,
			     snapshot->activation_epoch);
	memset(&core->staged, 0, sizeof(core->staged));
	memset(&core->active, 0, sizeof(core->active));
	memset(&core->suspended, 0, sizeof(core->suspended));
	core->has_active = false;
	core->has_suspended = false;
	core->degraded = false;
	if (core->ops->forget)
		core->ops->forget(core->backend_context);
	return 0;
}

int xw_core_suspend(struct xw_core *core, const struct xw_snapshot *snapshot,
		    char error[XW_ERROR_LEN])
{
	int ret;

	if (!core || !snapshot || snapshot->event != XW_EVENT_SUSPEND)
		return -EINVAL;
	if (core->degraded) {
		snprintf(error, XW_ERROR_LEN,
			 "uncertain WAN mutation requires terminal FENCE");
		return -EIO;
	}
	if (core->has_staged) {
		snprintf(error, XW_ERROR_LEN,
			 "cannot suspend with a staged transaction");
		return -EBUSY;
	}
	if (core->has_suspended) {
		if (snapshot->generation == core->suspended.generation &&
		    snapshot->activation_epoch ==
			core->suspended.activation_epoch) {
			/* A lost SUSPEND reply may be retried after netifd has raced
			 * with carrier loss.  Snapshot equality proves intent only;
			 * re-run the idempotent teardown and verify every handoff is
			 * still closed before acknowledging the duplicate. */
			return xw_remove_all(core, &core->suspended, error);
		}
		snprintf(error, XW_ERROR_LEN,
			 "SUSPEND does not match retained graph");
		return -ESTALE;
	}
	if (!core->has_active) {
		snprintf(error, XW_ERROR_LEN, "SUSPEND without active graph");
		return -ENOENT;
	}
	if (snapshot->generation != core->active.generation ||
	    snapshot->activation_epoch != core->active.activation_epoch) {
		snprintf(error, XW_ERROR_LEN,
			 "SUSPEND does not match active graph");
		return -ESTALE;
	}
	ret = xw_remove_all(core, &core->active, error);
	if (ret)
		return ret;
	core->suspended = core->active;
	core->suspended.event = XW_EVENT_RECOVER;
	core->has_suspended = true;
	memset(&core->active, 0, sizeof(core->active));
	core->has_active = false;
	return 0;
}

int xw_core_resume(struct xw_core *core, const struct xw_snapshot *snapshot,
		   char error[XW_ERROR_LEN])
{
	struct xw_snapshot expected;
	int ret;

	if (!core || !snapshot || snapshot->event != XW_EVENT_RECOVER)
		return -EINVAL;
	if (core->degraded) {
		snprintf(error, XW_ERROR_LEN,
			 "uncertain WAN mutation requires terminal FENCE");
		return -EIO;
	}
	if (core->has_active && !core->has_staged && !core->has_suspended) {
		expected = core->active;
		expected.event = XW_EVENT_RECOVER;
		if (!xw_snapshot_equal(&expected, snapshot, true)) {
			snprintf(error, XW_ERROR_LEN,
				 "RECOVER collides with active snapshot");
			return -EPROTO;
		}
		/* The previous RECOVER may have succeeded while its reply was
		 * lost.  Verify runtime ownership/carrier instead of requiring a
		 * second SUSPEND that would unnecessarily flap the service. */
		return xw_verify_all_active(core, &core->active, error);
	}
	if (core->has_active || core->has_staged || !core->has_suspended) {
		snprintf(error, XW_ERROR_LEN,
			 "RECOVER requires one suspended graph");
		return -EPROTO;
	}
	expected = core->suspended;
	expected.event = XW_EVENT_RECOVER;
	if (!xw_snapshot_equal(&expected, snapshot, true)) {
		snprintf(error, XW_ERROR_LEN,
			 "RECOVER differs from retained snapshot");
		return -EPROTO;
	}
	ret = xw_reserve_and_validate(core, snapshot, error);
	if (ret)
		return ret;
	ret = xw_activate_all(core, snapshot, error);
	if (ret) {
		xw_finish_reservation(core, false);
		return ret;
	}
	xw_finish_reservation(core, true);
	xw_copy_active(core, snapshot);
	return 0;
}

int xw_core_restore_active(struct xw_core *core,
			   const struct xw_snapshot *snapshot,
			   char error[XW_ERROR_LEN])
{
	int ret;

	if (!core || !snapshot || snapshot->event != XW_EVENT_COMMIT ||
	    core->has_active || core->has_staged || core->has_suspended)
		return -EINVAL;
	ret = xw_reserve_and_validate(core, snapshot, error);
	if (ret)
		return ret;
	ret = xw_activate_all(core, snapshot, error);
	if (ret) {
		xw_finish_reservation(core, false);
		return ret;
	}
	xw_finish_reservation(core, true);
	xw_copy_active(core, snapshot);
	return 0;
}

int xw_core_seed_suspended(struct xw_core *core,
			   const struct xw_snapshot *snapshot,
			   char error[XW_ERROR_LEN])
{
	int ret;

	if (!core || !snapshot ||
	    (snapshot->event != XW_EVENT_COMMIT &&
	     snapshot->event != XW_EVENT_RECOVER) ||
	    core->has_active || core->has_staged || core->has_suspended)
		return -EINVAL;
	ret = xw_reserve_and_validate(core, snapshot, error);
	if (ret)
		return ret;
	xw_finish_reservation(core, false);
	core->suspended = *snapshot;
	core->suspended.event = XW_EVENT_RECOVER;
	core->has_suspended = true;
	xw_advance_watermark(core, snapshot->generation,
			     snapshot->activation_epoch);
	return 0;
}
