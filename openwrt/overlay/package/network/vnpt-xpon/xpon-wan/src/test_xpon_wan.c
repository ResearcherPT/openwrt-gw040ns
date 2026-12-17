/* SPDX-License-Identifier: GPL-2.0-only */
#include "xpon_wan_contract.h"
#include "xpon_wan_core.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

struct fake_backend {
	uint32_t active[XW_MAX_SERVICES];
	size_t active_count;
	uint32_t fail_activate;
	uint32_t fail_activate_after_mutation;
	uint32_t fail_deactivate;
	uint32_t fail_deactivate_after_mutation;
	uint32_t fail_verify;
};

static bool fake_has(const struct fake_backend *fake, uint32_t service_id)
{
	size_t index;

	for (index = 0; index < fake->active_count; index++) {
		if (fake->active[index] == service_id)
			return true;
	}
	return false;
}

static int fake_validate(void *context, const struct xw_service *service,
			 char error[XW_ERROR_LEN])
{
	(void)context;
	if (service->owner == XW_OWNER_PPTP && service->port == 4) {
		snprintf(error, XW_ERROR_LEN, "lan4 not allow-listed");
		return -EACCES;
	}
	return 0;
}

static int fake_reserve(void *context, const struct xw_snapshot *snapshot,
			char error[XW_ERROR_LEN])
{
	(void)context;
	(void)snapshot;
	(void)error;
	return 0;
}

static void fake_finish_reservation(void *context, bool publish)
{
	(void)context;
	(void)publish;
}

static int fake_activate(void *context, const struct xw_service *service,
			 char error[XW_ERROR_LEN])
{
	struct fake_backend *fake = context;

	if (service->service_id == fake->fail_activate) {
		snprintf(error, XW_ERROR_LEN, "injected activate failure");
		return -EIO;
	}
	if (fake_has(fake, service->service_id))
		return 0;
	assert(fake->active_count < XW_MAX_SERVICES);
	fake->active[fake->active_count++] = service->service_id;
	if (service->service_id == fake->fail_activate_after_mutation) {
		snprintf(error, XW_ERROR_LEN,
			 "injected post-mutation activate failure");
		return -EIO;
	}
	return 0;
}

static int fake_deactivate(void *context, const struct xw_service *service,
			   char error[XW_ERROR_LEN])
{
	struct fake_backend *fake = context;
	size_t index;

	if (service->service_id == fake->fail_deactivate) {
		snprintf(error, XW_ERROR_LEN, "injected deactivate failure");
		return -EIO;
	}
	for (index = 0; index < fake->active_count; index++) {
		if (fake->active[index] != service->service_id)
			continue;
		memmove(&fake->active[index], &fake->active[index + 1],
			(fake->active_count - index - 1) *
			sizeof(fake->active[0]));
		fake->active_count--;
		if (service->service_id ==
		    fake->fail_deactivate_after_mutation) {
			snprintf(error, XW_ERROR_LEN,
				 "injected post-mutation deactivate failure");
			return -EIO;
		}
		break;
	}
	return 0;
}

static int fake_verify(void *context, const struct xw_service *service,
		       bool expected_active, char error[XW_ERROR_LEN])
{
	struct fake_backend *fake = context;

	if (service->service_id == fake->fail_verify) {
		snprintf(error, XW_ERROR_LEN,
			 "injected state verification failure");
		return -EIO;
	}
	if (fake_has(fake, service->service_id) == expected_active)
		return 0;
	snprintf(error, XW_ERROR_LEN, "fake state verification failed");
	return -EIO;
}

static int fake_cleanup(void *context, char error[XW_ERROR_LEN])
{
	(void)context;
	(void)error;
	return 0;
}

static const struct xw_backend_ops fake_ops = {
	.reserve = fake_reserve,
	.finish_reservation = fake_finish_reservation,
	.validate = fake_validate,
	.activate = fake_activate,
	.deactivate = fake_deactivate,
	.verify = fake_verify,
	.cleanup = fake_cleanup,
};

static struct xw_snapshot parse(const char *packet)
{
	struct xw_snapshot snapshot;
	char error[XW_ERROR_LEN] = "";

	assert(!xw_snapshot_parse(packet, strlen(packet), &snapshot, error));
	return snapshot;
}

static struct xw_snapshot event_copy(const struct xw_snapshot *source,
				     enum xw_event event)
{
	struct xw_snapshot copy = *source;

	copy.event = event;
	return copy;
}

static void test_contract(void)
{
	const char *packet =
		"XPON-WAN/1 PREPARE 42 7 2\n"
		"SERVICE 00112233 VEIP 0\n"
		"SERVICE 89abcdef PPTP 2\n"
		"END\n";
	struct xw_snapshot snapshot = parse(packet);
	struct xw_snapshot roundtrip;
	char output[XW_MAX_PACKET];
	char error[XW_ERROR_LEN] = "";
	int length;

	assert(snapshot.generation == 42);
	assert(snapshot.activation_epoch == 7);
	assert(snapshot.service_count == 2);
	assert(!strcmp(snapshot.service[0].device, "xps00112233"));
	assert(snapshot.service[1].owner == XW_OWNER_PPTP);
	length = xw_snapshot_format(&snapshot, output, sizeof(output));
	assert(length == (int)strlen(packet));
	assert(!memcmp(output, packet, (size_t)length));
	assert(!xw_snapshot_parse(output, (size_t)length, &roundtrip, error));
	assert(xw_snapshot_equal(&snapshot, &roundtrip, true));

	assert(xw_snapshot_parse(
		"XPON-WAN/1 PREPARE 1 1 1\n"
		"SERVICE 89ABCDEF VEIP 0\nEND\n",
		strlen("XPON-WAN/1 PREPARE 1 1 1\n"
		       "SERVICE 89ABCDEF VEIP 0\nEND\n"),
		&roundtrip, error) == -EINVAL);
	assert(xw_snapshot_parse(
		"XPON-WAN/1  PREPARE 1 1 0\nEND\n",
		strlen("XPON-WAN/1  PREPARE 1 1 0\nEND\n"),
		&roundtrip, error) == -EINVAL);
	/* Firewall zone is intentionally absent from the producer ABI. */
	assert(xw_snapshot_parse(
		"XPON-WAN/1 PREPARE 1 1 1\n"
		"SERVICE 00000001 VEIP 0 wan\nEND\n",
		strlen("XPON-WAN/1 PREPARE 1 1 1\n"
		       "SERVICE 00000001 VEIP 0 wan\nEND\n"),
		&roundtrip, error) == -EINVAL);
	assert(xw_snapshot_parse(
		"XPON-WAN/1 PREPARE 1 1 2\n"
		"SERVICE 00000002 VEIP 0\n"
		"SERVICE 00000001 VEIP 0\nEND\n",
		strlen("XPON-WAN/1 PREPARE 1 1 2\n"
		       "SERVICE 00000002 VEIP 0\n"
		       "SERVICE 00000001 VEIP 0\nEND\n"),
		&roundtrip, error) == -EINVAL);
	assert(xw_snapshot_parse(
		"XPON-WAN/1 SUSPEND 1 1 1\n"
		"SERVICE 00000001 VEIP 0\nEND\n",
		strlen("XPON-WAN/1 SUSPEND 1 1 1\n"
		       "SERVICE 00000001 VEIP 0\nEND\n"),
		&roundtrip, error) == -EINVAL);
	roundtrip = event_copy(&snapshot, XW_EVENT_RECOVER);
	length = xw_snapshot_format(&roundtrip, output, sizeof(output));
	assert(length > 0);
	assert(!xw_snapshot_parse(output, (size_t)length, &roundtrip, error));
	assert(roundtrip.event == XW_EVENT_RECOVER);
}

static void test_transaction_and_idempotence(void)
{
	struct fake_backend fake = {};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot prepare = parse(
		"XPON-WAN/1 PREPARE 1 10 1\n"
		"SERVICE 00000001 VEIP 0\nEND\n");
	struct xw_snapshot commit = event_copy(&prepare, XW_EVENT_COMMIT);

	xw_core_init(&core, &fake_ops, &fake);
	assert(!xw_core_prepare(&core, &prepare, error));
	assert(!xw_core_commit(&core, &commit, error));
	assert(fake.active_count == 1 && fake_has(&fake, 1));
	/* A lost COMMIT reply can be verified without restaging or mutating. */
	assert(!xw_core_commit(&core, &commit, error));
	assert(fake.active_count == 1);

	assert(!xw_core_prepare(&core, &prepare, error));
	assert(!xw_core_commit(&core, &commit, error));
	assert(fake.active_count == 1);
}

static void test_activation_rollback(void)
{
	struct fake_backend fake = {};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot initial = parse(
		"XPON-WAN/1 PREPARE 1 10 1\n"
		"SERVICE 00000001 VEIP 0\nEND\n");
	struct xw_snapshot next = parse(
		"XPON-WAN/1 PREPARE 2 10 3\n"
		"SERVICE 00000001 VEIP 0\n"
		"SERVICE 00000002 VEIP 0\n"
		"SERVICE 00000003 VEIP 0\nEND\n");
	struct xw_snapshot commit;

	xw_core_init(&core, &fake_ops, &fake);
	commit = event_copy(&initial, XW_EVENT_COMMIT);
	assert(!xw_core_prepare(&core, &initial, error));
	assert(!xw_core_commit(&core, &commit, error));

	fake.fail_activate = 3;
	commit = event_copy(&next, XW_EVENT_COMMIT);
	assert(!xw_core_prepare(&core, &next, error));
	assert(xw_core_commit(&core, &commit, error) == -EIO);
	assert(fake.active_count == 1 && fake_has(&fake, 1));
	assert(core.active.generation == 1);
}

static void test_removal_rollback(void)
{
	struct fake_backend fake = {};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot initial = parse(
		"XPON-WAN/1 PREPARE 1 10 3\n"
		"SERVICE 00000001 VEIP 0\n"
		"SERVICE 00000002 VEIP 0\n"
		"SERVICE 00000003 VEIP 0\nEND\n");
	struct xw_snapshot next = parse(
		"XPON-WAN/1 PREPARE 2 10 1\n"
		"SERVICE 00000001 VEIP 0\nEND\n");
	struct xw_snapshot commit;

	xw_core_init(&core, &fake_ops, &fake);
	commit = event_copy(&initial, XW_EVENT_COMMIT);
	assert(!xw_core_prepare(&core, &initial, error));
	assert(!xw_core_commit(&core, &commit, error));

	fake.fail_deactivate = 3;
	commit = event_copy(&next, XW_EVENT_COMMIT);
	assert(!xw_core_prepare(&core, &next, error));
	assert(xw_core_commit(&core, &commit, error) == -EIO);
	assert(fake.active_count == 3);
	assert(fake_has(&fake, 1) && fake_has(&fake, 2) &&
	       fake_has(&fake, 3));
	assert(core.active.generation == 1);
	/* The failed remove did not mutate service 3 and readback proves the
	 * complete old graph is still active.  A rejected mutation is an error to
	 * the candidate transaction, not a reason to poison the proven WAN. */
	assert(!core.degraded);
}

static void test_new_epoch_fails_closed(void)
{
	struct fake_backend fake = {};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot initial = parse(
		"XPON-WAN/1 PREPARE 9 10 1\n"
		"SERVICE 00000001 VEIP 0\nEND\n");
	struct xw_snapshot next = parse(
		"XPON-WAN/1 PREPARE 1 11 1\n"
		"SERVICE 00000002 VEIP 0\nEND\n");
	struct xw_snapshot commit;

	xw_core_init(&core, &fake_ops, &fake);
	commit = event_copy(&initial, XW_EVENT_COMMIT);
	assert(!xw_core_prepare(&core, &initial, error));
	assert(!xw_core_commit(&core, &commit, error));

	fake.fail_activate = 2;
	commit = event_copy(&next, XW_EVENT_COMMIT);
	assert(!xw_core_prepare(&core, &next, error));
	assert(xw_core_commit(&core, &commit, error) == -EIO);
	assert(fake.active_count == 0);
	assert(core.degraded);
}

static void test_post_mutation_compensation(void)
{
	struct fake_backend fake = {
		.fail_activate_after_mutation = 2,
	};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot prepare = parse(
		"XPON-WAN/1 PREPARE 1 1 1\n"
		"SERVICE 00000002 VEIP 0\nEND\n");
	struct xw_snapshot commit = event_copy(&prepare, XW_EVENT_COMMIT);

	xw_core_init(&core, &fake_ops, &fake);
	assert(!xw_core_prepare(&core, &prepare, error));
	assert(xw_core_commit(&core, &commit, error) == -EIO);
	assert(fake.active_count == 0);
	assert(!core.degraded);

	memset(&fake, 0, sizeof(fake));
	xw_core_init(&core, &fake_ops, &fake);
	fake.fail_verify = 2;
	assert(!xw_core_prepare(&core, &prepare, error));
	assert(xw_core_commit(&core, &commit, error) == -EIO);
	assert(core.degraded);
}

static void test_policy_and_abort(void)
{
	struct fake_backend fake = {};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot denied = parse(
		"XPON-WAN/1 PREPARE 1 1 1\n"
		"SERVICE 00000001 PPTP 4\nEND\n");
	struct xw_snapshot allowed = parse(
		"XPON-WAN/1 PREPARE 2 1 1\n"
		"SERVICE 00000002 PPTP 2\nEND\n");
	struct xw_snapshot abort = {
		.event = XW_EVENT_ABORT,
		.generation = 2,
		.activation_epoch = 1,
	};

	xw_core_init(&core, &fake_ops, &fake);
	assert(xw_core_prepare(&core, &denied, error) == -EACCES);
	assert(!xw_core_prepare(&core, &allowed, error));
	assert(core.has_staged);
	assert(!xw_core_abort(&core, &abort, error));
	assert(!core.has_staged);
}

static void test_degraded_requires_fence(void)
{
	struct fake_backend fake = {};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot prepare = parse(
		"XPON-WAN/1 PREPARE 1 1 0\nEND\n");
	struct xw_snapshot fence = {
		.event = XW_EVENT_FENCE,
	};

	xw_core_init(&core, &fake_ops, &fake);
	core.degraded = true;
	assert(xw_core_prepare(&core, &prepare, error) == -EIO);
	assert(!xw_core_fence(&core, &fence, error));
	assert(!core.degraded);
	assert(!xw_core_prepare(&core, &prepare, error));
}

static void test_suspend_recover_and_terminal_fence(void)
{
	struct fake_backend fake = {};
	struct xw_core core;
	char error[XW_ERROR_LEN] = "";
	struct xw_snapshot prepare = parse(
		"XPON-WAN/1 PREPARE 7 20 1\n"
		"SERVICE 00000001 VEIP 0\nEND\n");
	struct xw_snapshot commit = event_copy(&prepare, XW_EVENT_COMMIT);
	struct xw_snapshot recover = event_copy(&prepare, XW_EVENT_RECOVER);
	struct xw_snapshot suspend = {
		.event = XW_EVENT_SUSPEND,
		.generation = 7,
		.activation_epoch = 20,
	};
	struct xw_snapshot fence = {
		.event = XW_EVENT_FENCE,
		.generation = 7,
		.activation_epoch = 20,
	};

	xw_core_init(&core, &fake_ops, &fake);
	assert(!xw_core_prepare(&core, &prepare, error));
	assert(!xw_core_commit(&core, &commit, error));
	assert(!xw_core_suspend(&core, &suspend, error));
	assert(!core.has_active && core.has_suspended);
	assert(fake.active_count == 0);
	assert(xw_core_prepare(&core, &prepare, error) == -EBUSY);
	assert(!xw_core_suspend(&core, &suspend, error));
	assert(!xw_core_resume(&core, &recover, error));
	assert(core.has_active && !core.has_suspended);
	assert(fake.active_count == 1);
	/* A lost RECOVER reply is retried without flapping an active handoff. */
	assert(!xw_core_resume(&core, &recover, error));
	assert(fake.active_count == 1);
	assert(!xw_core_suspend(&core, &suspend, error));
	assert(!xw_core_fence(&core, &fence, error));
	assert(!core.has_active && !core.has_suspended);
	assert(xw_core_resume(&core, &recover, error) == -EPROTO);
	assert(xw_core_prepare(&core, &prepare, error) == -ESTALE);
}

int main(void)
{
	test_contract();
	test_transaction_and_idempotence();
	test_activation_rollback();
	test_removal_rollback();
	test_new_epoch_fails_closed();
	test_post_mutation_compensation();
	test_policy_and_abort();
	test_degraded_requires_fence();
	test_suspend_recover_and_terminal_fence();
	puts("xpon-wan unit tests: OK");
	return 0;
}
