// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "airoha_xpon_uapi.h"
#include "omci_inventory.h"
#include "omci_mib.h"
#include "xpon_provider.h"
#include "xpon_wan_client.h"

#ifndef EUCLEAN
#define EUCLEAN 117
#endif

#define MASK(index) (UINT16_C(1) << (16 - (index)))

enum fake_wan_state {
	FAKE_WAN_NONE,
	FAKE_WAN_ACTIVE,
	FAKE_WAN_SUSPENDED,
};

struct fake_transport {
	uint64_t epoch;
	uint32_t generation;
	uint32_t flags;
	uint8_t fail_command;
	uint8_t fail_wan_event;
	int fail_wan_error;
	bool fail_fence_once;
	bool fail_abort_once;
	bool fail_status_with_candidate;
	bool wan_missing;
	enum fake_wan_state wan_state;
	uint64_t wan_inode;
	unsigned int tcont_stages;
	unsigned int wan_prepare;
	unsigned int wan_commit;
	unsigned int wan_abort;
	unsigned int wan_fence;
	unsigned int wan_suspend;
	unsigned int wan_recover;
	unsigned int wan_probe_calls;
};

static const struct xpon_nl_attribute *find_attribute(
	const struct xpon_nl_attribute *attributes, size_t count, uint16_t type)
{
	size_t index;

	for (index = 0; index < count; index++)
		if (attributes[index].type == type)
			return &attributes[index];
	return NULL;
}

static int fake_command(void *context, uint8_t command,
	const struct xpon_nl_attribute *attributes, size_t count)
{
	struct fake_transport *fake = context;
	const struct xpon_nl_attribute *abi = find_attribute(attributes, count,
		AIROHA_XPON_ATTR_ABI_VERSION);
	const struct xpon_nl_attribute *generation =
		find_attribute(attributes, count, AIROHA_XPON_ATTR_GENERATION);
	const struct xpon_nl_attribute *epoch = find_attribute(attributes, count,
		AIROHA_XPON_ATTR_ACTIVATION_EPOCH);
	uint32_t value;

	assert(abi && abi->length == sizeof(uint16_t));
	assert(*(const uint16_t *)abi->data == AIROHA_XPON_GENL_VERSION);
	assert(generation && generation->length == sizeof(value));
	assert(epoch && epoch->length == sizeof(uint64_t));
	assert(*(const uint64_t *)epoch->data == fake->epoch);
	memcpy(&value, generation->data, sizeof(value));
	if (command == fake->fail_command) {
		fake->fail_command = 0;
		return -EIO;
	}
	if (command == AIROHA_XPON_CMD_GRAPH_BEGIN)
		fake->flags |= AIROHA_XPON_STATUS_CANDIDATE_OPEN;
	if (command == AIROHA_XPON_CMD_TCONT_STAGE) {
		const struct xpon_nl_attribute *object =
			find_attribute(attributes, count, AIROHA_XPON_ATTR_OBJECT);

		assert(object && object->children && object->child_count == 4);
		assert(find_attribute(object->children, object->child_count,
			AIROHA_XPON_TCONT_ATTR_ALLOC_ID));
		fake->tcont_stages++;
	}
	if (command == AIROHA_XPON_CMD_GRAPH_COMMIT ||
	    command == AIROHA_XPON_CMD_GRAPH_ROLLBACK) {
		fake->generation = value;
		fake->flags = 0;
	}
	if (command == AIROHA_XPON_CMD_GRAPH_ABORT ||
	    command == AIROHA_XPON_CMD_RECONCILE)
		fake->flags = 0;
	return 0;
}

static int fake_get_caps(void *context, struct xpon_nl_status *status)
{
	struct fake_transport *fake = context;

	memset(status, 0, sizeof(*status));
	status->abi_version = AIROHA_XPON_GENL_VERSION;
	status->activation_epoch = fake->epoch;
	status->capabilities = AIROHA_XPON_CAPS_REQUIRED |
		AIROHA_XPON_CAP_QOS_SP | AIROHA_XPON_CAP_QOS_WRR |
		AIROHA_XPON_CAP_QOS_MIXED | AIROHA_XPON_CAP_TRTCM;
	status->max_tconts = 31;
	status->max_gems = 256;
	status->max_queues = 248;
	status->max_schedulers = 31;
	status->max_traffic_descriptors = 32;
	return 0;
}

static int fake_get_status(void *context, struct xpon_nl_status *status)
{
	struct fake_transport *fake = context;

	if (fake->fail_status_with_candidate &&
	    (fake->flags & AIROHA_XPON_STATUS_CANDIDATE_OPEN)) {
		fake->fail_status_with_candidate = false;
		return -EIO;
	}
	memset(status, 0, sizeof(*status));
	status->abi_version = AIROHA_XPON_GENL_VERSION;
	status->activation_epoch = fake->epoch;
	status->generation = fake->generation;
	status->flags = fake->flags;
	status->state = AIROHA_XPON_O5;
	status->omcc_valid = 1;
	status->los_valid = 1;
	return 0;
}

static int fake_wan_event(void *context, uint8_t event, uint32_t generation,
	uint64_t activation_epoch,
	const struct xpon_plan_handoff *handoffs, size_t count)
{
	struct fake_transport *fake = context;

	(void)generation;
	(void)handoffs;
	assert(activation_epoch == fake->epoch);
	if (event == fake->fail_wan_event) {
		fake->fail_wan_event = 0;
		return fake->fail_wan_error ? fake->fail_wan_error : -EIO;
	}
	if (event == XPON_WAN_FENCE && fake->fail_fence_once) {
		fake->fail_fence_once = false;
		return -EIO;
	}
	if (event == XPON_WAN_ABORT && fake->fail_abort_once) {
		fake->fail_abort_once = false;
		return -EIO;
	}
	if (event == XPON_WAN_RECOVER &&
	    fake->wan_state != FAKE_WAN_SUSPENDED)
		return -EPROTO;
	if (event == XPON_WAN_SUSPEND &&
	    fake->wan_state == FAKE_WAN_NONE)
		return -ENOENT;
	if (event == XPON_WAN_PREPARE)
		fake->wan_prepare++;
	else if (event == XPON_WAN_COMMIT) {
		fake->wan_commit++;
		fake->wan_state = FAKE_WAN_ACTIVE;
	} else if (event == XPON_WAN_ABORT) {
		assert(count == 0);
		fake->wan_abort++;
	} else if (event == XPON_WAN_FENCE) {
		assert(count == 0);
		fake->wan_fence++;
		fake->wan_state = FAKE_WAN_NONE;
	} else if (event == XPON_WAN_SUSPEND) {
		assert(count == 0);
		fake->wan_suspend++;
		fake->wan_state = FAKE_WAN_SUSPENDED;
	} else if (event == XPON_WAN_RECOVER) {
		fake->wan_recover++;
		fake->wan_state = FAKE_WAN_ACTIVE;
	}
	return 0;
}

static int fake_wan_probe(void *context, struct xpon_wan_identity *identity)
{
	struct fake_transport *fake = context;

	fake->wan_probe_calls++;
	if (fake->wan_missing)
		return -ENOENT;
	identity->device = 1;
	identity->inode = fake->wan_inode ? fake->wan_inode : 1;
	return 0;
}

/* Live wrappers are linked into xpon_provider.c but are never used by this
 * transport-injected unit test. */
struct xpon_nl_client *xpon_nl_open(void) { return NULL; }
void xpon_nl_close(struct xpon_nl_client *client) { (void)client; }
int xpon_nl_command(struct xpon_nl_client *client, uint8_t command,
	const struct xpon_nl_attribute *attributes, size_t count)
{
	(void)client; (void)command; (void)attributes; (void)count;
	return -ENOSYS;
}
int xpon_nl_get_caps(struct xpon_nl_client *client,
	struct xpon_nl_status *status)
{
	(void)client; (void)status; return -ENOSYS;
}
int xpon_nl_get_status(struct xpon_nl_client *client,
	struct xpon_nl_status *status)
{
	(void)client; (void)status; return -ENOSYS;
}
int xpon_wan_notify(const char *path, uint8_t event, uint32_t generation,
	uint64_t epoch, const struct xpon_plan_handoff *handoffs, size_t count)
{
	(void)path; (void)event; (void)generation; (void)epoch;
	(void)handoffs; (void)count;
	return -ENOSYS;
}
int xpon_wan_preflight(const char *path, struct xpon_wan_identity *identity)
{
	(void)path;
	if (!identity)
		return -EINVAL;
	identity->device = 1;
	identity->inode = 1;
	return 0;
}

static void set_alloc(struct omci_mib *mib, uint16_t alloc)
{
	uint8_t value[2] = { alloc >> 8, alloc };

	assert(omci_mib_set(mib, omci_schema_find(262), 0x8001, MASK(1),
		value, sizeof(value)) == 0);
}

int main(void)
{
	struct fake_transport fake = { .epoch = 7 };
	const struct xpon_provider_transport transport = {
		.context = &fake,
		.command = fake_command,
		.get_caps = fake_get_caps,
		.get_status = fake_get_status,
		.wan_event = fake_wan_event,
		.wan_probe = fake_wan_probe,
	};
	struct omci_inventory inventory;
	struct omci_mib committed, candidate;
	struct xpon_provider *provider;
	const struct omci_provider_ops *ops = xpon_provider_operations();

	omci_inventory_defaults(&inventory);
	assert(omci_mib_initialize(&committed, &inventory) == 0);
	provider = xpon_provider_create_with_transport(&transport);
	assert(provider);
	assert(xpon_provider_constrain_inventory(provider, &inventory) == 0);
	assert(inventory.total_tconts == 31);
	assert(inventory.total_gem_ports == 256);
	assert(inventory.total_priority_queues == 248);
	assert(inventory.total_schedulers == 31);
	assert(xpon_provider_bootstrap(provider, &committed) == 0);
	assert(fake.generation == 1);
	assert(fake.wan_prepare == 1 && fake.wan_commit == 1);

	memcpy(&candidate, &committed, sizeof(candidate));
	set_alloc(&candidate, 0x0123);
	candidate.generation = 2;
	fake.wan_missing = true;
	assert(ops->apply(provider, &committed, &candidate, 2) == -ENOENT);
	assert(fake.generation == 1);
	assert(fake.wan_prepare == 1 && fake.wan_commit == 1);
	fake.wan_missing = false;
	assert(ops->apply(provider, &committed, &candidate, 2) == 0);
	assert(fake.generation == 2);
	assert(fake.tcont_stages == 1);
	memcpy(&committed, &candidate, sizeof(committed));

	memcpy(&candidate, &committed, sizeof(candidate));
	set_alloc(&candidate, 0x0124);
	candidate.generation = 3;
	fake.fail_command = AIROHA_XPON_CMD_TCONT_STAGE;
	assert(ops->apply(provider, &committed, &candidate, 3) == -EIO);
	assert(fake.generation == 2);
	assert(fake.wan_abort == 1);

	fake.fail_wan_event = XPON_WAN_PREPARE;
	fake.fail_wan_error = -EACCES;
	assert(ops->apply(provider, &committed, &candidate, 3) == -EACCES);
	assert(fake.generation == 2);
	assert(fake.wan_abort == 1 && fake.wan_fence == 0);
	fake.fail_wan_error = 0;

	fake.fail_wan_event = XPON_WAN_PREPARE;
	assert(ops->apply(provider, &committed, &candidate, 3) == -EIO);
	assert(fake.wan_abort == 2 && fake.wan_fence == 0);

	fake.fail_wan_event = XPON_WAN_PREPARE;
	fake.fail_abort_once = true;
	assert(ops->apply(provider, &committed, &candidate, 3) == -EUCLEAN);
	assert(fake.wan_abort == 2 && fake.wan_fence == 1);
	assert(xpon_provider_health(provider) == -EUCLEAN);
	xpon_provider_destroy(provider);

	/* Terminal FENCE cannot be retried in the same activation.  Model the
	 * supervisor STOP/START boundary before exercising later failures. */
	fake.epoch++;
	fake.flags = 0;
	fake.wan_state = FAKE_WAN_NONE;
	provider = xpon_provider_create_with_transport(&transport);
	assert(provider);
	assert(xpon_provider_bootstrap(provider, &committed) == 0);

	fake.fail_status_with_candidate = true;
	assert(ops->apply(provider, &committed, &candidate, 3) == -EIO);
	assert(fake.generation == 2);
	assert(fake.wan_abort == 3);

	fake.fail_wan_event = XPON_WAN_COMMIT;
	assert(ops->apply(provider, &committed, &candidate, 3) == -EUCLEAN);
	assert(fake.generation == 2);
	assert(xpon_provider_generation(provider) == 2);
	assert(fake.wan_fence == 2);
	assert(xpon_provider_health(provider) == -EUCLEAN);
	xpon_provider_destroy(provider);

	{
		struct fake_transport epoch_change = {
			.epoch = 11,
			.generation = committed.generation,
		};
		const struct xpon_provider_transport epoch_transport = {
			.context = &epoch_change,
			.command = fake_command,
			.get_caps = fake_get_caps,
			.get_status = fake_get_status,
			.wan_event = fake_wan_event,
			.wan_probe = fake_wan_probe,
		};

		provider = xpon_provider_create_with_transport(&epoch_transport);
		assert(provider);
		assert(xpon_provider_bootstrap(provider, &committed) == 0);
		epoch_change.epoch++;
		assert(xpon_provider_health(provider) == -ESTALE);
		assert(epoch_change.wan_fence == 1);
		xpon_provider_destroy(provider);
	}

	{
		struct fake_transport restarted_wan = {
			.epoch = 11,
			.generation = committed.generation,
			.wan_inode = 1,
		};
		const struct xpon_provider_transport restarted_transport = {
			.context = &restarted_wan,
			.command = fake_command,
			.get_caps = fake_get_caps,
			.get_status = fake_get_status,
			.wan_event = fake_wan_event,
			.wan_probe = fake_wan_probe,
		};

		provider = xpon_provider_create_with_transport(
			&restarted_transport);
		assert(provider);
		assert(xpon_provider_bootstrap(provider, &committed) == 0);
		assert(restarted_wan.wan_prepare == 1);
		assert(restarted_wan.wan_commit == 1);
		restarted_wan.wan_inode = 2;
		/* A restarted xpon-wan cleans runtime and loads its durable graph as
		 * RECOVER-only before publishing the new socket inode. */
		restarted_wan.wan_state = FAKE_WAN_SUSPENDED;
		assert(xpon_provider_health(provider) == 0);
		assert(restarted_wan.generation == committed.generation);
		assert(restarted_wan.wan_prepare == 1);
		assert(restarted_wan.wan_commit == 1);
		assert(restarted_wan.wan_recover == 1);
		restarted_wan.wan_missing = true;
		assert(xpon_provider_health(provider) == -EAGAIN);
		restarted_wan.wan_missing = false;
		restarted_wan.wan_inode = 3;
		restarted_wan.wan_state = FAKE_WAN_SUSPENDED;
		assert(xpon_provider_health(provider) == 0);
		assert(restarted_wan.generation == committed.generation);
		assert(restarted_wan.wan_prepare == 1);
		assert(restarted_wan.wan_commit == 1);
		assert(restarted_wan.wan_recover == 2);
		xpon_provider_destroy(provider);
	}

	{
		struct fake_transport poison = {
			.epoch = 11,
			.generation = committed.generation,
		};
		const struct xpon_provider_transport poison_transport = {
			.context = &poison,
			.command = fake_command,
			.get_caps = fake_get_caps,
			.get_status = fake_get_status,
			.wan_event = fake_wan_event,
			.wan_probe = fake_wan_probe,
		};

		provider = xpon_provider_create_with_transport(&poison_transport);
		assert(provider);
		assert(xpon_provider_bootstrap(provider, &committed) == 0);
		memcpy(&candidate, &committed, sizeof(candidate));
		set_alloc(&candidate, 0x0125);
		candidate.generation = 3;
		poison.fail_wan_event = XPON_WAN_COMMIT;
		poison.fail_fence_once = true;
		assert(ops->apply(provider, &committed, &candidate, 3) ==
			-EUCLEAN);
		assert(xpon_provider_health(provider) == -EUCLEAN);
		assert(ops->apply(provider, &committed, &candidate, 3) ==
			-EUCLEAN);
		xpon_provider_destroy(provider);
	}

	{
		/*
		 * QDMA_RESET/RESET_PENDING recovery in the same epoch/generation
		 * must SUSPEND, kernel-reconcile and RECOVER the exact retained
		 * snapshot; it must never fall back to a terminal FENCE.
		 */
		struct fake_transport suspend_recover = {
			.epoch = 11,
			.generation = committed.generation,
		};
		const struct xpon_provider_transport suspend_transport = {
			.context = &suspend_recover,
			.command = fake_command,
			.get_caps = fake_get_caps,
			.get_status = fake_get_status,
			.wan_event = fake_wan_event,
			.wan_probe = fake_wan_probe,
		};

		provider = xpon_provider_create_with_transport(
			&suspend_transport);
		assert(provider);
		assert(xpon_provider_bootstrap(provider, &committed) == 0);
		assert(suspend_recover.wan_prepare == 1 &&
			suspend_recover.wan_commit == 1);

		/* Kernel signals a transient QDMA fault: same generation/epoch,
		 * O5/OMCC/LOS stay valid throughout (see
		 * xpon_preserve_graph_for_reconcile_locked() in the kernel). */
		suspend_recover.flags = AIROHA_XPON_STATUS_QDMA_FAULT |
			AIROHA_XPON_STATUS_RECONCILE_REQUIRED |
			AIROHA_XPON_STATUS_GRAPH_FENCED;
		assert(xpon_provider_health(provider) == 0);
		assert(suspend_recover.wan_suspend == 1);
		assert(suspend_recover.wan_recover == 1);
		assert(suspend_recover.wan_fence == 0);
		assert(suspend_recover.generation == committed.generation);

		/* A later, healthy poll must not resend SUSPEND/RECOVER. */
		assert(xpon_provider_health(provider) == 0);
		assert(suspend_recover.wan_suspend == 1);
		assert(suspend_recover.wan_recover == 1);
		xpon_provider_destroy(provider);
	}
	puts("xPON provider transaction vectors: OK");
	return 0;
}
