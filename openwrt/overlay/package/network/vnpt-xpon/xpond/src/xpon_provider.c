// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "airoha_xpon_uapi.h"
#include "multicast_plan.h"
#include "service_plan.h"
#include "xpon_netlink.h"
#include "xpon_provider.h"
#include "xpon_wan_client.h"

#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#ifndef EUCLEAN
#define EUCLEAN 117
#endif

struct xpon_provider {
	struct xpon_provider_transport transport;
	struct xpon_service_plan *active_plan;
	struct xpon_wan_identity wan_identity;
	uint64_t capabilities;
	uint64_t activation_epoch;
	uint32_t generation;
	uint32_t status_flags;
	uint32_t max_tconts;
	uint32_t max_gems;
	uint32_t max_queues;
	uint32_t max_schedulers;
	uint32_t max_traffic_descriptors;
	bool activation_ready;
	bool active_plan_valid;
	bool wan_identity_valid;
	bool wan_resync_required;
	/*
	 * Set once this provider has sent SUSPEND for the active generation and
	 * cleared only after a successful RECOVER (or a terminal FENCE).  While
	 * true, xpon-wan rejects every PREPARE/COMMIT until one of those two
	 * arrives; never call sync_wan_plan()/apply_plan() in this window.
	 */
	bool wan_suspended;
	bool poisoned;
};

struct live_context {
	struct xpon_nl_client *netlink;
};

#define SCALAR(type_, pointer_) \
	{ .type = (type_), .data = (pointer_), .length = sizeof(*(pointer_)) }
#define NESTED(type_, array_) \
	{ .type = (type_), .children = (array_), .child_count = ARRAY_SIZE(array_) }

static int live_command(void *context, uint8_t command,
	const struct xpon_nl_attribute *attributes, size_t count)
{
	struct live_context *live = context;

	return xpon_nl_command(live->netlink, command, attributes, count);
}

static int live_get_caps(void *context, struct xpon_nl_status *status)
{
	struct live_context *live = context;

	return xpon_nl_get_caps(live->netlink, status);
}

static int live_get_status(void *context, struct xpon_nl_status *status)
{
	struct live_context *live = context;

	return xpon_nl_get_status(live->netlink, status);
}

static int live_wan_event(void *context, uint8_t event, uint32_t generation,
	uint64_t activation_epoch,
	const struct xpon_plan_handoff *handoffs, size_t count)
{
	(void)context;
	return xpon_wan_notify(XPON_WAN_SOCKET_PATH, event, generation,
		activation_epoch, handoffs, count);
}

static int live_wan_probe(void *context, struct xpon_wan_identity *identity)
{
	(void)context;
	return xpon_wan_preflight(XPON_WAN_SOCKET_PATH, identity);
}

static void live_destroy(void *context)
{
	struct live_context *live = context;

	if (!live)
		return;
	xpon_nl_close(live->netlink);
	free(live);
}

static int common_command(struct xpon_provider *provider, uint8_t command,
	uint32_t generation, bool include_base,
	const struct xpon_nl_attribute *object)
{
	const uint16_t abi = AIROHA_XPON_GENL_VERSION;
	struct xpon_nl_attribute attributes[5] = {
		SCALAR(AIROHA_XPON_ATTR_ABI_VERSION, &abi),
		SCALAR(AIROHA_XPON_ATTR_GENERATION, &generation),
		SCALAR(AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			&provider->activation_epoch),
	};
	size_t count = 3;

	if (include_base) {
		attributes[count++] = (struct xpon_nl_attribute)
			SCALAR(AIROHA_XPON_ATTR_BASE_GENERATION,
				&provider->generation);
	}
	if (object)
		attributes[count++] = *object;
	return provider->transport.command(provider->transport.context,
		command, attributes, count);
}

static int stage_endpoint(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_v4_endpoint *endpoint)
{
	const struct xpon_nl_attribute fields[] = {
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_SERVICE_ID,
			&endpoint->service_id),
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_BRIDGE_ID,
			&endpoint->bridge_id),
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_ANI_BRIDGE_PORT,
			&endpoint->ani_bridge_port),
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_UNI_BRIDGE_PORT,
			&endpoint->uni_bridge_port),
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_ENTITY_ID,
			&endpoint->entity_id),
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_TYPE, &endpoint->type),
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_PORT_NUMBER,
			&endpoint->port_number),
		SCALAR(AIROHA_XPON_ENDPOINT_ATTR_ADMIN_STATE,
			&endpoint->administrative_state),
	};
	const struct xpon_nl_attribute object =
		NESTED(AIROHA_XPON_ATTR_OBJECT, fields);

	return common_command(provider, AIROHA_XPON_CMD_ENDPOINT_STAGE,
		generation, false, &object);
}

static int stage_tcont(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_plan_tcont *tcont)
{
	const struct xpon_nl_attribute fields[] = {
		SCALAR(AIROHA_XPON_TCONT_ATTR_ENTITY_ID, &tcont->entity_id),
		SCALAR(AIROHA_XPON_TCONT_ATTR_ALLOC_ID, &tcont->alloc_id),
		SCALAR(AIROHA_XPON_TCONT_ATTR_LOGICAL_INDEX,
			&tcont->logical_index),
		SCALAR(AIROHA_XPON_TCONT_ATTR_POLICY, &tcont->policy),
	};
	const struct xpon_nl_attribute object =
		NESTED(AIROHA_XPON_ATTR_OBJECT, fields);

	return common_command(provider, AIROHA_XPON_CMD_TCONT_STAGE,
		generation, false, &object);
}

static int stage_queue(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_plan_queue *queue)
{
	const struct xpon_nl_attribute fields[] = {
		SCALAR(AIROHA_XPON_QUEUE_ATTR_ENTITY_ID, &queue->entity_id),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_DIRECTION, &queue->direction),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_PARENT_TYPE, &queue->parent_type),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_PARENT_ENTITY,
			&queue->parent_entity),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_RELATED_PORT,
			&queue->related_port),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_OMCI_PRIORITY,
			&queue->omci_priority),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_HW_QUEUE, &queue->hw_queue),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_WEIGHT, &queue->weight),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_MAXIMUM_BYTES,
			&queue->maximum_bytes),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_ALLOCATED_BYTES,
			&queue->allocated_bytes),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_BACKPRESSURE_TIME_US,
			&queue->backpressure_time_us),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_BACKPRESSURE_THRESHOLD_BYTES,
			&queue->backpressure_threshold_bytes),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_SCHEDULER_ENTITY,
			&queue->scheduler_entity),
		SCALAR(AIROHA_XPON_QUEUE_ATTR_TRAFFIC_DESCRIPTOR,
			&queue->traffic_descriptor),
	};
	const struct xpon_nl_attribute object =
		NESTED(AIROHA_XPON_ATTR_OBJECT, fields);

	return common_command(provider, AIROHA_XPON_CMD_QUEUE_STAGE,
		generation, false, &object);
}

static int stage_scheduler(struct xpon_provider *provider,
	uint32_t generation, const struct xpon_plan_scheduler *scheduler)
{
	const struct xpon_nl_attribute fields[] = {
		SCALAR(AIROHA_XPON_SCHEDULER_ATTR_ENTITY_ID,
			&scheduler->entity_id),
		SCALAR(AIROHA_XPON_SCHEDULER_ATTR_TCONT_ENTITY,
			&scheduler->tcont_entity),
		SCALAR(AIROHA_XPON_SCHEDULER_ATTR_PARENT_SCHEDULER,
			&scheduler->parent_scheduler),
		SCALAR(AIROHA_XPON_SCHEDULER_ATTR_POLICY,
			&scheduler->policy),
		SCALAR(AIROHA_XPON_SCHEDULER_ATTR_PRIORITY_WEIGHT,
			&scheduler->priority_weight),
	};
	const struct xpon_nl_attribute object =
		NESTED(AIROHA_XPON_ATTR_OBJECT, fields);

	return common_command(provider, AIROHA_XPON_CMD_SCHEDULER_STAGE,
		generation, false, &object);
}

static int stage_td(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_plan_td *td)
{
	const struct xpon_nl_attribute fields[] = {
		SCALAR(AIROHA_XPON_TD_ATTR_ENTITY_ID, &td->entity_id),
		SCALAR(AIROHA_XPON_TD_ATTR_CIR, &td->cir),
		SCALAR(AIROHA_XPON_TD_ATTR_PIR, &td->pir),
		SCALAR(AIROHA_XPON_TD_ATTR_CBS, &td->cbs),
		SCALAR(AIROHA_XPON_TD_ATTR_PBS, &td->pbs),
		SCALAR(AIROHA_XPON_TD_ATTR_COLOUR_MODE, &td->colour_mode),
		SCALAR(AIROHA_XPON_TD_ATTR_INGRESS_MARKING,
			&td->ingress_marking),
		SCALAR(AIROHA_XPON_TD_ATTR_EGRESS_MARKING,
			&td->egress_marking),
		SCALAR(AIROHA_XPON_TD_ATTR_METER_TYPE, &td->meter_type),
	};
	const struct xpon_nl_attribute object =
		NESTED(AIROHA_XPON_ATTR_OBJECT, fields);

	return common_command(provider, AIROHA_XPON_CMD_TD_STAGE,
		generation, false, &object);
}

static int stage_gem(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_plan_gem *gem)
{
	const struct xpon_nl_attribute fields[] = {
		SCALAR(AIROHA_XPON_GEM_ATTR_ENTITY_ID, &gem->entity_id),
		SCALAR(AIROHA_XPON_GEM_ATTR_PORT_ID, &gem->port_id),
		SCALAR(AIROHA_XPON_GEM_ATTR_ALLOC_ID, &gem->alloc_id),
		SCALAR(AIROHA_XPON_GEM_ATTR_LOGICAL_TCONT,
			&gem->logical_tcont),
		SCALAR(AIROHA_XPON_GEM_ATTR_DIRECTION, &gem->direction),
		SCALAR(AIROHA_XPON_GEM_ATTR_UPSTREAM_QUEUE,
			&gem->upstream_queue),
		SCALAR(AIROHA_XPON_GEM_ATTR_UPSTREAM_TD,
			&gem->upstream_td),
		SCALAR(AIROHA_XPON_GEM_ATTR_DOWNSTREAM_QUEUE,
			&gem->downstream_queue),
		SCALAR(AIROHA_XPON_GEM_ATTR_DOWNSTREAM_TD,
			&gem->downstream_td),
	};
	const struct xpon_nl_attribute object =
		NESTED(AIROHA_XPON_ATTR_OBJECT, fields);

	return common_command(provider, AIROHA_XPON_CMD_GEM_STAGE,
		generation, false, &object);
}

static void tag_attributes(const struct xpon_v4_tag *tag,
	struct xpon_nl_attribute fields[4])
{
	fields[0] = (struct xpon_nl_attribute)
		SCALAR(AIROHA_XPON_TAG_ATTR_VID, &tag->vid);
	fields[1] = (struct xpon_nl_attribute)
		SCALAR(AIROHA_XPON_TAG_ATTR_PBIT, &tag->pbit);
	fields[2] = (struct xpon_nl_attribute)
		SCALAR(AIROHA_XPON_TAG_ATTR_TPID_MODE, &tag->tpid_mode);
	fields[3] = (struct xpon_nl_attribute)
		SCALAR(AIROHA_XPON_TAG_ATTR_DEI, &tag->dei);
}

static int stage_rule(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_service_plan *plan, const struct xpon_plan_rule *rule)
{
	struct xpon_nl_attribute match_outer_fields[4];
	struct xpon_nl_attribute match_inner_fields[4];
	struct xpon_nl_attribute transform_outer_fields[4];
	struct xpon_nl_attribute transform_inner_fields[4];
	const uint32_t endpoint_service_id =
		plan->endpoint[rule->endpoint].service_id;

	tag_attributes(&rule->match.outer, match_outer_fields);
	tag_attributes(&rule->match.inner, match_inner_fields);
	tag_attributes(&rule->transform.outer, transform_outer_fields);
	tag_attributes(&rule->transform.inner, transform_inner_fields);
	{
		const struct xpon_nl_attribute match_fields[] = {
			NESTED(AIROHA_XPON_MATCH_ATTR_OUTER,
				match_outer_fields),
			NESTED(AIROHA_XPON_MATCH_ATTR_INNER,
				match_inner_fields),
			SCALAR(AIROHA_XPON_MATCH_ATTR_ETHERTYPE,
				&rule->match.ethertype),
			SCALAR(AIROHA_XPON_MATCH_ATTR_PRECEDENCE,
				&rule->match.precedence),
			SCALAR(AIROHA_XPON_MATCH_ATTR_TAG_COUNT,
				&rule->match.tag_count),
			SCALAR(AIROHA_XPON_MATCH_ATTR_EXTENDED_CRITERIA,
				&rule->match.extended_criteria),
			SCALAR(AIROHA_XPON_MATCH_ATTR_DSCP_MASK,
				&rule->match.dscp_mask),
			SCALAR(AIROHA_XPON_MATCH_ATTR_DSCP_NON_IP,
				&rule->match.dscp_non_ip),
		};
		const struct xpon_nl_attribute transform_fields[] = {
			NESTED(AIROHA_XPON_TRANSFORM_ATTR_OUTER,
				transform_outer_fields),
			NESTED(AIROHA_XPON_TRANSFORM_ATTR_INNER,
				transform_inner_fields),
			SCALAR(AIROHA_XPON_TRANSFORM_ATTR_INPUT_TPID,
				&rule->transform.input_tpid),
			SCALAR(AIROHA_XPON_TRANSFORM_ATTR_OUTPUT_TPID,
				&rule->transform.output_tpid),
			SCALAR(AIROHA_XPON_TRANSFORM_ATTR_FLAGS,
				&rule->transform.flags),
			SCALAR(AIROHA_XPON_TRANSFORM_ATTR_REMOVE_TAGS,
				&rule->transform.remove_tags),
			SCALAR(AIROHA_XPON_TRANSFORM_ATTR_ADD_TAGS,
				&rule->transform.add_tags),
			SCALAR(AIROHA_XPON_TRANSFORM_ATTR_DOWNSTREAM_MODE,
				&rule->transform.downstream_mode),
		};
		const struct xpon_nl_attribute rule_fields[] = {
			SCALAR(AIROHA_XPON_RULE_ATTR_SERVICE_ID,
				&rule->service_id),
			SCALAR(AIROHA_XPON_RULE_ATTR_ENDPOINT_SERVICE_ID,
				&endpoint_service_id),
			SCALAR(AIROHA_XPON_RULE_ATTR_GEM_PORT_ID,
				&rule->gem_port),
			SCALAR(AIROHA_XPON_RULE_ATTR_LOGICAL_TCONT,
				&rule->logical_tcont),
			SCALAR(AIROHA_XPON_RULE_ATTR_QUEUE, &rule->queue),
			SCALAR(AIROHA_XPON_RULE_ATTR_DIRECTION,
				&rule->direction),
			SCALAR(AIROHA_XPON_RULE_ATTR_MAPPER_ENTITY,
				&rule->mapper_entity),
			SCALAR(AIROHA_XPON_RULE_ATTR_VLAN_PROFILE_ENTITY,
				&rule->vlan_profile_entity),
			NESTED(AIROHA_XPON_RULE_ATTR_MATCH, match_fields),
			NESTED(AIROHA_XPON_RULE_ATTR_TRANSFORM,
				transform_fields),
		};
		const struct xpon_nl_attribute object =
			NESTED(AIROHA_XPON_ATTR_OBJECT, rule_fields);

		return common_command(provider, AIROHA_XPON_CMD_RULE_STAGE,
			generation, false, &object);
	}
}

static int stage_handoff(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_plan_handoff *handoff)
{
	const struct xpon_nl_attribute fields[] = {
		SCALAR(AIROHA_XPON_HANDOFF_ATTR_SERVICE_ID,
			&handoff->service_id),
		SCALAR(AIROHA_XPON_HANDOFF_ATTR_ENDPOINT_SERVICE_ID,
			&handoff->endpoint_service_id),
		SCALAR(AIROHA_XPON_HANDOFF_ATTR_TYPE, &handoff->type),
		SCALAR(AIROHA_XPON_HANDOFF_ATTR_LOCAL_SLOT,
			&handoff->local_slot),
	};
	const struct xpon_nl_attribute object =
		NESTED(AIROHA_XPON_ATTR_OBJECT, fields);

	return common_command(provider, AIROHA_XPON_CMD_HANDOFF_STAGE,
		generation, false, &object);
}

static int validate_capabilities(const struct xpon_provider *provider,
	const struct xpon_service_plan *plan)
{
	bool sp = false, wrr = false;
	size_t index;

	if ((provider->capabilities & AIROHA_XPON_CAPS_REQUIRED) !=
	    AIROHA_XPON_CAPS_REQUIRED)
		return -EOPNOTSUPP;
	if (plan->tcont_count > provider->max_tconts ||
	    plan->gem_count > provider->max_gems ||
	    plan->queue_count > provider->max_queues ||
	    plan->scheduler_count > provider->max_schedulers ||
	    plan->td_count > provider->max_traffic_descriptors)
		return -ENOSPC;
	if (plan->td_count &&
	    !(provider->capabilities & AIROHA_XPON_CAP_TRTCM))
		return -EOPNOTSUPP;
	for (index = 0; index < plan->scheduler_count; index++) {
		sp |= plan->scheduler[index].policy == AIROHA_XPON_SCHEDULER_SP;
		wrr |= plan->scheduler[index].policy ==
			AIROHA_XPON_SCHEDULER_WRR;
	}
	if (sp && !(provider->capabilities & AIROHA_XPON_CAP_QOS_SP))
		return -EOPNOTSUPP;
	if (wrr && !(provider->capabilities & AIROHA_XPON_CAP_QOS_WRR))
		return -EOPNOTSUPP;
	if (sp && wrr &&
	    !(provider->capabilities & AIROHA_XPON_CAP_QOS_MIXED))
		return -EOPNOTSUPP;
	return 0;
}

static int refresh_status(struct xpon_provider *provider,
	struct xpon_nl_status *status)
{
	int ret = provider->transport.get_status(provider->transport.context,
		status);

	if (ret)
		return ret;
	if (status->abi_version != AIROHA_XPON_GENL_VERSION ||
	    status->activation_epoch != provider->activation_epoch)
		return -ESTALE;
	provider->status_flags = status->flags;
	return 0;
}

static int poison_provider(struct xpon_provider *provider)
{
	provider->poisoned = true;
	return -EUCLEAN;
}

static bool wan_identity_equal(const struct xpon_wan_identity *left,
	const struct xpon_wan_identity *right)
{
	return left->device == right->device && left->inode == right->inode;
}

static int probe_wan_identity(struct xpon_provider *provider,
	struct xpon_wan_identity *identity, bool *valid)
{
	int ret;

	if (!identity || !valid)
		return -EINVAL;
	memset(identity, 0, sizeof(*identity));
	*valid = false;
	if (!provider->transport.wan_probe)
		return 0;
	ret = provider->transport.wan_probe(provider->transport.context,
		identity);
	if (ret)
		return ret;
	*valid = true;
	return 0;
}

static void publish_active_plan(struct xpon_provider *provider,
	const struct xpon_service_plan *plan,
	const struct xpon_wan_identity *identity, bool identity_valid)
{
	memcpy(provider->active_plan, plan, sizeof(*plan));
	provider->active_plan_valid = true;
	provider->wan_identity_valid = identity_valid;
	if (identity_valid)
		provider->wan_identity = *identity;
	else
		memset(&provider->wan_identity, 0, sizeof(provider->wan_identity));
	provider->wan_resync_required = false;
}

static int gate_status(struct xpon_provider *provider,
	uint32_t expected_generation, uint32_t required_flags,
	uint32_t allowed_flags)
{
	struct xpon_nl_status status;
	int ret;

	if (provider->poisoned)
		return -EUCLEAN;
	ret = refresh_status(provider, &status);
	if (ret)
		return ret;
	if (status.generation != expected_generation ||
	    status.state != AIROHA_XPON_O5 || !status.omcc_valid ||
	    !status.los_valid || status.los ||
	    (status.flags & required_flags) != required_flags ||
	    (status.flags & ~allowed_flags))
		return -ESTALE;
	return 0;
}

static int abort_and_verify(struct xpon_provider *provider,
	uint32_t failed_generation, int original_error)
{
	int abort_ret = common_command(provider, AIROHA_XPON_CMD_GRAPH_ABORT,
		failed_generation, false, NULL);
	int verify_ret = gate_status(provider, provider->generation, 0, 0);

	if (abort_ret || verify_ret)
		return -EUCLEAN;
	return original_error;
}

static int stage_plan(struct xpon_provider *provider, uint32_t generation,
	const struct xpon_service_plan *plan)
{
	size_t index;
	int ret = 0;

	for (index = 0; index < plan->endpoint_count && !ret; index++)
		ret = stage_endpoint(provider, generation,
			&plan->endpoint[index]);
	for (index = 0; index < plan->tcont_count && !ret; index++)
		ret = stage_tcont(provider, generation, &plan->tcont[index]);
	for (index = 0; index < plan->scheduler_count && !ret; index++)
		ret = stage_scheduler(provider, generation,
			&plan->scheduler[index]);
	for (index = 0; index < plan->queue_count && !ret; index++)
		ret = stage_queue(provider, generation, &plan->queue[index]);
	for (index = 0; index < plan->td_count && !ret; index++)
		ret = stage_td(provider, generation, &plan->td[index]);
	for (index = 0; index < plan->gem_count && !ret; index++)
		ret = stage_gem(provider, generation, &plan->gem[index]);
	for (index = 0; index < plan->rule_count && !ret; index++)
		ret = stage_rule(provider, generation, plan, &plan->rule[index]);
	for (index = 0; index < plan->handoff_count && !ret; index++)
		ret = stage_handoff(provider, generation, &plan->handoff[index]);
	return ret;
}

static int wan_event(struct xpon_provider *provider, uint8_t event,
	uint32_t generation, const struct xpon_service_plan *plan)
{
	struct xpon_plan_handoff enabled[XPON_PLAN_MAX_HANDOFFS];
	const struct xpon_plan_handoff *handoffs = NULL;
	size_t index;
	size_t count = 0;

	if (!provider->transport.wan_event)
		return -EOPNOTSUPP;
	if (plan && event != XPON_WAN_ABORT && event != XPON_WAN_FENCE &&
	    event != XPON_WAN_SUSPEND) {
		for (index = 0; index < plan->handoff_count; index++) {
			const struct xpon_plan_handoff *handoff =
				&plan->handoff[index];
			const struct xpon_v4_endpoint *endpoint = NULL;
			size_t endpoint_index;

			for (endpoint_index = 0;
			     endpoint_index < plan->endpoint_count;
			     endpoint_index++)
				if (plan->endpoint[endpoint_index].service_id ==
				    handoff->endpoint_service_id) {
					endpoint = &plan->endpoint[endpoint_index];
					break;
				}
			if (!endpoint)
				return -EINVAL;
			/* Keep the endpoint in the kernel graph so its canonical identity
			 * and administrative state remain transactional, but omit a
			 * locked endpoint from the desired WAN snapshot.  xpon-wan will
			 * deactivate it on lock and activate it again on unlock. */
			if (endpoint->administrative_state)
				continue;
			enabled[count++] = *handoff;
		}
		handoffs = enabled;
	}
	return provider->transport.wan_event(provider->transport.context,
		event, generation, provider->activation_epoch, handoffs, count);
}

static int fence_and_reconcile(struct xpon_provider *provider,
	uint32_t generation)
{
	struct xpon_nl_status status;
	int wan_ret;
	int reconcile_ret;
	int status_ret;

	/*
	 * Execute every fail-closed action even if an earlier one fails.  The
	 * provider is poisoned regardless: callers must recreate it after the
	 * supervisor has fenced the local handoff and reconciled the kernel.
	 */
	wan_ret = wan_event(provider, XPON_WAN_FENCE, generation, NULL);
	reconcile_ret = common_command(provider, AIROHA_XPON_CMD_RECONCILE,
		generation, false, NULL);
	status_ret = refresh_status(provider, &status);
	if (wan_ret || reconcile_ret || status_ret ||
	    status.generation != provider->generation ||
	    status.state != AIROHA_XPON_O5 || !status.omcc_valid ||
	    (status.flags & (AIROHA_XPON_STATUS_RECONCILE_REQUIRED |
			    AIROHA_XPON_STATUS_CANDIDATE_OPEN)))
		return poison_provider(provider);
	return poison_provider(provider);
}

static int rollback_and_verify(struct xpon_provider *provider,
	uint32_t failed_generation)
{
	int ret = common_command(provider, AIROHA_XPON_CMD_GRAPH_ROLLBACK,
		provider->generation, false, NULL);

	(void)failed_generation;
	if (!ret)
		ret = gate_status(provider, provider->generation, 0, 0);
	return ret;
}

static int wan_abort_or_fence(struct xpon_provider *provider,
	uint32_t generation, int original_error)
{
	int abort_ret = wan_event(provider, XPON_WAN_ABORT, generation, NULL);

	if (!abort_ret)
		return original_error;
	if (wan_event(provider, XPON_WAN_FENCE, generation, NULL))
		return poison_provider(provider);
	/* FENCE is terminal and records an anti-replay watermark.  Even though
	 * cleanup succeeded, this provider must not retry the same generation. */
	return poison_provider(provider);
}

static int recover_candidate_failure(struct xpon_provider *provider,
	uint32_t generation, int original_error)
{
	int kernel_ret = abort_and_verify(provider, generation, original_error);
	int wan_ret = wan_abort_or_fence(provider, generation, original_error);

	if (kernel_ret == -EUCLEAN || wan_ret == -EUCLEAN)
		return fence_and_reconcile(provider, provider->generation);
	return kernel_ret;
}

static int recover_uncertain_commit(struct xpon_provider *provider,
	uint32_t generation, int original_error)
{
	struct xpon_nl_status status;
	int ret = refresh_status(provider, &status);

	if (ret)
		return fence_and_reconcile(provider, provider->generation);
	if (status.generation == generation) {
		ret = rollback_and_verify(provider, generation);
		if (ret)
			return fence_and_reconcile(provider,
				provider->generation);
	} else if (status.generation == provider->generation) {
		ret = abort_and_verify(provider, generation, original_error);
		if (ret == -EUCLEAN)
			return fence_and_reconcile(provider,
				provider->generation);
	} else {
		return fence_and_reconcile(provider, provider->generation);
	}
	ret = wan_abort_or_fence(provider, generation, original_error);
	if (ret == -EUCLEAN)
		return ret;
	/*
	 * Even a verified rollback cannot prove which side observed the lost
	 * COMMIT acknowledgement first.  Do not reuse this process-local
	 * coordinator after an outcome-unknown commit.
	 */
	return poison_provider(provider);
}

static int apply_plan(struct xpon_provider *provider,
	const struct xpon_service_plan *plan, uint32_t generation,
	bool allow_fenced_replay)
{
	struct xpon_wan_identity wan_identity;
	bool begun = false;
	bool commit_attempted = false;
	bool wan_identity_valid;
	uint32_t allowed_pre_flags = allow_fenced_replay ?
		AIROHA_XPON_STATUS_GRAPH_FENCED : 0;
	int ret;

	if (provider->poisoned)
		return -EUCLEAN;
	ret = gate_status(provider, provider->generation, 0,
		allowed_pre_flags);
	if (ret)
		return ret;
	/*
	 * Allocate active_plan at provider creation and probe the adapter before
	 * either side is prepared.  After both COMMITs, publication is a memcpy
	 * plus scalar assignment and therefore cannot fail.
	 */
	ret = probe_wan_identity(provider, &wan_identity, &wan_identity_valid);
	if (ret)
		return ret;
	ret = wan_event(provider, XPON_WAN_PREPARE, generation, plan);
	if (ret) {
		/*
		 * EACCES/EPERM is a canonical policy rejection from xpon-wan,
		 * so no state was prepared.  Transport/protocol errors have an
		 * uncertain outcome and must be explicitly cancelled or fenced.
		 */
		if (ret == -EACCES || ret == -EPERM)
			return ret;
		return wan_abort_or_fence(provider, generation, ret);
	}
	ret = common_command(provider, AIROHA_XPON_CMD_GRAPH_BEGIN,
		generation, true, NULL);
	if (!ret)
		begun = true;
	if (!ret)
		ret = stage_plan(provider, generation, plan);
	if (!ret)
		ret = common_command(provider, AIROHA_XPON_CMD_GRAPH_VALIDATE,
			generation, false, NULL);
	if (!ret)
		ret = gate_status(provider, provider->generation,
			AIROHA_XPON_STATUS_CANDIDATE_OPEN,
			AIROHA_XPON_STATUS_CANDIDATE_OPEN |
			allowed_pre_flags);
	if (!ret) {
		commit_attempted = true;
		ret = common_command(provider, AIROHA_XPON_CMD_GRAPH_COMMIT,
			generation, false, NULL);
	}
	if (ret) {
		/*
		 * A failed COMMIT reply is outcome-unknown.  Status decides
		 * whether to rollback a published graph or abort a candidate.
		 * Earlier failures always have an open candidate to abort.
		 */
		if (commit_attempted)
			return recover_uncertain_commit(provider, generation,
				ret);
		if (begun)
			return recover_candidate_failure(provider, generation,
				ret);
		return wan_abort_or_fence(provider, generation, ret);
	}
	ret = gate_status(provider, generation, 0, 0);
	if (ret) {
		int rollback_ret = rollback_and_verify(provider, generation);
		int wan_ret = wan_event(provider, XPON_WAN_FENCE, generation,
			NULL);

		if (rollback_ret || wan_ret)
			return fence_and_reconcile(provider,
				provider->generation);
		return poison_provider(provider);
	}
	ret = wan_event(provider, XPON_WAN_COMMIT, generation, plan);
	if (ret) {
		int rollback_ret = rollback_and_verify(provider, generation);
		int fence_ret = wan_event(provider, XPON_WAN_FENCE,
			generation, NULL);

		if (rollback_ret || fence_ret)
			return fence_and_reconcile(provider,
				provider->generation);
		/* COMMIT transport/result is outcome-unknown.  Both sides are now
		 * returned to a safe state, but this provider instance must never
		 * issue another transaction in the same process. */
		return poison_provider(provider);
	}
	/*
	 * WAN activation may take several bounded ubus operations.  Recheck the
	 * PON epoch, O5/OMCC and graph generation after it returns; otherwise a
	 * successful WAN reply from an old activation epoch could be published
	 * into the MIB after LOS/reset.
	 */
	ret = gate_status(provider, generation, 0, 0);
	if (ret) {
		int rollback_ret = rollback_and_verify(provider, generation);
		int fence_ret = wan_event(provider, XPON_WAN_FENCE,
			generation, NULL);

		if (rollback_ret || fence_ret)
			return fence_and_reconcile(provider,
				provider->generation);
		return poison_provider(provider);
	}
	provider->generation = generation;
	provider->status_flags = 0;
	publish_active_plan(provider, plan, &wan_identity,
		wan_identity_valid);
	return 0;
}

static int provider_apply(void *private_data,
	const struct omci_mib *committed, const struct omci_mib *candidate,
	uint32_t mib_generation)
{
	struct xpon_provider *provider = private_data;
	struct xpon_multicast_plan *multicast;
	struct xpon_service_plan *plan;
	int ret;

	if (!provider || !committed || !candidate)
		return -EINVAL;
	if (provider->poisoned)
		return -EUCLEAN;
	if (provider->generation == UINT32_MAX ||
	    mib_generation != provider->generation + 1)
		return -ESTALE;
	ret = xpon_service_plan_validate_transition(committed, candidate);
	if (ret)
		return ret;
	multicast = calloc(1, sizeof(*multicast));
	if (!multicast)
		return -ENOMEM;
	ret = xpon_multicast_plan_compile(candidate, multicast);
	/* The compiler is complete, but the current kernel ABI has no multicast
	 * staging objects.  Never acknowledge a graph that only exists in the
	 * userspace candidate MIB. */
	if (!ret && (multicast->iwtp_count || multicast->profile_count ||
	    multicast->subscriber_count))
		ret = -EOPNOTSUPP;
	free(multicast);
	if (ret)
		return ret;
	plan = calloc(1, sizeof(*plan));
	if (!plan)
		return -ENOMEM;
	ret = xpon_service_plan_compile(candidate, plan);
	if (!ret)
		ret = validate_capabilities(provider, plan);
	if (!ret)
		ret = apply_plan(provider, plan, mib_generation, false);
	free(plan);
	return ret;
}

static bool provider_supports_backend(void *private_data, uint8_t backend)
{
	struct xpon_provider *provider = private_data;

	if (!provider)
		return false;
	/* No multicast/IGMP/per-object-PM capability exists in the frozen v4
	 * kernel ABI yet.  Existing MEs use OMCI_BACKEND_NONE and never call this
	 * hook; all backend-gated schemas therefore remain undisclosed. */
	return backend == OMCI_BACKEND_NONE;
}

static int provider_authentication_status(void *private_data, uint8_t status)
{
	struct xpon_provider *provider = private_data;
	int ret;

	if (!provider || status > 4)
		return -EINVAL;
	if (status <= 1)
		return 0;
	/*
	 * Stock maps CTC authentication failure states 2..4 to GPON silence.
	 * The clean-room ABI deliberately exposes no guessed vendor silence
	 * register.  Fence every local service, poison this coordinator and let
	 * the supervisor execute its bounded STOP path after the successful OMCI
	 * acknowledgement.
	 */
	ret = wan_event(provider, XPON_WAN_FENCE, provider->generation, NULL);
	if (ret)
		return poison_provider(provider);
	provider->poisoned = true;
	return 0;
}

static int sync_wan_plan(struct xpon_provider *provider,
	const struct xpon_service_plan *plan, uint32_t generation)
{
	struct xpon_wan_identity wan_identity;
	bool wan_identity_valid;
	int ret;

	ret = gate_status(provider, generation, 0, 0);
	if (ret)
		return ret;
	ret = probe_wan_identity(provider, &wan_identity, &wan_identity_valid);
	if (ret)
		return ret;
	ret = wan_event(provider, XPON_WAN_PREPARE, generation, plan);
	if (ret) {
		if (ret == -EACCES || ret == -EPERM)
			return ret;
		return wan_abort_or_fence(provider, generation, ret);
	}
	/* Revalidate O5, OMCC, epoch, generation and flags at the commit edge. */
	ret = gate_status(provider, generation, 0, 0);
	if (ret)
		return wan_abort_or_fence(provider, generation, ret);
	ret = wan_event(provider, XPON_WAN_COMMIT, generation, plan);
	if (ret) {
		if (wan_event(provider, XPON_WAN_FENCE, generation, NULL))
			return poison_provider(provider);
		return poison_provider(provider);
	}
	ret = gate_status(provider, generation, 0, 0);
	if (ret) {
		if (wan_event(provider, XPON_WAN_FENCE, generation, NULL))
			return poison_provider(provider);
		return poison_provider(provider);
	}
	publish_active_plan(provider, plan, &wan_identity,
		wan_identity_valid);
	return 0;
}

static int recover_wan_plan(struct xpon_provider *provider,
	const struct xpon_service_plan *plan, uint32_t generation)
{
	struct xpon_wan_identity wan_identity;
	bool wan_identity_valid;
	int ret;

	ret = gate_status(provider, generation, 0, 0);
	if (ret)
		return ret;
	ret = probe_wan_identity(provider, &wan_identity, &wan_identity_valid);
	if (ret)
		return ret;
	ret = wan_event(provider, XPON_WAN_RECOVER, generation, plan);
	if (ret)
		return ret;
	/* A successful RECOVER reply is not enough if O5/OMCC or the immutable
	 * kernel graph changed while netifd was being recreated. */
	ret = gate_status(provider, generation, 0, 0);
	if (ret) {
		(void)wan_event(provider, XPON_WAN_FENCE, generation, NULL);
		provider->wan_suspended = false;
		return poison_provider(provider);
	}
	provider->wan_suspended = false;
	publish_active_plan(provider, plan, &wan_identity,
		wan_identity_valid);
	return 0;
}

static int recover_or_sync_wan_plan(struct xpon_provider *provider,
	const struct xpon_service_plan *plan, uint32_t generation)
{
	bool expected_suspended = provider->wan_suspended;
	int ret = recover_wan_plan(provider, plan, generation);

	if (!ret)
		return 0;
	/* With no process-local SUSPEND acknowledgement, EPROTO proves that the
	 * adapter has no retained graph.  This is the normal first-boot or
	 * xpond-only restart path, so PREPARE+COMMIT is safe. */
	if (!expected_suspended && ret == -EPROTO)
		return sync_wan_plan(provider, plan, generation);
	/* Policy rejection happens before xpon-wan activates any resource and
	 * deliberately leaves the durable snapshot suspended for an admin fix. */
	if (ret == -EACCES || ret == -EPERM)
		return ret;
	/* A lost/invalid RECOVER result is outcome-unknown.  Never fall through
	 * to PREPARE because that could duplicate an already active handoff. */
	(void)wan_event(provider, XPON_WAN_FENCE, generation, NULL);
	provider->wan_suspended = false;
	return poison_provider(provider);
}

static const struct omci_provider_ops provider_operations = {
	.apply = provider_apply,
	.authentication_status = provider_authentication_status,
	.supports_backend = provider_supports_backend,
};

struct xpon_provider *xpon_provider_create_with_transport(
	const struct xpon_provider_transport *transport)
{
	struct xpon_provider *provider;
	struct xpon_nl_status capabilities;
	struct xpon_nl_status status;

	if (!transport || !transport->context || !transport->command ||
	    !transport->get_caps || !transport->get_status ||
	    !transport->wan_event)
		return NULL;
	provider = calloc(1, sizeof(*provider));
	if (!provider) {
		if (transport->destroy)
			transport->destroy(transport->context);
		return NULL;
	}
	provider->transport = *transport;
	provider->active_plan = calloc(1, sizeof(*provider->active_plan));
	if (!provider->active_plan) {
		xpon_provider_destroy(provider);
		return NULL;
	}
	if (provider->transport.get_caps(provider->transport.context,
		&capabilities) ||
	    capabilities.abi_version != AIROHA_XPON_GENL_VERSION ||
	    (capabilities.capabilities & AIROHA_XPON_CAPS_REQUIRED) !=
		AIROHA_XPON_CAPS_REQUIRED ||
	    provider->transport.get_status(provider->transport.context,
			&status) ||
	    status.abi_version != AIROHA_XPON_GENL_VERSION) {
		xpon_provider_destroy(provider);
		return NULL;
	}
	provider->capabilities = capabilities.capabilities;
	provider->max_tconts = capabilities.max_tconts;
	provider->max_gems = capabilities.max_gems;
	provider->max_queues = capabilities.max_queues;
	provider->max_schedulers = capabilities.max_schedulers;
	provider->max_traffic_descriptors =
		capabilities.max_traffic_descriptors;
	if (!provider->max_tconts || !provider->max_gems ||
	    !provider->max_queues || !provider->max_schedulers ||
	    !provider->max_traffic_descriptors) {
		xpon_provider_destroy(provider);
		return NULL;
	}
	provider->activation_epoch = status.activation_epoch;
	provider->generation = status.generation;
	provider->status_flags = status.flags;
	provider->activation_ready =
		status.state == AIROHA_XPON_O5 && status.omcc_valid &&
		status.los_valid && !status.los && !status.flags;
	return provider;
}

int xpon_provider_constrain_inventory(const struct xpon_provider *provider,
	struct omci_inventory *inventory)
{
	if (!provider || !inventory || !provider->max_tconts ||
	    !provider->max_gems || !provider->max_queues ||
	    !provider->max_schedulers)
		return -EINVAL;
	if (inventory->total_tconts > provider->max_tconts)
		inventory->total_tconts = provider->max_tconts;
	if (inventory->total_gem_ports > provider->max_gems)
		inventory->total_gem_ports = provider->max_gems;
	if (inventory->total_priority_queues > provider->max_queues)
		inventory->total_priority_queues = provider->max_queues;
	if (inventory->total_schedulers > provider->max_schedulers)
		inventory->total_schedulers = provider->max_schedulers;
	if (!inventory->total_tconts || !inventory->total_gem_ports ||
	    !inventory->total_priority_queues || !inventory->total_schedulers)
		return -ENOSPC;
	return 0;
}

struct xpon_provider *xpon_provider_create(void)
{
	struct live_context *live = calloc(1, sizeof(*live));
	struct xpon_provider_transport transport = {
		.context = live,
		.command = live_command,
		.get_caps = live_get_caps,
		.get_status = live_get_status,
		.wan_event = live_wan_event,
		.wan_probe = live_wan_probe,
		.destroy = live_destroy,
	};

	if (!live)
		return NULL;
	live->netlink = xpon_nl_open();
	if (!live->netlink) {
		free(live);
		return NULL;
	}
	return xpon_provider_create_with_transport(&transport);
}

void xpon_provider_destroy(struct xpon_provider *provider)
{
	if (!provider)
		return;
	free(provider->active_plan);
	if (provider->transport.destroy)
		provider->transport.destroy(provider->transport.context);
	memset(provider, 0, sizeof(*provider));
	free(provider);
}

const struct omci_provider_ops *xpon_provider_operations(void)
{
	return &provider_operations;
}

uint32_t xpon_provider_generation(const struct xpon_provider *provider)
{
	return provider ? provider->generation : 0;
}

uint64_t xpon_provider_activation_epoch(const struct xpon_provider *provider)
{
	return provider ? provider->activation_epoch : 0;
}

int xpon_provider_bootstrap(struct xpon_provider *provider,
	const struct omci_mib *committed)
{
	struct xpon_service_plan *plan;
	int ret;

	if (!provider || !committed)
		return -EINVAL;
	if (provider->poisoned)
		return -EUCLEAN;
	if (!provider->activation_ready)
		return -ENOLINK;
	plan = calloc(1, sizeof(*plan));
	if (!plan)
		return -ENOMEM;
	ret = xpon_service_plan_compile(committed, plan);
	if (!ret)
		ret = validate_capabilities(provider, plan);
	if (ret)
		goto out;
	if (provider->generation == committed->generation) {
		if (provider->status_flags &
		    AIROHA_XPON_STATUS_GRAPH_FENCED) {
			if (provider->generation == UINT32_MAX)
				ret = -EOVERFLOW;
			else
				ret = apply_plan(provider, plan,
					provider->generation + 1, true);
		} else {
			ret = recover_or_sync_wan_plan(provider, plan,
				committed->generation);
		}
	} else if (provider->generation != UINT32_MAX &&
		   committed->generation == provider->generation + 1) {
		ret = apply_plan(provider, plan, committed->generation, false);
	} else {
		ret = fence_and_reconcile(provider, provider->generation);
	}
out:
	free(plan);
	return ret;
}

int xpon_provider_ready(struct xpon_provider *provider)
{
	struct xpon_nl_status status;
	int ret;

	if (!provider)
		return -EINVAL;
	if (provider->poisoned)
		return -EUCLEAN;
	ret = provider->transport.get_status(provider->transport.context,
		&status);
	if (ret)
		return ret;
	if (status.abi_version != AIROHA_XPON_GENL_VERSION)
		return poison_provider(provider);
	if (status.activation_epoch != provider->activation_epoch ||
	    status.generation != provider->generation) {
		/* The provider is created before the supervisor issues START, so one
		 * initial epoch change is expected.  Terminally fence any durable WAN
		 * snapshot under the previous tuple before adopting the new one.  Using
		 * the new tuple here would create an anti-replay watermark that rejects
		 * generation zero of the fresh activation. */
		/* Epoch zero exists only before the first START and is not a valid
		 * XPON-WAN/1 tuple, so there can be no durable handoff to fence. */
		if (provider->activation_epoch) {
			ret = wan_event(provider, XPON_WAN_FENCE,
				provider->generation, NULL);
			if (ret)
				return poison_provider(provider);
		}
		provider->activation_epoch = status.activation_epoch;
		provider->generation = status.generation;
		provider->wan_suspended = false;
	}
	if (status.flags & AIROHA_XPON_STATUS_CANDIDATE_OPEN)
		return fence_and_reconcile(provider, status.generation);
	if (status.state != AIROHA_XPON_O5 || !status.omcc_valid ||
	    !status.los_valid || status.los ||
	    (status.flags & AIROHA_XPON_STATUS_RESET_PENDING)) {
		if (status.activation_epoch && !provider->wan_suspended) {
			ret = wan_event(provider, XPON_WAN_SUSPEND,
				status.generation, NULL);
			if (!ret)
				provider->wan_suspended = true;
			else if (ret != -ENOENT)
				return fence_and_reconcile(provider,
					status.generation);
		}
		provider->activation_ready = false;
		return -EAGAIN;
	}
	provider->activation_epoch = status.activation_epoch;
	provider->generation = status.generation;
	provider->status_flags = status.flags;
	if (status.flags & (AIROHA_XPON_STATUS_RECONCILE_REQUIRED |
			    AIROHA_XPON_STATUS_GRAPH_FENCED |
			    AIROHA_XPON_STATUS_QDMA_FAULT)) {
		/* QDMA reset and Type-B POP retain the immutable graph in the same
		 * epoch/generation.  Keep the exact WAN snapshot recoverable while
		 * replaying hardware through the typed kernel command. */
		ret = 0;
		if (status.activation_epoch && !provider->wan_suspended) {
			ret = wan_event(provider, XPON_WAN_SUSPEND,
				status.generation, NULL);
			if (!ret)
				provider->wan_suspended = true;
			else if (ret == -ENOENT)
				ret = 0;
		}
		if (!ret)
			ret = common_command(provider, AIROHA_XPON_CMD_RECONCILE,
				status.generation, false, NULL);
		if (!ret)
			ret = refresh_status(provider, &status);
		if (ret || status.activation_epoch != provider->activation_epoch ||
		    status.generation != provider->generation ||
		    status.state != AIROHA_XPON_O5 || !status.omcc_valid ||
		    !status.los_valid || status.los ||
		    status.flags)
			return fence_and_reconcile(provider,
				provider->generation);
		provider->status_flags = 0;
	}
	provider->activation_ready = true;
	return 0;
}

int xpon_provider_health(struct xpon_provider *provider)
{
	struct xpon_nl_status status;
	struct xpon_wan_identity identity;
	int ret;

	if (!provider)
		return -EINVAL;
	if (provider->poisoned)
		return -EUCLEAN;
	ret = provider->transport.get_status(provider->transport.context,
		&status);
	if (ret) {
		/* The kernel could not even be asked; no epoch/generation/flag can
		 * be trusted, so this is unconditionally terminal regardless of
		 * whether a SUSPEND was outstanding (xw_core_fence tears down the
		 * suspended graph too). */
		if (wan_event(provider, XPON_WAN_FENCE,
			provider->generation, NULL))
			return poison_provider(provider);
		provider->activation_ready = false;
		provider->wan_suspended = false;
		provider->wan_resync_required = true;
		return ret;
	}
	if (status.abi_version != AIROHA_XPON_GENL_VERSION)
		return poison_provider(provider);
	if (status.activation_epoch != provider->activation_epoch) {
		uint64_t old_epoch = provider->activation_epoch;
		int fence_ret;

		/* A new epoch is a full activation boundary.  Fence with the new
		 * authoritative tuple, then make xpond exit so its AF_PACKET socket
		 * is closed; the supervisor will reopen an empty queue before START. */
		provider->activation_epoch = status.activation_epoch;
		fence_ret = wan_event(provider, XPON_WAN_FENCE,
			status.generation, NULL);
		provider->activation_epoch = old_epoch;
		provider->activation_ready = false;
		provider->wan_suspended = false;
		if (fence_ret && fence_ret != -ENOENT &&
		    fence_ret != -ECONNREFUSED)
			return poison_provider(provider);
		return -ESTALE;
	}
	if (status.generation != provider->generation ||
	    (status.flags & AIROHA_XPON_STATUS_CANDIDATE_OPEN)) {
		(void)wan_event(provider, XPON_WAN_FENCE,
			status.generation, NULL);
		provider->wan_suspended = false;
		return poison_provider(provider);
	}
	/*
	 * Below this point epoch and generation are confirmed unchanged: any
	 * fault is recovery inside the same optical/OMCC session, never a new
	 * registration (see xpon_preserve_graph_for_reconcile_locked() in the
	 * kernel).  SUSPEND keeps xpon-wan's exact desired snapshot instead of
	 * terminally fencing it, so RECOVER can replay it byte-for-byte once
	 * the kernel confirms the graph is coherent again.  FENCE stays
	 * reserved for the epoch/generation-changed cases above and for any
	 * step below that itself fails or leaves an uncertain outcome.
	 */
	if ((status.flags & AIROHA_XPON_STATUS_RESET_PENDING) ||
	    status.state != AIROHA_XPON_O5 || !status.omcc_valid ||
	    !status.los_valid || status.los) {
		/* Type-B POP/LOS and reset recovery retain epoch, generation and MIB.
		 * Suspend once, keep the OMCI socket queued, and recover the same
		 * graph when O5 returns.  O7 with the same epoch is treated as this
		 * transient window; a real Disable-SN is authoritative via epoch. */
		if (provider->activation_ready && !provider->wan_suspended) {
			if (wan_event(provider, XPON_WAN_SUSPEND,
				status.generation, NULL))
				return poison_provider(provider);
			provider->wan_suspended = true;
		}
		provider->activation_ready = false;
		provider->wan_resync_required = true;
		return -EAGAIN;
	}
	if (status.flags & (AIROHA_XPON_STATUS_RECONCILE_REQUIRED |
			     AIROHA_XPON_STATUS_GRAPH_FENCED |
			     AIROHA_XPON_STATUS_QDMA_FAULT)) {
		int reconcile_ret;

		/*
		 * O5/OMCC/LOS are already confirmed above; a QDMA fault does not
		 * regress the PLOAM state, so this is frequently reached without
		 * ever observing RESET_PENDING in a 1 Hz poll.  Suspend here too
		 * if the branch above has not already done so.
		 */
		if (provider->activation_ready && !provider->wan_suspended) {
			if (wan_event(provider, XPON_WAN_SUSPEND,
				status.generation, NULL))
				return poison_provider(provider);
			provider->wan_suspended = true;
		}
		provider->activation_ready = false;
		reconcile_ret = common_command(provider,
			AIROHA_XPON_CMD_RECONCILE, status.generation, false,
			NULL);
		if (!reconcile_ret)
			reconcile_ret = gate_status(provider, provider->generation,
				0, 0);
		if (reconcile_ret) {
			/*
			 * The kernel itself could not finish reconciling: this is
			 * the genuinely outcome-uncertain case that stays terminal.
			 * Do not weaken the anti-replay guarantee by leaving the
			 * local handoff merely suspended.
			 */
			(void)wan_event(provider, XPON_WAN_FENCE,
				provider->generation, NULL);
			provider->wan_suspended = false;
			return poison_provider(provider);
		}
		/* Kernel graph is coherent again in the same epoch/generation;
		 * fall through to the RECOVER/resync branch below. */
	}
	if (provider->wan_suspended) {
		if (!provider->active_plan_valid) {
			/* SUSPEND carries no services, so nothing was lost, but this
			 * process never learned a snapshot to replay.  Wait for the
			 * OMCI engine to (re)compile and commit a graph. */
			return -EAGAIN;
		}
		ret = recover_wan_plan(provider, provider->active_plan,
			provider->generation);
		if (ret) {
			if (ret == -EACCES || ret == -EPERM)
				return ret;
			(void)wan_event(provider, XPON_WAN_FENCE,
				provider->generation, NULL);
			provider->wan_suspended = false;
			return poison_provider(provider);
		}
		provider->status_flags = 0;
		provider->activation_ready = true;
		return 0;
	}
	if (!status.flags) {
		if (!provider->transport.wan_probe) {
			provider->activation_ready = true;
			return 0;
		}
		ret = provider->transport.wan_probe(
			provider->transport.context, &identity);
		if (ret) {
			provider->wan_resync_required = true;
			return -EAGAIN;
		}
		if (!provider->wan_identity_valid ||
		    !wan_identity_equal(&provider->wan_identity, &identity))
			provider->wan_resync_required = true;
		if (!provider->wan_resync_required) {
			provider->activation_ready = true;
			return 0;
		}
		if (!provider->active_plan_valid)
			return -EAGAIN;
		ret = recover_or_sync_wan_plan(provider, provider->active_plan,
			provider->generation);
		if (ret)
			return ret;
		provider->activation_ready = true;
		return 0;
	}
	(void)wan_event(provider, XPON_WAN_FENCE, status.generation, NULL);
	provider->wan_suspended = false;
	return poison_provider(provider);
}

int xpon_provider_telemetry(struct xpon_provider *provider,
	struct omci_runtime_telemetry *telemetry)
{
	struct xpon_nl_status status;
	int ret;

	if (!provider || !telemetry)
		return -EINVAL;
	ret = provider->transport.get_status(provider->transport.context,
		&status);
	if (ret)
		return ret;
	if (status.abi_version != AIROHA_XPON_GENL_VERSION)
		return -EPROTONOSUPPORT;
	memset(telemetry, 0, sizeof(*telemetry));
	telemetry->ploamd_rx = status.ploamd_rx;
	telemetry->ploamu_tx = status.ploamu_tx;
	telemetry->rx_drops = status.rx_drops;
	telemetry->tx_drops = status.tx_drops;
	telemetry->qdma_resets = status.qdma_resets;
	telemetry->grant_done = status.grant_done;
	telemetry->bwmap_errors = status.bwmap_errors;
	telemetry->fifo_errors = status.fifo_errors;
	telemetry->gem_interleave_errors = status.gem_interleave_errors;
	telemetry->tx_late = status.tx_late;
	telemetry->alignment_underrun = status.alignment_underrun;
	telemetry->pop_up_irqs = status.pop_up_irqs;
	telemetry->fec_stop_events = status.fec_stop_events;
	telemetry->optical_watchdog_resets = status.optical_watchdog_resets;
	telemetry->ber_intervals = status.ber_intervals;
	telemetry->bip_errors = status.bip_errors;
	telemetry->rei_tx = status.rei_tx;
	telemetry->fec_corrected_bytes = status.fec_corrected_bytes;
	telemetry->fec_corrected_codewords = status.fec_corrected_codewords;
	telemetry->fec_uncorrectable_codewords =
		status.fec_uncorrectable_codewords;
	telemetry->fec_total_codewords = status.fec_total_codewords;
	telemetry->fec_seconds = status.fec_seconds;
	telemetry->ddmi_temperature = status.ddmi_temperature;
	telemetry->ddmi_voltage = status.ddmi_voltage;
	telemetry->ddmi_bias_current = status.ddmi_bias_current;
	telemetry->ddmi_tx_power = status.ddmi_tx_power;
	telemetry->ddmi_rx_power = status.ddmi_rx_power;
	telemetry->ddmi_valid = status.ddmi_valid;
	telemetry->ddmi_alarm = status.ddmi_alarm;
	telemetry->state = status.state;
	telemetry->los_valid = status.los_valid;
	telemetry->los = status.los;
	telemetry->lof = status.lof;
	telemetry->rogue = status.rogue;
	telemetry->carrier = status.carrier;
	telemetry->optical_fault = status.optical_fault;
	return 0;
}

int xpon_provider_fence(struct xpon_provider *provider)
{
	if (!provider)
		return -EINVAL;
	if (!provider->activation_epoch)
		return 0;
	return wan_event(provider, XPON_WAN_FENCE, provider->generation, NULL);
}

bool xpon_provider_poisoned(const struct xpon_provider *provider)
{
	return provider && provider->poisoned;
}
