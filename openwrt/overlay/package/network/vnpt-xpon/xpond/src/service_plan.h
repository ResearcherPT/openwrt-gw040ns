/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_SERVICE_PLAN_H
#define XPOND_SERVICE_PLAN_H

#include <stddef.h>
#include <stdint.h>

#include "airoha_xpon_uapi.h"
#include "omci_mib.h"
#include "xpon_service_v4.h"

#define XPON_PLAN_MAX_TCONTS 31
#define XPON_PLAN_MAX_GEMS 256
#define XPON_PLAN_MAX_ENDPOINTS 32
#define XPON_PLAN_MAX_QUEUES 248
#define XPON_PLAN_MAX_SCHEDULERS 31
#define XPON_PLAN_MAX_TDS 64
#define XPON_PLAN_MAX_HANDOFFS XPON_PLAN_MAX_ENDPOINTS
#define XPON_PLAN_MAX_VLAN_ROWS OMCI_MIB_MAX_TABLE_ROWS
#define XPON_PLAN_MAX_RULES 256
#define XPON_PLAN_NO_TCONT UINT8_MAX
#define XPON_PLAN_NO_ENDPOINT UINT8_MAX

struct xpon_plan_tcont {
	uint16_t entity_id;
	uint16_t alloc_id;
	uint8_t logical_index;
	uint8_t policy;
};

struct xpon_plan_gem {
	uint16_t entity_id;
	uint16_t port_id;
	uint16_t alloc_id;
	uint8_t logical_tcont;
	uint8_t direction;
	uint8_t queue;
	uint16_t upstream_queue;
	uint16_t upstream_td;
	uint16_t downstream_queue;
	uint16_t downstream_td;
};

struct xpon_plan_queue {
	uint32_t maximum_bytes;
	uint32_t allocated_bytes;
	uint32_t backpressure_time_us;
	uint32_t backpressure_threshold_bytes;
	uint16_t entity_id;
	uint16_t related_port;
	uint16_t parent_entity;
	uint16_t scheduler_entity;
	uint16_t traffic_descriptor;
	uint8_t direction;
	uint8_t parent_type;
	uint8_t omci_priority;
	uint8_t hw_queue;
	uint8_t weight;
};

struct xpon_plan_scheduler {
	uint16_t entity_id;
	uint16_t tcont_entity;
	uint16_t parent_scheduler;
	uint8_t policy;
	uint8_t priority_weight;
};

struct xpon_plan_td {
	uint32_t cir;
	uint32_t pir;
	uint32_t cbs;
	uint32_t pbs;
	uint16_t entity_id;
	uint8_t colour_mode;
	uint8_t ingress_marking;
	uint8_t egress_marking;
	uint8_t meter_type;
};

struct xpon_plan_handoff {
	uint32_t service_id;
	uint32_t endpoint_service_id;
	uint16_t local_slot;
	uint8_t type;
};

struct xpon_plan_rule {
	uint32_t service_id;
	uint16_t gem_port;
	uint16_t vlan_id;
	uint16_t flags;
	uint16_t mapper_entity;
	uint16_t vlan_profile_entity;
	uint8_t direction;
	uint8_t logical_tcont;
	uint8_t pbit;
	uint8_t queue;
	uint8_t endpoint;
	struct xpon_v4_match match;
	struct xpon_v4_transform transform;
};

struct xpon_service_plan {
	size_t tcont_count;
	size_t gem_count;
	size_t endpoint_count;
	size_t queue_count;
	size_t scheduler_count;
	size_t td_count;
	size_t handoff_count;
	size_t rule_count;
	struct xpon_plan_tcont tcont[XPON_PLAN_MAX_TCONTS];
	struct xpon_plan_gem gem[XPON_PLAN_MAX_GEMS];
	struct xpon_v4_endpoint endpoint[XPON_PLAN_MAX_ENDPOINTS];
	struct xpon_plan_queue queue[XPON_PLAN_MAX_QUEUES];
	struct xpon_plan_scheduler scheduler[XPON_PLAN_MAX_SCHEDULERS];
	struct xpon_plan_td td[XPON_PLAN_MAX_TDS];
	struct xpon_plan_handoff handoff[XPON_PLAN_MAX_HANDOFFS];
	struct xpon_plan_rule rule[XPON_PLAN_MAX_RULES];
};

/* Compile only fully connected resources.  Partially provisioned OMCI MEs
 * remain in the candidate MIB but are deliberately absent from the live
 * plan until all mandatory pointers resolve. */
int xpon_service_plan_compile(const struct omci_mib *mib,
	struct xpon_service_plan *plan);
bool xpon_service_plan_requires_v4(const struct xpon_service_plan *plan);
int xpon_service_plan_validate_transition(const struct omci_mib *committed,
	const struct omci_mib *candidate);

#endif
