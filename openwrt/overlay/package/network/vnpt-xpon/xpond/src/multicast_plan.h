/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_MULTICAST_PLAN_H
#define XPOND_MULTICAST_PLAN_H

#include <stddef.h>
#include <stdint.h>

#include "omci_mib.h"

#define XPON_MULTICAST_MAX_IWTPS 32
#define XPON_MULTICAST_MAX_PROFILES 32
#define XPON_MULTICAST_MAX_SUBSCRIBERS 32

struct xpon_multicast_iwtp {
	uint16_t entity_id;
	uint16_t gem_ctp_entity;
	uint16_t gem_port_id;
	uint16_t service_profile;
	uint16_t gal_profile;
	uint8_t interworking_option;
	size_t ipv4_count;
	size_t ipv6_count;
	uint8_t ipv4[OMCI_MIB_MAX_TABLE_ROWS][12];
	uint8_t ipv6[OMCI_MIB_MAX_TABLE_ROWS][24];
};

struct xpon_multicast_profile {
	uint16_t entity_id;
	uint16_t upstream_tci;
	uint32_t upstream_rate;
	uint32_t querier_ipv4;
	uint32_t query_interval;
	uint32_t query_max_response;
	uint32_t last_member_query_interval;
	uint8_t igmp_version;
	uint8_t igmp_function;
	uint8_t immediate_leave;
	uint8_t upstream_tag_control;
	uint8_t robustness;
	uint8_t unauthorized_join;
	uint8_t downstream_control;
	uint16_t downstream_tci;
	size_t dynamic_acl_count;
	size_t static_acl_count;
	uint8_t dynamic_acl[OMCI_MIB_MAX_TABLE_ROWS][24];
	uint8_t static_acl[OMCI_MIB_MAX_TABLE_ROWS][24];
};

struct xpon_multicast_subscriber {
	uint16_t entity_id;
	uint16_t profile_entity;
	uint16_t max_groups;
	uint32_t max_bandwidth;
	uint8_t owner_type;
	uint8_t enforce_bandwidth;
	size_t package_count;
	size_t preview_count;
	uint8_t package[OMCI_MIB_MAX_TABLE_ROWS][20];
	uint8_t preview[OMCI_MIB_MAX_TABLE_ROWS][22];
};

struct xpon_multicast_plan {
	size_t iwtp_count;
	size_t profile_count;
	size_t subscriber_count;
	struct xpon_multicast_iwtp iwtp[XPON_MULTICAST_MAX_IWTPS];
	struct xpon_multicast_profile profile[XPON_MULTICAST_MAX_PROFILES];
	struct xpon_multicast_subscriber
		subscriber[XPON_MULTICAST_MAX_SUBSCRIBERS];
};

/* Compile and validate the complete G.988 multicast graph.  The result is a
 * userspace contract, not a vendor ioctl or a guessed kernel ABI. */
int xpon_multicast_plan_compile(const struct omci_mib *mib,
	struct xpon_multicast_plan *plan);

#endif
