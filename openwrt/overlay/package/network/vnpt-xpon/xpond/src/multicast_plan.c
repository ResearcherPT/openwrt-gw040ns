// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "multicast_plan.h"

#define OMCI_MASK(index) (UINT16_C(1) << (OMCI_MAX_ATTRIBUTES - (index)))

static uint16_t get_be16(const uint8_t *value)
{
	return ((uint16_t)value[0] << 8) | value[1];
}

static uint32_t get_be32(const uint8_t *value)
{
	return ((uint32_t)value[0] << 24) | ((uint32_t)value[1] << 16) |
		((uint32_t)value[2] << 8) | value[3];
}

static int attribute(const struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t index, void *value, size_t length,
	bool optional)
{
	const struct omci_me_schema *schema = omci_schema_find(class_id);
	size_t produced = 0;
	int ret;

	if (!schema)
		return -EOPNOTSUPP;
	ret = omci_mib_read(mib, schema, entity_id, OMCI_MASK(index), value,
		length, &produced);
	if (ret == -ENODATA && optional) {
		memset(value, 0, length);
		return 0;
	}
	if (ret)
		return ret;
	return produced == length ? 0 : -EBADMSG;
}

static int attribute_u8(const struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t index, uint8_t *value, bool optional)
{
	return attribute(mib, class_id, entity_id, index, value,
		sizeof(*value), optional);
}

static int attribute_u16(const struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t index, uint16_t *value, bool optional)
{
	uint8_t wire[2];
	int ret = attribute(mib, class_id, entity_id, index, wire,
		sizeof(wire), optional);

	if (!ret)
		*value = get_be16(wire);
	return ret;
}

static int attribute_u32(const struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t index, uint32_t *value, bool optional)
{
	uint8_t wire[4];
	int ret = attribute(mib, class_id, entity_id, index, wire,
		sizeof(wire), optional);

	if (!ret)
		*value = get_be32(wire);
	return ret;
}

static int copy_table(const struct omci_mib_instance *instance,
	uint8_t attribute_index, size_t row_size, void *destination,
	size_t row_capacity, size_t *row_count)
{
	const uint8_t *rows;
	size_t length;
	int ret = omci_mib_table(instance, attribute_index, &rows, &length);

	if (ret == -ENOENT) {
		*row_count = 0;
		return 0;
	}
	if (ret)
		return ret;
	if (length % row_size || length / row_size > row_capacity)
		return -EBADMSG;
	memcpy(destination, rows, length);
	*row_count = length / row_size;
	return 0;
}

static bool igmp_version_valid(uint8_t version)
{
	return version == 1 || version == 2 || version == 3 ||
		version == 16 || version == 17;
}

static int validate_acl(const uint8_t rows[][24], size_t count)
{
	size_t index;

	for (index = 0; index < count; index++) {
		uint16_t key = get_be16(rows[index]);
		uint16_t row_id = key & 0x03ff;
		uint8_t part = (key >> 11) & 7;
		size_t first;

		if (key & 0xc400 || part > 2)
			return -EBADMSG;
		if (!part)
			continue;
		for (first = 0; first < count; first++) {
			uint16_t candidate = get_be16(rows[first]);

			if (!(candidate & 0x3800) &&
			    (candidate & 0x03ff) == row_id)
				break;
		}
		if (first == count)
			return -EINVAL;
	}
	return 0;
}

static int compile_iwtp(const struct omci_mib *mib,
	const struct omci_mib_instance *instance,
	struct xpon_multicast_iwtp *output)
{
	const struct omci_mib_instance *gem;
	bool explicit_port_present = false;
	size_t index;
	int ret;

	output->entity_id = instance->entity_id;
	ret = attribute_u16(mib, 281, instance->entity_id, 1,
		&output->gem_ctp_entity, false);
	if (!ret)
		ret = attribute_u8(mib, 281, instance->entity_id, 2,
			&output->interworking_option, false);
	if (!ret)
		ret = attribute_u16(mib, 281, instance->entity_id, 3,
			&output->service_profile, false);
	if (!ret)
		ret = attribute_u16(mib, 281, instance->entity_id, 7,
			&output->gal_profile, false);
	if (ret)
		return ret;
	if (output->interworking_option != 0 &&
	    output->interworking_option != 1 &&
	    output->interworking_option != 5)
		return -EINVAL;
	gem = omci_mib_find_const(mib, 268, output->gem_ctp_entity);
	if (!gem)
		return -ENOENT;
	ret = attribute_u16(mib, 268, gem->entity_id, 1,
		&output->gem_port_id, false);
	if (ret || output->gem_port_id > 0x0fff)
		return ret ? ret : -ERANGE;
	ret = copy_table(instance, 9, 12, output->ipv4,
		OMCI_MIB_MAX_TABLE_ROWS, &output->ipv4_count);
	if (!ret)
		ret = copy_table(instance, 10, 24, output->ipv6,
			OMCI_MIB_MAX_TABLE_ROWS, &output->ipv6_count);
	if (ret)
		return ret;
	for (index = 0; index < output->ipv4_count; index++) {
		uint16_t port = get_be16(output->ipv4[index]);
		uint32_t start = get_be32(output->ipv4[index] + 4);
		uint32_t stop = get_be32(output->ipv4[index] + 8);

		if (port > 0x0fff || start > stop ||
		    (start & UINT32_C(0xf0000000)) != UINT32_C(0xe0000000) ||
		    (stop & UINT32_C(0xf0000000)) != UINT32_C(0xe0000000))
			return -EINVAL;
		if (port == output->gem_port_id)
			explicit_port_present = true;
	}
	for (index = 0; index < output->ipv6_count; index++) {
		uint16_t port = get_be16(output->ipv6[index]);

		if (port > 0x0fff)
			return -EINVAL;
		if (port == output->gem_port_id)
			explicit_port_present = true;
	}
	return explicit_port_present ? 0 : -EINVAL;
}

static int compile_profile(const struct omci_mib *mib,
	const struct omci_mib_instance *instance,
	struct xpon_multicast_profile *output)
{
	uint8_t downstream[3];
	int ret;

	output->entity_id = instance->entity_id;
	ret = attribute_u8(mib, 309, instance->entity_id, 1,
		&output->igmp_version, false);
	if (!ret)
		ret = attribute_u8(mib, 309, instance->entity_id, 2,
			&output->igmp_function, false);
	if (!ret)
		ret = attribute_u8(mib, 309, instance->entity_id, 3,
			&output->immediate_leave, false);
	if (!ret)
		ret = attribute_u16(mib, 309, instance->entity_id, 4,
			&output->upstream_tci, true);
	if (!ret)
		ret = attribute_u8(mib, 309, instance->entity_id, 5,
			&output->upstream_tag_control, true);
	if (!ret)
		ret = attribute_u32(mib, 309, instance->entity_id, 6,
			&output->upstream_rate, true);
	if (!ret)
		ret = attribute_u8(mib, 309, instance->entity_id, 10,
			&output->robustness, true);
	if (!ret)
		ret = attribute_u32(mib, 309, instance->entity_id, 11,
			&output->querier_ipv4, true);
	if (!ret)
		ret = attribute_u32(mib, 309, instance->entity_id, 12,
			&output->query_interval, true);
	if (!ret)
		ret = attribute_u32(mib, 309, instance->entity_id, 13,
			&output->query_max_response, true);
	if (!ret)
		ret = attribute_u32(mib, 309, instance->entity_id, 14,
			&output->last_member_query_interval, true);
	if (!ret)
		ret = attribute_u8(mib, 309, instance->entity_id, 15,
			&output->unauthorized_join, true);
	if (!ret)
		ret = attribute(mib, 309, instance->entity_id, 16, downstream,
			sizeof(downstream), true);
	if (ret)
		return ret;
	output->downstream_control = downstream[0];
	output->downstream_tci = get_be16(downstream + 1);
	if (!igmp_version_valid(output->igmp_version) ||
	    output->igmp_function > 2 || output->immediate_leave > 1 ||
	    output->upstream_tag_control > 3 || output->unauthorized_join > 1 ||
	    output->downstream_control > 7)
		return -EINVAL;
	ret = copy_table(instance, 7, 24, output->dynamic_acl,
		OMCI_MIB_MAX_TABLE_ROWS, &output->dynamic_acl_count);
	if (!ret)
		ret = copy_table(instance, 8, 24, output->static_acl,
			OMCI_MIB_MAX_TABLE_ROWS, &output->static_acl_count);
	if (!ret)
		ret = validate_acl(output->dynamic_acl, output->dynamic_acl_count);
	if (!ret)
		ret = validate_acl(output->static_acl, output->static_acl_count);
	return ret;
}

static int validate_owner(const struct omci_mib *mib, uint16_t entity_id,
	uint8_t owner_type)
{
	if (owner_type > 1)
		return -EINVAL;
	return omci_mib_find_const(mib, owner_type ? 130 : 47, entity_id) ?
		0 : -ENOENT;
}

static int compile_subscriber(const struct omci_mib *mib,
	const struct omci_mib_instance *instance,
	struct xpon_multicast_subscriber *output)
{
	size_t index;
	int ret;

	output->entity_id = instance->entity_id;
	ret = attribute_u8(mib, 310, instance->entity_id, 1,
		&output->owner_type, false);
	if (!ret)
		ret = attribute_u16(mib, 310, instance->entity_id, 2,
			&output->profile_entity, false);
	if (!ret)
		ret = attribute_u16(mib, 310, instance->entity_id, 3,
			&output->max_groups, true);
	if (!ret)
		ret = attribute_u32(mib, 310, instance->entity_id, 4,
			&output->max_bandwidth, true);
	if (!ret)
		ret = attribute_u8(mib, 310, instance->entity_id, 5,
			&output->enforce_bandwidth, true);
	if (ret)
		return ret;
	ret = validate_owner(mib, instance->entity_id, output->owner_type);
	if (ret || output->enforce_bandwidth > 1)
		return ret ? ret : -EINVAL;
	ret = copy_table(instance, 6, 20, output->package,
		OMCI_MIB_MAX_TABLE_ROWS, &output->package_count);
	if (!ret)
		ret = copy_table(instance, 7, 22, output->preview,
			OMCI_MIB_MAX_TABLE_ROWS, &output->preview_count);
	if (ret)
		return ret;
	if (!output->package_count) {
		if (!output->profile_entity || !omci_mib_find_const(mib, 309,
		    output->profile_entity))
			return -ENOENT;
		return 0;
	}
	for (index = 0; index < output->package_count; index++) {
		uint16_t key = get_be16(output->package[index]);
		uint16_t vid = get_be16(output->package[index] + 2);
		uint16_t profile = get_be16(output->package[index] + 10);

		if (key & 0xfc00 ||
		    (vid > 4097 && vid != UINT16_MAX) || !profile ||
		    !omci_mib_find_const(mib, 309, profile))
			return -EINVAL;
		if (index && (get_be16(output->package[index - 1]) & 0x03ff) >=
		    (key & 0x03ff))
			return -EINVAL;
	}
	return 0;
}

int xpon_multicast_plan_compile(const struct omci_mib *mib,
	struct xpon_multicast_plan *plan)
{
	size_t ordinal;

	if (!mib || !plan)
		return -EINVAL;
	memset(plan, 0, sizeof(*plan));
	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *instance =
			omci_mib_nth(mib, ordinal);
		int ret = 0;

		switch (instance->class_id) {
		case 281:
			if (plan->iwtp_count >= XPON_MULTICAST_MAX_IWTPS)
				return -ENOSPC;
			ret = compile_iwtp(mib, instance,
				&plan->iwtp[plan->iwtp_count]);
			if (!ret)
				plan->iwtp_count++;
			break;
		case 309:
			if (plan->profile_count >= XPON_MULTICAST_MAX_PROFILES)
				return -ENOSPC;
			ret = compile_profile(mib, instance,
				&plan->profile[plan->profile_count]);
			if (!ret)
				plan->profile_count++;
			break;
		case 310:
			if (plan->subscriber_count >=
			    XPON_MULTICAST_MAX_SUBSCRIBERS)
				return -ENOSPC;
			ret = compile_subscriber(mib, instance,
				&plan->subscriber[plan->subscriber_count]);
			if (!ret)
				plan->subscriber_count++;
			break;
		case 311: {
			uint8_t owner_type;

			ret = attribute_u8(mib, 311, instance->entity_id, 1,
				&owner_type, false);
			if (!ret)
				ret = validate_owner(mib, instance->entity_id,
					owner_type);
			if (!ret && !omci_mib_find_const(mib, 310,
			    instance->entity_id))
				ret = -ENOENT;
			break;
		}
		default:
			break;
		}
		if (ret)
			return ret;
	}
	return 0;
}
