// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "service_plan.h"

#define OMCI_MASK(index) (UINT16_C(1) << (OMCI_MAX_ATTRIBUTES - (index)))
#define OMCI_CLASS_TCONT 262
#define OMCI_CLASS_GEM_IWTP 266
#define OMCI_CLASS_GEM_CTP 268
#define OMCI_CLASS_PRIORITY_QUEUE 277
#define OMCI_CLASS_SCHEDULER 278
#define OMCI_CLASS_TRAFFIC_DESCRIPTOR 280
#define OMCI_CLASS_ONU_G 256
#define OMCI_CLASS_ONU2_G 257
#define OMCI_CLASS_UNI_G 264
#define OMCI_CLASS_CIRCUIT_PACK 6
#define OMCI_CLASS_GAL_ETHERNET 272
#define OMCI_CLASS_MAPPER 130
#define OMCI_CLASS_BRIDGE_PROFILE 45
#define OMCI_CLASS_BRIDGE_PORT 47
#define OMCI_CLASS_VLAN_OPERATION 78
#define OMCI_CLASS_VLAN_FILTER 84
#define OMCI_CLASS_EXTENDED_VLAN 171
#define OMCI_CLASS_PPTP_ETHERNET_UNI 11
#define OMCI_CLASS_VEIP 329

#define OMCI_TP_MAPPER 3
#define OMCI_TP_PPTP_ETHERNET_UNI 1
#define OMCI_TP_VEIP 11

struct mapper_owner {
	uint8_t endpoint;
	uint16_t ani_bridge_port;
	uint16_t uni_bridge_port;
};

struct vlan_prototype {
	uint16_t profile_entity;
	/* Preserve class-171 owner when a class-84 filter becomes rule owner. */
	uint16_t dscp_profile_entity;
	uint8_t direction;
	/* Mapper option 0 classifies an otherwise unmarked frame by IP DSCP. */
	bool dscp_unmarked;
	struct xpon_v4_match match;
	struct xpon_v4_transform transform;
};

static uint16_t get_be16(const uint8_t *value)
{
	return (uint16_t)value[0] << 8 | value[1];
}

static uint32_t get_be32(const uint8_t *value)
{
	return (uint32_t)value[0] << 24 | (uint32_t)value[1] << 16 |
		(uint32_t)value[2] << 8 | value[3];
}

static uint32_t crc32c_update(uint32_t crc, const uint8_t *data,
	size_t length)
{
	while (length--) {
		unsigned int bit;

		crc ^= *data++;
		for (bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^
				(UINT32_C(0x82f63b78) & (0U - (crc & 1U)));
	}
	return crc;
}

static uint32_t endpoint_service_id(const struct xpon_v4_endpoint *endpoint)
{
	uint8_t canonical[14];
	uint32_t crc;

	canonical[0] = 'x';
	canonical[1] = 'p';
	canonical[2] = 's';
	canonical[3] = 4;
	canonical[4] = endpoint->bridge_id >> 8;
	canonical[5] = endpoint->bridge_id;
	canonical[6] = endpoint->ani_bridge_port >> 8;
	canonical[7] = endpoint->ani_bridge_port;
	canonical[8] = endpoint->uni_bridge_port >> 8;
	canonical[9] = endpoint->uni_bridge_port;
	canonical[10] = endpoint->entity_id >> 8;
	canonical[11] = endpoint->entity_id;
	canonical[12] = endpoint->type;
	canonical[13] = endpoint->port_number;
	crc = ~crc32c_update(UINT32_MAX, canonical, sizeof(canonical));
	return crc;
}

static int attribute_pointer(const struct omci_mib_instance *instance,
	uint8_t attribute_index, size_t length, const uint8_t **value)
{
	const struct omci_me_schema *schema;
	size_t offset;

	if (!instance || !value || !(instance->present_mask &
		OMCI_MASK(attribute_index)))
		return -ENOENT;
	schema = omci_schema_find(instance->class_id);
	if (!schema || omci_schema_attribute_offset(schema, attribute_index,
		&offset) || offset > instance->data_length ||
		length > instance->data_length - offset)
		return -EINVAL;
	*value = instance->data + offset;
	return 0;
}

static int attribute_u8(const struct omci_mib_instance *instance,
	uint8_t attribute_index, uint8_t *value)
{
	const uint8_t *data;
	int ret = attribute_pointer(instance, attribute_index, 1, &data);

	if (!ret)
		*value = data[0];
	return ret;
}

static int attribute_u16(const struct omci_mib_instance *instance,
	uint8_t attribute_index, uint16_t *value)
{
	const uint8_t *data;
	int ret = attribute_pointer(instance, attribute_index, 2, &data);

	if (!ret)
		*value = get_be16(data);
	return ret;
}

static int attribute_u32(const struct omci_mib_instance *instance,
	uint8_t attribute_index, uint32_t *value)
{
	const uint8_t *data;
	int ret = attribute_pointer(instance, attribute_index, 4, &data);

	if (!ret)
		*value = get_be32(data);
	return ret;
}

static int attribute_dscp_map(const struct omci_mib_instance *instance,
	uint8_t attribute_index, uint8_t map[64])
{
	const uint8_t *packed;
	uint8_t group;
	int ret;

	ret = attribute_pointer(instance, attribute_index, 24, &packed);
	if (ret)
		return ret;
	/* Stock convertDSCPMap2Pbit() consumes each 24-bit network-order word
	 * from bit 23 downwards in 3-bit fields: eight groups, eight DSCPs each. */
	for (group = 0; group < 8; group++) {
		uint32_t word = (uint32_t)packed[group * 3] << 16 |
			(uint32_t)packed[group * 3 + 1] << 8 |
			packed[group * 3 + 2];
		uint8_t slot;

		for (slot = 0; slot < 8; slot++)
			map[group * 8 + slot] =
				(word >> (21 - slot * 3)) & 7;
	}
	return 0;
}

static int validate_connectivity_mode(const struct omci_mib *mib)
{
	const struct omci_mib_instance *onu2 = omci_mib_find_const(mib,
		OMCI_CLASS_ONU2_G, 0);
	uint8_t mode;

	if (!onu2 || attribute_u8(onu2, 12, &mode))
		return -ENODATA;
	/* G.988 code points backed by this compiler: 1:M mapper, 1:P filter
	 * and their 1:MP composition.  Multi-UNI N:* models require a different
	 * downstream ownership backend and are deliberately not advertised. */
	return mode == 0 || mode == 2 || mode == 3 || mode == 5 ?
		0 : -EOPNOTSUPP;
}

static bool pointer_null(uint16_t pointer)
{
	return !pointer || pointer == UINT16_MAX;
}

static const struct xpon_plan_tcont *find_tcont(
	const struct xpon_service_plan *plan, uint16_t entity_id)
{
	size_t index;

	for (index = 0; index < plan->tcont_count; index++)
		if (plan->tcont[index].entity_id == entity_id)
			return &plan->tcont[index];
	return NULL;
}

static const struct xpon_plan_gem *find_gem_entity(
	const struct xpon_service_plan *plan, uint16_t entity_id)
{
	size_t index;

	for (index = 0; index < plan->gem_count; index++)
		if (plan->gem[index].entity_id == entity_id)
			return &plan->gem[index];
	return NULL;
}

static bool alloc_id_unassigned(uint16_t alloc_id)
{
	/* Stock initializes G-040NS T-CONTs to 0x00ff, while G.988 uses
	 * 0xffff.  Neither sentinel may accidentally become a live service. */
	return alloc_id == 0x00ff || alloc_id == 0xffff;
}

static int compile_tconts(const struct omci_mib *mib,
	struct xpon_service_plan *plan)
{
	size_t ordinal;

	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *instance = omci_mib_nth(mib,
			ordinal);
		struct xpon_plan_tcont *target;
		uint16_t alloc_id;
		uint8_t policy = 0;
		size_t index;

		if (instance->class_id != OMCI_CLASS_TCONT ||
		    instance->entity_id < 0x8000 ||
		    instance->entity_id >= 0x8000 + XPON_PLAN_MAX_TCONTS)
			continue;
		if (attribute_u16(instance, 1, &alloc_id) ||
		    alloc_id > 0x0fff || alloc_id_unassigned(alloc_id))
			continue;
		(void)attribute_u8(instance, 3, &policy);
		for (index = 0; index < plan->tcont_count; index++)
			if (plan->tcont[index].alloc_id == alloc_id)
				return -EEXIST;
		if (plan->tcont_count == XPON_PLAN_MAX_TCONTS)
			return -ENOSPC;
		target = &plan->tcont[plan->tcont_count++];
		target->entity_id = instance->entity_id;
		target->alloc_id = alloc_id;
		target->logical_index = instance->entity_id - 0x8000;
		target->policy = policy;
	}
	return 0;
}

static const struct xpon_plan_queue *find_queue(
	const struct xpon_service_plan *plan, uint16_t entity_id)
{
	size_t index;

	for (index = 0; index < plan->queue_count; index++)
		if (plan->queue[index].entity_id == entity_id)
			return &plan->queue[index];
	return NULL;
}

static const struct xpon_plan_scheduler *find_scheduler(
	const struct xpon_service_plan *plan, uint16_t entity_id)
{
	size_t index;

	for (index = 0; index < plan->scheduler_count; index++)
		if (plan->scheduler[index].entity_id == entity_id)
			return &plan->scheduler[index];
	return NULL;
}

static const struct xpon_plan_td *find_td(
	const struct xpon_service_plan *plan, uint16_t entity_id)
{
	size_t index;

	for (index = 0; index < plan->td_count; index++)
		if (plan->td[index].entity_id == entity_id)
			return &plan->td[index];
	return NULL;
}

static int compile_td(const struct omci_mib *mib,
	struct xpon_service_plan *plan, uint16_t entity_id)
{
	const struct omci_mib_instance *instance;
	struct xpon_plan_td *target;

	if (pointer_null(entity_id) || find_td(plan, entity_id))
		return 0;
	instance = omci_mib_find_const(mib, OMCI_CLASS_TRAFFIC_DESCRIPTOR,
		entity_id);
	if (!instance)
		return -ENOLINK;
	if (plan->td_count == XPON_PLAN_MAX_TDS)
		return -ENOSPC;
	target = &plan->td[plan->td_count];
	memset(target, 0, sizeof(*target));
	target->entity_id = entity_id;
	(void)attribute_u32(instance, 1, &target->cir);
	(void)attribute_u32(instance, 2, &target->pir);
	(void)attribute_u32(instance, 3, &target->cbs);
	(void)attribute_u32(instance, 4, &target->pbs);
	(void)attribute_u8(instance, 5, &target->colour_mode);
	(void)attribute_u8(instance, 6, &target->ingress_marking);
	(void)attribute_u8(instance, 7, &target->egress_marking);
	(void)attribute_u8(instance, 8, &target->meter_type);
	if (target->colour_mode > 1 || target->ingress_marking > 7 ||
	    target->egress_marking > 7 || target->meter_type > 2)
		return -EINVAL;
	if (!target->pir) {
		if (target->cir || target->cbs || target->pbs)
			return -EINVAL;
	} else if (target->pir < target->cir || target->pbs < target->cbs) {
		return -EINVAL;
	}
	plan->td_count++;
	return 0;
}

static int compile_scheduler(const struct omci_mib *mib,
	struct xpon_service_plan *plan, uint16_t entity_id, unsigned int depth)
{
	const struct omci_mib_instance *instance;
	struct xpon_plan_scheduler value = { .entity_id = entity_id };
	const struct xpon_plan_tcont *tcont;
	int ret;

	if (pointer_null(entity_id) || find_scheduler(plan, entity_id))
		return 0;
	if (depth >= XPON_PLAN_MAX_SCHEDULERS)
		return -ELOOP;
	instance = omci_mib_find_const(mib, OMCI_CLASS_SCHEDULER, entity_id);
	if (!instance)
		return -ENOLINK;
	if (attribute_u16(instance, 1, &value.tcont_entity))
		value.tcont_entity = 0;
	if (attribute_u16(instance, 2, &value.parent_scheduler))
		value.parent_scheduler = 0;
	(void)attribute_u8(instance, 3, &value.policy);
	(void)attribute_u8(instance, 4, &value.priority_weight);
	if (value.policy > AIROHA_XPON_SCHEDULER_WRR ||
	    (!pointer_null(value.tcont_entity) &&
	     !pointer_null(value.parent_scheduler)))
		return -EINVAL;
	if (!pointer_null(value.tcont_entity)) {
		tcont = find_tcont(plan, value.tcont_entity);
		if (!tcont)
			return -ENOLINK;
	} else if (!pointer_null(value.parent_scheduler)) {
		ret = compile_scheduler(mib, plan, value.parent_scheduler,
			depth + 1);
		if (ret)
			return ret;
	} else {
		return -ENOLINK;
	}
	if (plan->scheduler_count == XPON_PLAN_MAX_SCHEDULERS)
		return -ENOSPC;
	plan->scheduler[plan->scheduler_count++] = value;
	return 0;
}

static uint32_t priority_queue_scale(const struct omci_mib *mib)
{
	const struct omci_mib_instance *onu2 = omci_mib_find_const(mib,
		OMCI_CLASS_ONU2_G, 0);
	uint16_t raw = 1;

	if (!attribute_u16(onu2, 14, &raw) && !raw)
		raw = 1;
	return raw;
}

static int compile_queue(const struct omci_mib *mib,
	struct xpon_service_plan *plan, uint16_t entity_id,
	uint16_t expected_parent, uint8_t *hw_queue)
{
	const struct omci_mib_instance *instance = omci_mib_find_const(mib,
		OMCI_CLASS_PRIORITY_QUEUE, entity_id);
	const uint8_t *related;
	struct xpon_plan_queue value = { .entity_id = entity_id };
	uint32_t scale = priority_queue_scale(mib);
	uint16_t priority, raw;
	int ret;

	if (find_queue(plan, entity_id)) {
		const struct xpon_plan_queue *queue = find_queue(plan, entity_id);

		if (expected_parent && queue->related_port != expected_parent)
			return -EINVAL;
		*hw_queue = queue->hw_queue;
		return 0;
	}
	if (!instance || attribute_pointer(instance, 6, 4, &related))
		return -ENOLINK;
	value.related_port = get_be16(related);
	priority = get_be16(related + 2);
	if (priority > 7 || (expected_parent &&
	    value.related_port != expected_parent))
		return -EINVAL;
	value.direction = entity_id & 0x8000 ?
		AIROHA_XPON_SERVICE_UPSTREAM :
		AIROHA_XPON_SERVICE_DOWNSTREAM;
	value.omci_priority = priority;
	/* Exact stock mapping: related priority 0 is Airoha queue 7. */
	value.hw_queue = (uint8_t)(~priority & 7U);
	if (attribute_u8(instance, 8, &value.weight))
		value.weight = 1;
	if (!attribute_u16(instance, 2, &raw)) {
		if (raw && scale > UINT32_MAX / raw)
			return -EOVERFLOW;
		value.maximum_bytes = raw * scale;
	}
	if (!attribute_u16(instance, 3, &raw)) {
		if (raw && scale > UINT32_MAX / raw)
			return -EOVERFLOW;
		value.allocated_bytes = raw * scale;
	}
	(void)attribute_u32(instance, 10, &value.backpressure_time_us);
	if (!attribute_u16(instance, 11, &raw)) {
		if (raw && scale > UINT32_MAX / raw)
			return -EOVERFLOW;
		value.backpressure_threshold_bytes = raw * scale;
	}
	if (!attribute_u16(instance, 7, &value.scheduler_entity) &&
	    !pointer_null(value.scheduler_entity)) {
		if (value.direction != AIROHA_XPON_SERVICE_UPSTREAM)
			return -EOPNOTSUPP;
		ret = compile_scheduler(mib, plan, value.scheduler_entity, 0);
		if (ret)
			return ret;
		value.parent_type = AIROHA_XPON_QUEUE_PARENT_SCHEDULER;
		value.parent_entity = value.scheduler_entity;
	} else {
		value.scheduler_entity = 0;
		value.parent_type =
			value.direction == AIROHA_XPON_SERVICE_UPSTREAM ?
			AIROHA_XPON_QUEUE_PARENT_TCONT :
			AIROHA_XPON_QUEUE_PARENT_UNI;
		value.parent_entity = value.related_port;
	}
	if (plan->queue_count == XPON_PLAN_MAX_QUEUES)
		return -ENOSPC;
	plan->queue[plan->queue_count++] = value;
	*hw_queue = value.hw_queue;
	return 0;
}

static int compile_gems(const struct omci_mib *mib,
	struct xpon_service_plan *plan)
{
	size_t ordinal;

	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *instance = omci_mib_nth(mib,
			ordinal);
		const struct xpon_plan_tcont *tcont = NULL;
		struct xpon_plan_gem *target;
		uint16_t port, tcont_pointer = 0, queue_pointer = 0;
		uint16_t upstream_td = 0, downstream_queue = 0;
		uint16_t downstream_td = 0;
		uint8_t direction, queue = 0;
		size_t index;

		if (instance->class_id != OMCI_CLASS_GEM_CTP)
			continue;
		/* Create messages may legally arrive in several steps.  Do not
		 * publish a GEM until the mandatory resource tuple is complete. */
		if (attribute_u16(instance, 1, &port) ||
		    attribute_u16(instance, 2, &tcont_pointer) ||
		    attribute_u8(instance, 3, &direction))
			continue;
		if (port >= 4096 || direction < 1 || direction > 3)
			return -EINVAL;
		if (direction != 2) {
			int queue_ret;

			tcont = find_tcont(plan, tcont_pointer);
			if (!tcont || attribute_u16(instance, 4, &queue_pointer))
				continue;
			queue_ret = compile_queue(mib, plan, queue_pointer,
				tcont_pointer, &queue);
			if (queue_ret == -ENOENT || queue_ret == -ENOLINK)
				continue;
			if (queue_ret)
				return queue_ret;
			if (find_queue(plan, queue_pointer)->direction !=
			    AIROHA_XPON_SERVICE_UPSTREAM)
				return -EINVAL;
		}
		(void)attribute_u16(instance, 5, &upstream_td);
		(void)attribute_u16(instance, 7, &downstream_queue);
		(void)attribute_u16(instance, 9, &downstream_td);
		if (!pointer_null(upstream_td)) {
			int ret = compile_td(mib, plan, upstream_td);

			if (ret)
				return ret;
		}
		if (!pointer_null(downstream_td)) {
			int ret = compile_td(mib, plan, downstream_td);

			if (ret)
				return ret;
		}
		if (!pointer_null(downstream_queue)) {
			uint8_t downstream_hw;
			int ret = compile_queue(mib, plan, downstream_queue, 0,
				&downstream_hw);

			if (ret)
				return ret;
			if (find_queue(plan, downstream_queue)->direction !=
			    AIROHA_XPON_SERVICE_DOWNSTREAM)
				return -EINVAL;
		}
		for (index = 0; index < plan->gem_count; index++)
			if (plan->gem[index].port_id == port)
				return -EEXIST;
		if (plan->gem_count == XPON_PLAN_MAX_GEMS)
			return -ENOSPC;
		target = &plan->gem[plan->gem_count++];
		target->entity_id = instance->entity_id;
		target->port_id = port;
		target->alloc_id = tcont ? tcont->alloc_id : UINT16_MAX;
		target->logical_tcont = tcont ? tcont->logical_index :
			XPON_PLAN_NO_TCONT;
		target->direction = direction;
		target->queue = queue;
		target->upstream_queue = queue_pointer;
		target->upstream_td = upstream_td;
		target->downstream_queue = downstream_queue;
		target->downstream_td = downstream_td;
	}
	return 0;
}

static const struct xpon_plan_gem *mapper_gem(
	const struct omci_mib *mib, const struct xpon_service_plan *plan,
	uint16_t iwtp_entity, uint16_t mapper_entity)
{
	const struct omci_mib_instance *iwtp = omci_mib_find_const(mib,
		OMCI_CLASS_GEM_IWTP, iwtp_entity);
	const struct omci_mib_instance *gal;
	uint16_t ctp, service_profile, gal_pointer, payload;
	uint8_t option;

	/* A 802.1p mapper points to a GEM IWTP.  The stock resolver follows
	 * only the IWTP's GEM-port-network-CTP connection pointer (attribute 1)
	 * to obtain the GEM port.  IW option and service-profile pointer describe
	 * the interworking function, not a back-reference to this mapper. */
	if (attribute_u16(iwtp, 1, &ctp) ||
	    attribute_u8(iwtp, 2, &option) || option != 5 ||
	    attribute_u16(iwtp, 3, &service_profile) ||
	    service_profile != mapper_entity ||
	    attribute_u16(iwtp, 7, &gal_pointer) ||
	    pointer_null(gal_pointer))
		return NULL;
	gal = omci_mib_find_const(mib, OMCI_CLASS_GAL_ETHERNET, gal_pointer);
	if (attribute_u16(gal, 1, &payload) || payload != 48)
		return NULL;
	return find_gem_entity(plan, ctp);
}

static bool mapper_has_live_branch(const struct omci_mib *mib,
	const struct xpon_service_plan *plan,
	const struct omci_mib_instance *mapper)
{
	uint8_t pbit;

	for (pbit = 0; pbit < 8; pbit++) {
		uint16_t iwtp;

		if (!attribute_u16(mapper, pbit + 2, &iwtp) &&
		    !pointer_null(iwtp) &&
		    mapper_gem(mib, plan, iwtp, mapper->entity_id))
			return true;
	}
	return false;
}

static int add_endpoint(struct xpon_service_plan *plan,
	const struct xpon_v4_endpoint *endpoint, uint8_t *index)
{
	struct xpon_v4_endpoint candidate = *endpoint;
	size_t ordinal;

	candidate.service_id = endpoint_service_id(&candidate);
	for (ordinal = 0; ordinal < plan->endpoint_count; ordinal++) {
		const struct xpon_v4_endpoint *current =
			&plan->endpoint[ordinal];

		if (current->bridge_id == candidate.bridge_id &&
		    current->ani_bridge_port == candidate.ani_bridge_port &&
		    current->uni_bridge_port == candidate.uni_bridge_port &&
		    current->entity_id == candidate.entity_id &&
		    current->type == candidate.type &&
		    current->port_number == candidate.port_number &&
		    current->administrative_state ==
			    candidate.administrative_state) {
			*index = ordinal;
			return 0;
		}
		if (current->bridge_id == candidate.bridge_id &&
		    current->entity_id == candidate.entity_id &&
		    current->type == candidate.type)
			return -EEXIST;
		if (current->service_id == candidate.service_id)
			return -EEXIST;
	}
	if (plan->endpoint_count == XPON_PLAN_MAX_ENDPOINTS)
		return -ENOSPC;
	plan->endpoint[plan->endpoint_count] = candidate;
	*index = plan->endpoint_count++;
	return 0;
}

static int endpoint_admin_state(const struct omci_mib *mib, uint8_t type,
	uint16_t entity_id, uint8_t *state)
{
	const struct omci_mib_instance *onu;
	const struct omci_mib_instance *instance;
	uint16_t class_id;
	uint8_t attribute;
	uint8_t onu_state = 0;
	uint8_t uni_state = 0;
	uint8_t pon_pack_state = 0;
	uint8_t endpoint_pack_state = 0;

	if (type == XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI) {
		class_id = OMCI_CLASS_PPTP_ETHERNET_UNI;
		attribute = 5;
	} else if (type == XPON_V4_ENDPOINT_VEIP) {
		class_id = OMCI_CLASS_VEIP;
		attribute = 1;
	} else {
		return -EOPNOTSUPP;
	}
	instance = omci_mib_find_const(mib, class_id, entity_id);
	if (!instance)
		return -ENOENT;
	if (attribute_u8(instance, attribute, state))
		*state = 0;
	if (type == XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI) {
		const struct omci_mib_instance *uni = omci_mib_find_const(mib,
			OMCI_CLASS_UNI_G, entity_id);

		if (uni && attribute_u8(uni, 2, &uni_state))
			uni_state = 0;
	}
	instance = omci_mib_find_const(mib, OMCI_CLASS_CIRCUIT_PACK, 0x0180);
	if (instance && attribute_u8(instance, 6, &pon_pack_state))
		pon_pack_state = 0;
	instance = omci_mib_find_const(mib, OMCI_CLASS_CIRCUIT_PACK,
		type == XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI ? 0x0101 : 0x010a);
	if (instance && attribute_u8(instance, 6, &endpoint_pack_state))
		endpoint_pack_state = 0;
	onu = omci_mib_find_const(mib, OMCI_CLASS_ONU_G, 0);
	if (onu && attribute_u8(onu, 7, &onu_state))
		onu_state = 0;
	if (*state > 1 || uni_state > 1 || onu_state > 1 ||
	    pon_pack_state > 1 || endpoint_pack_state > 1)
		return -EINVAL;
	/* ONU-G and the PON circuit pack are global parents.  UNI-G and the
	 * matching GE/VEIP circuit pack are endpoint parents.  Any locked ancestor
	 * removes the handoff from the candidate graph. */
	if (uni_state || onu_state || pon_pack_state || endpoint_pack_state)
		*state = 1;
	return 0;
}

static int bridge_owner(const struct omci_mib *mib,
	struct xpon_service_plan *plan,
	const struct omci_mib_instance *ani_port, struct mapper_owner *owner,
	size_t *owner_count)
{
	uint16_t bridge_id;
	uint8_t ani_port_number;
	size_t ordinal;
	bool endpoint_seen = false;

	if (attribute_u16(ani_port, 1, &bridge_id) ||
	    attribute_u8(ani_port, 2, &ani_port_number))
		return 0;
	if (!omci_mib_find_const(mib, OMCI_CLASS_BRIDGE_PROFILE, bridge_id))
		return -ENOLINK;
	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *port = omci_mib_nth(mib,
			ordinal);
		struct xpon_v4_endpoint endpoint = { 0 };
		uint16_t candidate_bridge, pointer;
		uint8_t port_number, type, endpoint_index;
		size_t previous;
		int ret;

		if (port->class_id != OMCI_CLASS_BRIDGE_PORT ||
		    port->entity_id == ani_port->entity_id ||
		    attribute_u16(port, 1, &candidate_bridge) ||
		    candidate_bridge != bridge_id ||
		    attribute_u8(port, 2, &port_number) ||
		    attribute_u8(port, 3, &type) ||
		    attribute_u16(port, 4, &pointer))
			continue;
		for (previous = 0; previous < ordinal; previous++) {
			const struct omci_mib_instance *other = omci_mib_nth(mib,
				previous);
			uint16_t other_bridge;
			uint8_t other_port;

			if (other->class_id == OMCI_CLASS_BRIDGE_PORT &&
			    !attribute_u16(other, 1, &other_bridge) &&
			    !attribute_u8(other, 2, &other_port) &&
			    other_bridge == bridge_id && other_port == port_number)
				return -EEXIST;
		}
		if (type != OMCI_TP_PPTP_ETHERNET_UNI &&
		    type != OMCI_TP_VEIP)
			continue;
		endpoint.bridge_id = bridge_id;
		endpoint.ani_bridge_port = ani_port->entity_id;
			endpoint.uni_bridge_port = port->entity_id;
			endpoint.entity_id = pointer;
			endpoint.type = type;
			/* The MAC bridge port number is OLT-local and may be any
			 * non-colliding value.  Local handoff must follow the physical
			 * PPTP entity (0x0101..0x0104), never that bridge number. */
			endpoint.port_number =
				type == OMCI_TP_PPTP_ETHERNET_UNI ?
				(pointer & 0xff) : 0;
		ret = endpoint_admin_state(mib, type, pointer,
			&endpoint.administrative_state);
		if (ret == -ENOENT)
			continue;
		if (ret)
			return ret;
		ret = add_endpoint(plan, &endpoint, &endpoint_index);
		if (ret)
			return ret;
		if (*owner_count == XPON_PLAN_MAX_ENDPOINTS)
			return -ENOSPC;
		owner[*owner_count].endpoint = endpoint_index;
		owner[*owner_count].ani_bridge_port = ani_port->entity_id;
		owner[*owner_count].uni_bridge_port = port->entity_id;
		(*owner_count)++;
		endpoint_seen = true;
	}
	/* An ANI bridge port may be created before its UNI-side peer. */
	return endpoint_seen ? 0 : -EAGAIN;
}

static int mapper_owners(const struct omci_mib *mib,
	struct xpon_service_plan *plan,
	const struct omci_mib_instance *mapper, struct mapper_owner *owner,
	size_t *owner_count)
{
	uint16_t pointer = UINT16_MAX;
	uint8_t type = 0;
	size_t ordinal;
	bool bridge_reference = false;
	int ret;

	*owner_count = 0;
	(void)attribute_u8(mapper, 13, &type);
	(void)attribute_u16(mapper, 1, &pointer);
	if (type == 1 || type == 7) {
		struct xpon_v4_endpoint endpoint = {
			.bridge_id = UINT16_MAX,
			.ani_bridge_port = UINT16_MAX,
			.uni_bridge_port = UINT16_MAX,
			.entity_id = pointer,
			.type = type == 1 ? XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI :
				XPON_V4_ENDPOINT_VEIP,
			.port_number = pointer & 0xff,
		};
		uint8_t endpoint_index;

		if (pointer_null(pointer))
			return -ENOLINK;
		ret = endpoint_admin_state(mib, endpoint.type, pointer,
			&endpoint.administrative_state);
		if (ret)
			return ret;
		ret = add_endpoint(plan, &endpoint, &endpoint_index);
		if (ret)
			return ret;
		owner[0].endpoint = endpoint_index;
		owner[0].ani_bridge_port = UINT16_MAX;
		owner[0].uni_bridge_port = UINT16_MAX;
		*owner_count = 1;
		return 0;
	}
	if (type != 0)
		return -EOPNOTSUPP;
	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *port = omci_mib_nth(mib,
			ordinal);
		uint16_t tp_pointer;
		uint8_t tp_type;

		if (port->class_id != OMCI_CLASS_BRIDGE_PORT ||
		    attribute_u8(port, 3, &tp_type) ||
		    attribute_u16(port, 4, &tp_pointer) ||
		    tp_type != OMCI_TP_MAPPER ||
		    tp_pointer != mapper->entity_id)
			continue;
		bridge_reference = true;
		ret = bridge_owner(mib, plan, port, owner, owner_count);
		if (ret && ret != -EAGAIN)
			return ret;
	}
	if (!bridge_reference)
		return 0;
	return *owner_count ? 0 : -EAGAIN;
}

static void vlan_prototype_identity(struct vlan_prototype *prototype)
{
	memset(prototype, 0, sizeof(*prototype));
	prototype->direction = AIROHA_XPON_SERVICE_UPSTREAM |
		AIROHA_XPON_SERVICE_DOWNSTREAM;
	prototype->match.tag_count = XPON_V4_TAGS_ANY;
	prototype->match.outer.vid = XPON_V4_VID_ANY;
	prototype->match.inner.vid = XPON_V4_VID_ANY;
	prototype->match.outer.pbit = XPON_V4_PBIT_ANY;
	prototype->match.inner.pbit = XPON_V4_PBIT_ANY;
	prototype->match.outer.dei = XPON_V4_DEI_ANY;
	prototype->match.inner.dei = XPON_V4_DEI_ANY;
	prototype->transform.outer.vid = XPON_V4_VID_COPY_OUTER;
	prototype->transform.inner.vid = XPON_V4_VID_COPY_INNER;
	prototype->transform.outer.pbit = XPON_V4_PBIT_COPY_OUTER;
	prototype->transform.inner.pbit = XPON_V4_PBIT_COPY_INNER;
	prototype->transform.outer.dei = XPON_V4_DEI_COPY;
	prototype->transform.inner.dei = XPON_V4_DEI_COPY;
}

static bool profile_associated(uint8_t association, uint16_t pointer,
	const struct mapper_owner *owner, uint16_t mapper, bool extended)
{
	if (extended) {
		if (association == 0)
			return pointer == owner->ani_bridge_port ||
				pointer == owner->uni_bridge_port;
		if (association == 1)
			return pointer == mapper;
		/* Type 2 (PPTP) and type 10 (VEIP) are checked by caller. */
		return false;
	}
	if (association == 2)
		return pointer == mapper;
	if (association == 3)
		return pointer == owner->ani_bridge_port ||
			pointer == owner->uni_bridge_port;
	return false;
}

static int treatment_tpid(uint8_t value, uint8_t *mode)
{
	static const uint8_t translation[8] = {
		XPON_V4_TPID_COPY_INNER,
		XPON_V4_TPID_COPY_OUTER,
		XPON_V4_TPID_OUTPUT_COPY_INNER_DEI,
		XPON_V4_TPID_OUTPUT_COPY_OUTER_DEI,
		XPON_V4_TPID_8100,
		0,
		XPON_V4_TPID_OUTPUT_DEI_0,
		XPON_V4_TPID_OUTPUT_DEI_1,
	};

	if (value == 5)
		return -EOPNOTSUPP;
	*mode = translation[value];
	return 0;
}

static int parse_extended_vlan(const struct omci_mib_instance *instance,
	const uint8_t *row, struct vlan_prototype *prototype, bool *deleted)
{
	uint32_t word;
	uint8_t downstream_wire = 0;
	uint8_t outer_pbit, inner_pbit;
	int ret;

	vlan_prototype_identity(prototype);
	prototype->profile_entity = instance->entity_id;
	prototype->dscp_profile_entity = instance->entity_id;
	*deleted = false;
	if (attribute_u16(instance, 3, &prototype->transform.input_tpid))
		prototype->transform.input_tpid = 0x8100;
	if (attribute_u16(instance, 4, &prototype->transform.output_tpid))
		prototype->transform.output_tpid = 0x8100;
	ret = attribute_u8(instance, 5, &downstream_wire);
	if (ret && ret != -ENOENT)
		return ret;
	if (downstream_wire > 1)
		return -EOPNOTSUPP;
	prototype->transform.downstream_mode = downstream_wire ?
		XPON_V4_DOWNSTREAM_TRANSPARENT : XPON_V4_DOWNSTREAM_INVERSE;
	if (!memcmp(row + 8, "\xff\xff\xff\xff\xff\xff\xff\xff", 8)) {
		*deleted = true;
		return 0;
	}

	word = get_be32(row);
	outer_pbit = word >> 28;
	prototype->match.outer.vid = (word >> 15) & 0x1fff;
	prototype->match.outer.tpid_mode = (word >> 12) & 7;
	if (prototype->match.outer.tpid_mode == 6 ||
	    prototype->match.outer.tpid_mode == 7)
		prototype->match.outer.dei =
			prototype->match.outer.tpid_mode - 6;
	if ((word & 0xfff) ||
	    (outer_pbit > 8 && outer_pbit != 14 && outer_pbit != 15) ||
	    (prototype->match.outer.vid > 4094 &&
	     prototype->match.outer.vid != XPON_V4_VID_ANY) ||
	    (prototype->match.outer.tpid_mode != 0 &&
	     prototype->match.outer.tpid_mode < 4))
		return -EINVAL;
	prototype->match.outer.pbit = outer_pbit == 14 ?
		XPON_V4_PBIT_ANY : outer_pbit;

	word = get_be32(row + 4);
	inner_pbit = word >> 28;
	prototype->match.inner.vid = (word >> 15) & 0x1fff;
	prototype->match.inner.tpid_mode = (word >> 12) & 7;
	if (prototype->match.inner.tpid_mode == 6 ||
	    prototype->match.inner.tpid_mode == 7)
		prototype->match.inner.dei =
			prototype->match.inner.tpid_mode - 6;
	prototype->match.extended_criteria = (word >> 4) & 0xff;
	if ((inner_pbit > 8 && inner_pbit != 14 && inner_pbit != 15) ||
	    (prototype->match.inner.vid > 4094 &&
	     prototype->match.inner.vid != XPON_V4_VID_ANY) ||
	    (prototype->match.inner.tpid_mode != 0 &&
	     prototype->match.inner.tpid_mode < 4) ||
	    prototype->match.extended_criteria > 2 || (word & 0xf) > 5)
		return -EINVAL;
	prototype->match.inner.pbit = inner_pbit == 14 ?
		XPON_V4_PBIT_ANY : inner_pbit;
	switch (word & 0xf) {
	case 0: prototype->match.ethertype = 0; break;
	case 1: prototype->match.ethertype = 0x0800; break;
	case 2: prototype->match.ethertype = 0x8863; break;
	case 3: prototype->match.ethertype = 0x0806; break;
	case 4: prototype->match.ethertype = 0x86dd; break;
	case 5: prototype->match.ethertype = 0x888e; break;
	}
	if (outer_pbit == XPON_V4_PBIT_NO_TAG &&
	    inner_pbit == XPON_V4_PBIT_NO_TAG)
		prototype->match.tag_count = XPON_V4_TAGS_UNTAGGED;
	else if (outer_pbit == XPON_V4_PBIT_NO_TAG)
		prototype->match.tag_count = XPON_V4_TAGS_SINGLE;
	else
		prototype->match.tag_count = XPON_V4_TAGS_DOUBLE;

	word = get_be32(row + 8);
	if (word & UINT32_C(0x3ff00000))
		return -EINVAL;
	prototype->transform.remove_tags = word >> 30;
	outer_pbit = (word >> 16) & 0xf;
	prototype->transform.outer.pbit = outer_pbit;
	prototype->transform.outer.vid = (word >> 3) & 0x1fff;
	ret = treatment_tpid(word & 7,
		&prototype->transform.outer.tpid_mode);
	if (!ret && (prototype->transform.outer.tpid_mode ==
		     XPON_V4_TPID_OUTPUT_DEI_0 ||
		     prototype->transform.outer.tpid_mode ==
		     XPON_V4_TPID_OUTPUT_DEI_1))
		prototype->transform.outer.dei =
			prototype->transform.outer.tpid_mode -
			XPON_V4_TPID_OUTPUT_DEI_0;
	if (ret || (outer_pbit > 10 && outer_pbit != 15) ||
	    (prototype->transform.outer.vid > 4097))
		return ret ? ret : -EINVAL;

	word = get_be32(row + 12);
	if (word & UINT32_C(0xfff00000))
		return -EINVAL;
	inner_pbit = (word >> 16) & 0xf;
	prototype->transform.inner.pbit = inner_pbit;
	prototype->transform.inner.vid = (word >> 3) & 0x1fff;
	ret = treatment_tpid(word & 7,
		&prototype->transform.inner.tpid_mode);
	if (!ret && (prototype->transform.inner.tpid_mode ==
		     XPON_V4_TPID_OUTPUT_DEI_0 ||
		     prototype->transform.inner.tpid_mode ==
		     XPON_V4_TPID_OUTPUT_DEI_1))
		prototype->transform.inner.dei =
			prototype->transform.inner.tpid_mode -
			XPON_V4_TPID_OUTPUT_DEI_0;
	if (ret || (inner_pbit > 10 && inner_pbit != 15) ||
	    (prototype->transform.inner.vid > 4097))
		return ret ? ret : -EINVAL;
	if (outer_pbit != XPON_V4_PBIT_NO_TAG &&
	    inner_pbit == XPON_V4_PBIT_NO_TAG)
		return -EOPNOTSUPP;
	prototype->transform.add_tags =
		(outer_pbit != XPON_V4_PBIT_NO_TAG) +
		(inner_pbit != XPON_V4_PBIT_NO_TAG);
	if (prototype->transform.remove_tags == 3)
		prototype->transform.flags |= XPON_V4_RULE_DISCARD;
	prototype->transform.flags |= XPON_V4_RULE_REQUIRES_V4;
	return 0;
}

static bool endpoint_profile_associated(const struct xpon_service_plan *plan,
	const struct mapper_owner *owner, uint8_t association, uint16_t pointer,
	bool extended)
{
	const struct xpon_v4_endpoint *endpoint =
		&plan->endpoint[owner->endpoint];

	if (extended)
		return (association == 2 &&
		 endpoint->type == XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI &&
		 pointer == endpoint->entity_id) ||
			(association == 10 &&
		 endpoint->type == XPON_V4_ENDPOINT_VEIP &&
		 pointer == endpoint->entity_id);
	return (association == 0 &&
	 endpoint->type == XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI &&
	 pointer == endpoint->entity_id) ||
		(association == 10 &&
	 endpoint->type == XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI &&
	 pointer == endpoint->entity_id) ||
		(association == 11 &&
	 endpoint->type == XPON_V4_ENDPOINT_VEIP &&
	 pointer == endpoint->entity_id);
}

static int find_extended_vlan(const struct omci_mib *mib,
	const struct xpon_service_plan *plan, const struct mapper_owner *owner,
	uint16_t mapper, struct vlan_prototype *prototype, size_t *count)
{
	size_t ordinal;
	bool profile_found = false;

	*count = 0;
	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *instance = omci_mib_nth(mib,
			ordinal);
		const uint8_t *rows;
		size_t rows_length, offset;
		uint16_t pointer;
		uint8_t association;
		int ret;

		if (instance->class_id != OMCI_CLASS_EXTENDED_VLAN ||
		    attribute_u8(instance, 1, &association) ||
		    attribute_u16(instance, 7, &pointer))
			continue;
		if (!profile_associated(association, pointer, owner, mapper, true) &&
		    !endpoint_profile_associated(plan, owner, association,
			    pointer, true))
			continue;
		if (profile_found)
			return -EEXIST;
		profile_found = true;
		ret = omci_mib_table(instance, 6, &rows, &rows_length);
		if (ret == -ENOENT)
			continue;
		if (ret || rows_length % 16)
			return ret ? ret : -EINVAL;
		for (offset = 0; offset < rows_length; offset += 16) {
			bool deleted;

			if (*count == XPON_PLAN_MAX_VLAN_ROWS)
				return -ENOSPC;
			ret = parse_extended_vlan(instance, rows + offset,
				&prototype[*count], &deleted);
			if (ret)
				return ret;
			if (!deleted)
				(*count)++;
		}
	}
	return 0;
}

static int find_legacy_vlan(const struct omci_mib *mib,
	const struct xpon_service_plan *plan, const struct mapper_owner *owner,
	uint16_t mapper, struct vlan_prototype prototype[3], size_t *count)
{
	size_t ordinal;

	*count = 0;
	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *instance = omci_mib_nth(mib,
			ordinal);
		uint16_t pointer, tci;
		uint8_t association = 0, upstream, downstream;
		struct vlan_prototype base;

		if (instance->class_id != OMCI_CLASS_VLAN_OPERATION ||
		    attribute_u8(instance, 1, &upstream) ||
		    attribute_u16(instance, 2, &tci) ||
		    attribute_u8(instance, 3, &downstream))
			continue;
		if (attribute_u8(instance, 4, &association))
			association = 0;
		if (association == 0)
			pointer = instance->entity_id;
		else if (attribute_u16(instance, 5, &pointer))
			continue;
		if (!profile_associated(association, pointer, owner, mapper,
			false) &&
		    !endpoint_profile_associated(plan, owner, association,
			    pointer, false))
			continue;
		if (*count)
			return -EEXIST;
		if (upstream > 2 || downstream > 1)
			return -EOPNOTSUPP;
		vlan_prototype_identity(&base);
		base.profile_entity = instance->entity_id;
		base.transform.downstream_mode = downstream ? 9 : 1;
		if (!upstream) {
			const struct omci_mib_instance *mapper_instance =
				omci_mib_find_const(mib, OMCI_CLASS_MAPPER,
					mapper);
			uint8_t option, default_pbit;

			if (attribute_u8(mapper_instance, 10, &option))
				return -ENODATA;
			if (option != 0 && option != 1 && option != 15)
				return -EINVAL;
			base.match.tag_count = XPON_V4_TAGS_SINGLE;
			prototype[0] = base;
			base.match.tag_count = XPON_V4_TAGS_DOUBLE;
			prototype[1] = base;
			if (option == 15) {
				*count = 2;
				continue;
			}
			base.match.tag_count = XPON_V4_TAGS_UNTAGGED;
			if (!option)
				base.dscp_unmarked = true;
			else {
				if (attribute_u8(mapper_instance, 12,
					&default_pbit) || default_pbit >= 8)
					return -ENODATA;
				base.transform.inner.pbit = default_pbit;
			}
			prototype[2] = base;
			*count = 3;
			continue;
		}
		base.transform.flags |= XPON_V4_RULE_REQUIRES_V4;
		base.transform.inner.vid = tci & 0xfff;
		base.transform.inner.pbit = tci >> 13;
		base.transform.inner.tpid_mode = XPON_V4_TPID_8100;
		base.match.tag_count = XPON_V4_TAGS_UNTAGGED;
		base.transform.add_tags = 1;
		prototype[0] = base;
		base.match.tag_count = XPON_V4_TAGS_SINGLE;
		if (upstream == 1)
			base.transform.remove_tags = 1;
		prototype[1] = base;
		*count = 2;
		if (upstream == 1) {
			base.match.tag_count = XPON_V4_TAGS_DOUBLE;
			prototype[2] = base;
			*count = 3;
		}
	}
	return 0;
}

enum vlan_filter_kind {
	VLAN_FILTER_NONE,
	VLAN_FILTER_VID,
	VLAN_FILTER_PBIT,
	VLAN_FILTER_TCI,
};

enum vlan_filter_tagged_action {
	VLAN_FILTER_BRIDGE,
	VLAN_FILTER_DISCARD,
	VLAN_FILTER_G,
	VLAN_FILTER_H,
	VLAN_FILTER_J,
};

static int find_vlan_filter(const struct omci_mib *mib,
	const struct mapper_owner *owner,
	const struct omci_mib_instance **filter, enum vlan_filter_kind *kind,
	enum vlan_filter_tagged_action *tagged_action, bool *untagged_allowed)
{
	static const struct {
		uint8_t operation;
		uint8_t kind;
		uint8_t tagged_action;
		bool untagged;
	} supported[] = {
		{ 0x00, VLAN_FILTER_NONE, VLAN_FILTER_BRIDGE, true },
		{ 0x01, VLAN_FILTER_NONE, VLAN_FILTER_DISCARD, true },
		{ 0x02, VLAN_FILTER_NONE, VLAN_FILTER_BRIDGE, false },
		{ 0x03, VLAN_FILTER_VID, VLAN_FILTER_H, true },
		{ 0x04, VLAN_FILTER_VID, VLAN_FILTER_H, false },
		{ 0x05, VLAN_FILTER_VID, VLAN_FILTER_G, true },
		{ 0x06, VLAN_FILTER_VID, VLAN_FILTER_G, false },
		{ 0x07, VLAN_FILTER_PBIT, VLAN_FILTER_H, true },
		{ 0x08, VLAN_FILTER_PBIT, VLAN_FILTER_H, false },
		{ 0x09, VLAN_FILTER_PBIT, VLAN_FILTER_G, true },
		{ 0x0a, VLAN_FILTER_PBIT, VLAN_FILTER_G, false },
		{ 0x0b, VLAN_FILTER_TCI, VLAN_FILTER_H, true },
		{ 0x0c, VLAN_FILTER_TCI, VLAN_FILTER_H, false },
		{ 0x0d, VLAN_FILTER_TCI, VLAN_FILTER_G, true },
		{ 0x0e, VLAN_FILTER_TCI, VLAN_FILTER_G, false },
		{ 0x0f, VLAN_FILTER_VID, VLAN_FILTER_H, true },
		{ 0x10, VLAN_FILTER_VID, VLAN_FILTER_H, false },
		{ 0x11, VLAN_FILTER_PBIT, VLAN_FILTER_H, true },
		{ 0x12, VLAN_FILTER_PBIT, VLAN_FILTER_H, false },
		{ 0x13, VLAN_FILTER_TCI, VLAN_FILTER_H, true },
		{ 0x14, VLAN_FILTER_TCI, VLAN_FILTER_H, false },
		{ 0x15, VLAN_FILTER_NONE, VLAN_FILTER_BRIDGE, false },
		{ 0x16, VLAN_FILTER_VID, VLAN_FILTER_J, true },
		{ 0x17, VLAN_FILTER_VID, VLAN_FILTER_J, false },
		{ 0x18, VLAN_FILTER_PBIT, VLAN_FILTER_J, true },
		{ 0x19, VLAN_FILTER_PBIT, VLAN_FILTER_J, false },
		{ 0x1a, VLAN_FILTER_TCI, VLAN_FILTER_J, true },
		{ 0x1b, VLAN_FILTER_TCI, VLAN_FILTER_J, false },
		{ 0x1c, VLAN_FILTER_VID, VLAN_FILTER_H, true },
		{ 0x1d, VLAN_FILTER_VID, VLAN_FILTER_H, false },
		{ 0x1e, VLAN_FILTER_PBIT, VLAN_FILTER_H, true },
		{ 0x1f, VLAN_FILTER_PBIT, VLAN_FILTER_H, false },
		{ 0x20, VLAN_FILTER_TCI, VLAN_FILTER_H, true },
		{ 0x21, VLAN_FILTER_TCI, VLAN_FILTER_H, false },
	};
	uint16_t entities[2] = {
		owner->ani_bridge_port, owner->uni_bridge_port,
	};
	size_t entity, index;

	*filter = NULL;
	*kind = VLAN_FILTER_NONE;
	*tagged_action = VLAN_FILTER_BRIDGE;
	*untagged_allowed = true;
	for (entity = 0; entity < 2; entity++) {
		const struct omci_mib_instance *candidate;
		uint8_t operation, entries;
		bool matched = false;

		if (entities[entity] == UINT16_MAX)
			continue;
		candidate = omci_mib_find_const(mib, OMCI_CLASS_VLAN_FILTER,
			entities[entity]);
		if (!candidate)
			continue;
		if (*filter)
			return -EOPNOTSUPP;
		if (attribute_u8(candidate, 2, &operation) ||
		    attribute_u8(candidate, 3, &entries))
			return -ENODATA;
		if (entries > 12)
			return -EINVAL;
		for (index = 0; index < sizeof(supported) /
				sizeof(supported[0]); index++)
			if (supported[index].operation == operation) {
				*kind = supported[index].kind;
				*tagged_action = supported[index].tagged_action;
				*untagged_allowed = supported[index].untagged;
				matched = true;
				break;
			}
		if (!matched)
			return -EOPNOTSUPP;
		*filter = candidate;
	}
	return 0;
}

static int add_rule(struct xpon_service_plan *plan, uint32_t service_id,
	const struct xpon_plan_gem *gem, uint8_t pbit, uint16_t flags,
	uint16_t mapper, uint8_t endpoint,
	const struct vlan_prototype *prototype)
{
	struct xpon_plan_rule *rule;
	uint8_t direction = (gem->direction == 1 ?
		AIROHA_XPON_SERVICE_UPSTREAM :
		 gem->direction == 2 ? AIROHA_XPON_SERVICE_DOWNSTREAM :
		 AIROHA_XPON_SERVICE_UPSTREAM |
		 AIROHA_XPON_SERVICE_DOWNSTREAM) & prototype->direction;

	if (!direction)
		return 0;
	if (plan->rule_count == XPON_PLAN_MAX_RULES)
		return -ENOSPC;
	rule = &plan->rule[plan->rule_count++];
	memset(rule, 0, sizeof(*rule));
	rule->service_id = service_id;
	rule->gem_port = gem->port_id;
	rule->vlan_id = AIROHA_XPON_VLAN_ANY;
	rule->flags = flags;
	rule->mapper_entity = mapper;
	rule->vlan_profile_entity = prototype->profile_entity;
	rule->direction = direction;
	rule->logical_tcont = gem->logical_tcont;
	rule->pbit = pbit;
	rule->queue = gem->queue;
	rule->endpoint = endpoint;
	rule->match = prototype->match;
	/*
	 * Each expanded class-171 row/P-bit branch receives a monotonically
	 * increasing service id.  Its low 16 bits are therefore a deterministic
	 * collision-free precedence within the bounded graph.
	 */
	rule->match.precedence = service_id & 0xffff;
	rule->transform = prototype->transform;
	if (prototype->match.tag_count == XPON_V4_TAGS_UNTAGGED)
		rule->flags |= AIROHA_XPON_SERVICE_MATCH_UNTAGGED;
	else if (prototype->match.tag_count == XPON_V4_TAGS_SINGLE ||
		 prototype->match.tag_count == XPON_V4_TAGS_DOUBLE)
		rule->flags |= AIROHA_XPON_SERVICE_MATCH_TAGGED;
	if (prototype->match.inner.vid <= 4094)
		rule->vlan_id = prototype->match.inner.vid;
	rule->transform.flags |= XPON_V4_RULE_REQUIRES_V4;
	return 0;
}

static int prototype_output_pbit(const struct vlan_prototype *prototype,
	uint8_t input_pbit, uint8_t *output)
{
	uint8_t pbit;

	if (prototype->transform.flags & XPON_V4_RULE_DISCARD) {
		*output = input_pbit;
		return 0;
	}
	if (prototype->transform.add_tags == 2)
		pbit = prototype->transform.outer.pbit;
	else if (prototype->transform.add_tags == 1)
		pbit = prototype->transform.inner.pbit;
	else if (prototype->match.tag_count == XPON_V4_TAGS_UNTAGGED &&
		 prototype->transform.inner.pbit <= 7)
		pbit = prototype->transform.inner.pbit;
	else
		pbit = input_pbit;
	if (pbit <= 7)
		*output = pbit;
	else if (pbit == XPON_V4_PBIT_COPY_INNER ||
		 pbit == XPON_V4_PBIT_COPY_OUTER)
		*output = input_pbit;
	else
		return -EOPNOTSUPP;
	return 0;
}

static bool prototype_output_depends_on_input(
	const struct vlan_prototype *prototype)
{
	uint8_t pbit;

	/* A discarded frame never reaches a GEM; one deterministic branch is
	 * enough to carry the fail-closed classifier. */
	if (prototype->transform.flags & XPON_V4_RULE_DISCARD)
		return false;
	if (prototype->transform.add_tags == 2)
		pbit = prototype->transform.outer.pbit;
	else if (prototype->transform.add_tags == 1)
		pbit = prototype->transform.inner.pbit;
	else if (prototype->match.tag_count == XPON_V4_TAGS_UNTAGGED &&
		 prototype->transform.inner.pbit <= 7)
		pbit = prototype->transform.inner.pbit;
	else
		return true;
	return pbit > 7;
}

static bool prototype_input_constraint(const struct vlan_prototype *prototype,
	uint8_t *pbit)
{
	if (prototype->match.tag_count == XPON_V4_TAGS_DOUBLE &&
	    prototype->match.outer.pbit <= 7) {
		*pbit = prototype->match.outer.pbit;
		return true;
	}
	if (prototype->match.tag_count != XPON_V4_TAGS_UNTAGGED &&
	    prototype->match.inner.pbit <= 7) {
		*pbit = prototype->match.inner.pbit;
		return true;
	}
	return false;
}

static bool prototype_uses_dscp(const struct vlan_prototype *prototype)
{
	return prototype->dscp_unmarked ||
		prototype->transform.outer.pbit == XPON_V4_PBIT_FROM_DSCP ||
		prototype->transform.inner.pbit == XPON_V4_PBIT_FROM_DSCP;
}

static int add_dscp_prototype_rules(const struct omci_mib *mib,
	struct xpon_service_plan *plan,
	const struct omci_mib_instance *mapper,
	const struct mapper_owner *owner,
	const struct vlan_prototype *prototype, uint32_t *sequence)
{
	const struct omci_mib_instance *map_owner = mapper;
	uint8_t map_attribute = 11;
	uint16_t downstream_gem[8];
	size_t downstream_count = 0;
	uint8_t dscp_map[64];
	uint8_t output_pbit;
	int ret;

	if (!prototype->dscp_unmarked) {
		map_owner = omci_mib_find_const(mib, OMCI_CLASS_EXTENDED_VLAN,
			prototype->dscp_profile_entity);
		map_attribute = 8;
	}
	ret = attribute_dscp_map(map_owner, map_attribute, dscp_map);
	if (ret)
		return ret;

	/* Stock creates one upstream classifier for every DSCP.  Grouping the
	 * disjoint code points by resulting P-bit is wire-equivalent and bounds a
	 * row expansion at eight rules.  Downstream has no IP-DSCP decision: GEM
	 * already identifies the branch, so install one inverse rule per GEM. */
	for (output_pbit = 0; output_pbit < 8; output_pbit++) {
		const struct xpon_plan_gem *gem;
		struct vlan_prototype expanded;
		uint64_t dscp_mask = 0;
		uint16_t iwtp;
		uint8_t dscp;
		size_t index;

		for (dscp = 0; dscp < 64; dscp++)
			if (dscp_map[dscp] == output_pbit)
				dscp_mask |= UINT64_C(1) << dscp;
		if (!dscp_mask ||
		    attribute_u16(mapper, output_pbit + 2, &iwtp) ||
		    pointer_null(iwtp))
			continue;
		gem = mapper_gem(mib, plan, iwtp, mapper->entity_id);
		if (!gem)
			continue;

		if (prototype->direction & AIROHA_XPON_SERVICE_UPSTREAM) {
			expanded = *prototype;
			expanded.direction = AIROHA_XPON_SERVICE_UPSTREAM;
			expanded.dscp_unmarked = false;
			expanded.match.dscp_mask = dscp_mask;
			if (expanded.transform.outer.pbit ==
			    XPON_V4_PBIT_FROM_DSCP)
				expanded.transform.outer.pbit = output_pbit;
			if (expanded.transform.inner.pbit ==
			    XPON_V4_PBIT_FROM_DSCP)
				expanded.transform.inner.pbit = output_pbit;
			ret = add_rule(plan,
				UINT32_C(0x40000000) | (*sequence)++, gem,
				output_pbit, 0, mapper->entity_id,
				owner->endpoint, &expanded);
			if (ret)
				return ret;
		}

		if (!(prototype->direction & AIROHA_XPON_SERVICE_DOWNSTREAM) ||
		    gem->direction == 1)
			continue;
		for (index = 0; index < downstream_count; index++)
			if (downstream_gem[index] == gem->port_id)
				break;
		if (index != downstream_count)
			continue;
		downstream_gem[downstream_count++] = gem->port_id;
		expanded = *prototype;
		expanded.direction = AIROHA_XPON_SERVICE_DOWNSTREAM;
		expanded.dscp_unmarked = false;
		expanded.match.dscp_mask = 0;
		/* Keep FROM_DSCP in a downstream-only inverse rule.  It is a
		 * wildcard for the OLT-side tag P-bit and is never executed by the
		 * forward transform. */
		ret = add_rule(plan,
			UINT32_C(0x40000000) | (*sequence)++, gem,
			output_pbit, 0, mapper->entity_id, owner->endpoint,
			&expanded);
		if (ret)
			return ret;
	}
	/* Stock class-171 treatment maps non-IP or malformed IP to P-bit 0.
	 * Class-130 option 0 has no such fallback: an untagged non-IP frame does
	 * not match xponmap and remains dropped. */
	if (!prototype->dscp_unmarked &&
	    (prototype->direction & AIROHA_XPON_SERVICE_UPSTREAM)) {
		const struct xpon_plan_gem *gem;
		struct vlan_prototype fallback = *prototype;
		uint16_t iwtp;

		if (!attribute_u16(mapper, 2, &iwtp) && !pointer_null(iwtp)) {
			gem = mapper_gem(mib, plan, iwtp, mapper->entity_id);
			if (gem) {
				fallback.direction = AIROHA_XPON_SERVICE_UPSTREAM;
				fallback.dscp_unmarked = false;
				fallback.match.dscp_mask = 0;
				fallback.match.dscp_non_ip = 1;
				if (fallback.transform.outer.pbit ==
				    XPON_V4_PBIT_FROM_DSCP)
					fallback.transform.outer.pbit = 0;
				if (fallback.transform.inner.pbit ==
				    XPON_V4_PBIT_FROM_DSCP)
					fallback.transform.inner.pbit = 0;
				ret = add_rule(plan,
					UINT32_C(0x40000000) | (*sequence)++, gem,
					0, 0, mapper->entity_id, owner->endpoint,
					&fallback);
				if (ret)
					return ret;
			}
		}
	}
	return 0;
}

static int add_prototype_rules(const struct omci_mib *mib,
	struct xpon_service_plan *plan,
	const struct omci_mib_instance *mapper,
	const struct mapper_owner *owner,
	const struct vlan_prototype *prototype, uint32_t *sequence)
{
	struct vlan_prototype resolved = *prototype;
	bool output_depends;
	bool input_constrained;
	uint8_t constrained_pbit = 0;
	uint8_t input_pbit;

	if (resolved.match.tag_count == XPON_V4_TAGS_UNTAGGED &&
	    !resolved.transform.add_tags &&
	    resolved.transform.inner.pbit > 7 &&
	    !(resolved.transform.flags & XPON_V4_RULE_DISCARD) &&
	    !resolved.dscp_unmarked) {
		uint8_t option, default_pbit;

		if (attribute_u8(mapper, 10, &option))
			return -ENODATA;
		if (option != 0 && option != 1 && option != 15)
			return -EINVAL;
		if (option == 15)
			return 0;
		if (!option)
			resolved.dscp_unmarked = true;
		else {
			if (attribute_u8(mapper, 12, &default_pbit) ||
			    default_pbit >= 8)
				return -ENODATA;
			resolved.transform.inner.pbit = default_pbit;
		}
	}
	if (prototype_uses_dscp(&resolved))
		return add_dscp_prototype_rules(mib, plan, mapper, owner,
			&resolved, sequence);
	output_depends = prototype_output_depends_on_input(&resolved);
	input_constrained = prototype_input_constraint(&resolved,
		&constrained_pbit);
	for (input_pbit = 0; input_pbit < 8; input_pbit++) {
		const struct xpon_plan_gem *gem;
		struct vlan_prototype expanded = resolved;
		uint16_t iwtp;
		uint8_t output_pbit;
		int ret;

		if (input_constrained && input_pbit != constrained_pbit)
			continue;
		if (!output_depends && input_pbit !=
		    (input_constrained ? constrained_pbit : 0))
			continue;
		if (output_depends && !input_constrained) {
			if (expanded.match.tag_count == XPON_V4_TAGS_DOUBLE &&
			    expanded.match.outer.pbit == XPON_V4_PBIT_ANY)
				expanded.match.outer.pbit = input_pbit;
			else if (expanded.match.tag_count != XPON_V4_TAGS_UNTAGGED &&
				 expanded.match.inner.pbit == XPON_V4_PBIT_ANY)
				expanded.match.inner.pbit = input_pbit;
		}
		ret = prototype_output_pbit(&expanded, input_pbit,
			&output_pbit);
		if (ret)
			return ret;
		if (attribute_u16(mapper, output_pbit + 2, &iwtp) ||
		    pointer_null(iwtp))
			continue;
		gem = mapper_gem(mib, plan, iwtp, mapper->entity_id);
		if (!gem)
			continue;
		ret = add_rule(plan, UINT32_C(0x40000000) | (*sequence)++,
			gem, input_pbit, 0,
			mapper->entity_id, owner->endpoint, &expanded);
		if (ret)
			return ret;
	}
	return 0;
}

static int filter_intersect(const struct vlan_prototype *base,
	enum vlan_filter_kind kind, uint16_t tci,
	struct vlan_prototype *result)
{
	struct xpon_v4_tag *tag;
	uint16_t vid = tci & 0x0fff;
	uint8_t pbit = tci >> 13;

	if (base->match.tag_count != XPON_V4_TAGS_SINGLE &&
	    base->match.tag_count != XPON_V4_TAGS_DOUBLE)
		return -EAGAIN;
	if ((kind == VLAN_FILTER_VID || kind == VLAN_FILTER_TCI) &&
	    vid > 4094)
		return -EINVAL;
	*result = *base;
	tag = result->match.tag_count == XPON_V4_TAGS_SINGLE ?
		&result->match.inner : &result->match.outer;
	if (kind == VLAN_FILTER_VID || kind == VLAN_FILTER_TCI) {
		if (tag->vid != XPON_V4_VID_ANY && tag->vid != vid)
			return -EAGAIN;
		tag->vid = vid;
	}
	if (kind == VLAN_FILTER_PBIT || kind == VLAN_FILTER_TCI) {
		if (tag->pbit != XPON_V4_PBIT_ANY && tag->pbit != pbit)
			return -EAGAIN;
		tag->pbit = pbit;
	}
	return 0;
}

static int add_prototype_direction(const struct omci_mib *mib,
	struct xpon_service_plan *plan,
	const struct omci_mib_instance *mapper,
	const struct mapper_owner *owner,
	const struct vlan_prototype *prototype, uint8_t direction,
	uint32_t *sequence)
{
	struct vlan_prototype directed = *prototype;

	directed.direction &= direction;
	if (!directed.direction)
		return 0;
	return add_prototype_rules(mib, plan, mapper, owner, &directed,
		sequence);
}

static int add_downstream_default_drops(struct xpon_service_plan *plan,
	size_t first_rule, uint16_t filter_entity, uint32_t *sequence)
{
	size_t end = plan->rule_count;
	size_t index;

	for (index = first_rule; index < end; index++) {
		const struct xpon_plan_rule *source = &plan->rule[index];
		struct xpon_plan_rule *fallback;
		size_t check;

		if (!(source->direction & AIROHA_XPON_SERVICE_DOWNSTREAM))
			continue;
		for (check = 0; check < plan->rule_count; check++)
			if (plan->rule[check].gem_port == source->gem_port &&
			    (plan->rule[check].direction &
			     AIROHA_XPON_SERVICE_DOWNSTREAM) &&
			    (plan->rule[check].transform.flags &
			     XPON_V4_RULE_DEFAULT))
				break;
		if (check != plan->rule_count)
			continue;
		if (plan->rule_count == XPON_PLAN_MAX_RULES)
			return -ENOSPC;
		fallback = &plan->rule[plan->rule_count++];
		*fallback = *source;
		fallback->service_id = UINT32_C(0x40000000) | (*sequence)++;
		fallback->direction = AIROHA_XPON_SERVICE_DOWNSTREAM;
		fallback->flags = 0;
		fallback->vlan_id = AIROHA_XPON_VLAN_ANY;
		fallback->vlan_profile_entity = filter_entity;
		memset(&fallback->match, 0, sizeof(fallback->match));
		fallback->match.tag_count = XPON_V4_TAGS_ANY;
		fallback->match.outer.vid = XPON_V4_VID_ANY;
		fallback->match.inner.vid = XPON_V4_VID_ANY;
		fallback->match.outer.pbit = XPON_V4_PBIT_ANY;
		fallback->match.inner.pbit = XPON_V4_PBIT_ANY;
		fallback->match.outer.dei = XPON_V4_DEI_ANY;
		fallback->match.inner.dei = XPON_V4_DEI_ANY;
		fallback->match.precedence = fallback->service_id & 0xffff;
		fallback->transform.remove_tags = 0;
		fallback->transform.add_tags = 0;
		fallback->transform.flags |= XPON_V4_RULE_DEFAULT |
			XPON_V4_RULE_DISCARD | XPON_V4_RULE_REQUIRES_V4;
	}
	return 0;
}

static int add_filter_rules(const struct omci_mib *mib,
	struct xpon_service_plan *plan,
	const struct omci_mib_instance *mapper,
	const struct mapper_owner *owner,
	const struct omci_mib_instance *filter, enum vlan_filter_kind kind,
	enum vlan_filter_tagged_action tagged_action, bool untagged_allowed,
	const struct vlan_prototype *base, size_t base_count,
	uint32_t *sequence)
{
	const uint8_t *list;
	size_t first_rule = plan->rule_count;
	uint8_t entries;
	size_t index;
	int ret;

	if (attribute_u8(filter, 3, &entries) ||
	    attribute_pointer(filter, 1, 24, &list))
		return -ENODATA;
	for (index = 0; index < base_count; index++) {
		const struct vlan_prototype *prototype = &base[index];
		bool matched = false;
		uint8_t entry;

		if (prototype->match.tag_count == XPON_V4_TAGS_UNTAGGED) {
			struct vlan_prototype untagged = *prototype;

			if (!untagged_allowed)
				untagged.transform.flags |= XPON_V4_RULE_DISCARD;
			ret = add_prototype_rules(mib, plan, mapper, owner,
				&untagged, sequence);
			if (ret)
				return ret;
			continue;
		}
		if (tagged_action == VLAN_FILTER_BRIDGE)
			ret = add_prototype_rules(mib, plan, mapper, owner,
				prototype, sequence);
		else if (tagged_action == VLAN_FILTER_DISCARD) {
			struct vlan_prototype discard = *prototype;

			discard.transform.flags |= XPON_V4_RULE_DISCARD;
			ret = add_prototype_rules(mib, plan, mapper, owner,
				&discard, sequence);
		} else {
			for (entry = 0; entry < entries; entry++) {
				struct vlan_prototype filtered;

				ret = filter_intersect(prototype, kind,
					get_be16(list + entry * 2), &filtered);
				if (ret == -EAGAIN)
					continue;
				if (ret)
					return ret;
				filtered.profile_entity = filter->entity_id;
				matched = true;
				if (tagged_action == VLAN_FILTER_G)
					filtered.transform.flags |=
						XPON_V4_RULE_DISCARD;
				ret = add_prototype_direction(mib, plan, mapper,
					owner, &filtered,
					tagged_action == VLAN_FILTER_H ?
					 (AIROHA_XPON_SERVICE_UPSTREAM |
					  AIROHA_XPON_SERVICE_DOWNSTREAM) :
					 AIROHA_XPON_SERVICE_UPSTREAM,
					sequence);
				if (ret)
					return ret;
			}
			if (tagged_action == VLAN_FILTER_G)
				ret = add_prototype_rules(mib, plan, mapper, owner,
					prototype, sequence);
			else if (tagged_action == VLAN_FILTER_J)
				ret = add_prototype_direction(mib, plan, mapper,
					owner, prototype,
					AIROHA_XPON_SERVICE_DOWNSTREAM, sequence);
			else if (!matched) {
				struct vlan_prototype discard = *prototype;

				discard.transform.flags |= XPON_V4_RULE_DISCARD;
				ret = add_prototype_rules(mib, plan, mapper, owner,
					&discard, sequence);
			}
		}
		if (ret)
			return ret;
	}
	if (tagged_action == VLAN_FILTER_H)
		return add_downstream_default_drops(plan, first_rule,
			filter->entity_id, sequence);
	return 0;
}

static int compile_mapper_owner(const struct omci_mib *mib,
	struct xpon_service_plan *plan,
	const struct omci_mib_instance *mapper,
	const struct mapper_owner *owner, uint32_t *sequence)
{
	const struct omci_mib_instance *filter;
	struct vlan_prototype extended[XPON_PLAN_MAX_VLAN_ROWS];
	struct vlan_prototype legacy[3], identity[3];
	const struct vlan_prototype *base;
	enum vlan_filter_kind filter_kind;
	enum vlan_filter_tagged_action tagged_action;
	size_t extended_count, legacy_count, index;
	size_t base_count;
	bool untagged_allowed;
	int ret;

	ret = find_extended_vlan(mib, plan, owner, mapper->entity_id,
		extended, &extended_count);
	if (ret)
		return ret;
	ret = find_legacy_vlan(mib, plan, owner, mapper->entity_id, legacy,
		&legacy_count);
	if (ret)
		return ret;
	ret = find_vlan_filter(mib, owner, &filter, &filter_kind,
		&tagged_action, &untagged_allowed);
	if (ret)
		return ret;
	if (extended_count && legacy_count)
		return -EOPNOTSUPP;
	if (extended_count) {
		base = extended;
		base_count = extended_count;
	} else if (legacy_count) {
		base = legacy;
		base_count = legacy_count;
	} else {
		uint8_t option, default_pbit;

		vlan_prototype_identity(&identity[0]);
		identity[0].match.tag_count = XPON_V4_TAGS_SINGLE;
		identity[1] = identity[0];
		identity[1].match.tag_count = XPON_V4_TAGS_DOUBLE;
		base_count = 2;
		if (attribute_u8(mapper, 10, &option))
			goto identity_ready;
		if (option != 0 && option != 1 && option != 15)
			return -EINVAL;
		if (option == 15)
			goto identity_ready;
		identity[2] = identity[0];
		identity[2].match.tag_count = XPON_V4_TAGS_UNTAGGED;
		if (!option)
			identity[2].dscp_unmarked = true;
		else {
			if (attribute_u8(mapper, 12, &default_pbit) ||
			    default_pbit >= 8)
				return -ENODATA;
			identity[2].transform.inner.pbit = default_pbit;
		}
		identity[2].transform.add_tags = 0;
		base_count = 3;
identity_ready:
		base = identity;
	}
	if (filter)
		return add_filter_rules(mib, plan, mapper, owner, filter,
			filter_kind, tagged_action, untagged_allowed, base,
			base_count, sequence);
	for (index = 0; index < base_count; index++) {
		ret = add_prototype_rules(mib, plan, mapper, owner,
			&base[index], sequence);
		if (ret)
			return ret;
	}
	return 0;
}

static int compile_mapper_rules(const struct omci_mib *mib,
	struct xpon_service_plan *plan)
{
	uint32_t sequence = 0;
	size_t ordinal;

	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *mapper = omci_mib_nth(mib,
			ordinal);
		struct mapper_owner owner[XPON_PLAN_MAX_ENDPOINTS];
		size_t owner_count, index;
		int ret;

		if (mapper->class_id != OMCI_CLASS_MAPPER ||
		    !mapper_has_live_branch(mib, plan, mapper))
			continue;
		ret = mapper_owners(mib, plan, mapper, owner, &owner_count);
		if (ret == -EAGAIN)
			continue;
		if (ret)
			return ret;
		for (index = 0; index < owner_count; index++) {
			ret = compile_mapper_owner(mib, plan, mapper,
				&owner[index], &sequence);
			if (ret)
				return ret;
		}
	}
	return 0;
}

static int validate_gal_profiles(const struct omci_mib *mib)
{
	size_t ordinal;

	for (ordinal = 0; ordinal < omci_mib_count(mib); ordinal++) {
		const struct omci_mib_instance *iwtp =
			omci_mib_nth(mib, ordinal);
		const struct omci_mib_instance *gal;
		uint16_t pointer, payload;

		if (iwtp->class_id != OMCI_CLASS_GEM_IWTP ||
		    attribute_u16(iwtp, 7, &pointer) ||
		    pointer_null(pointer))
			continue;
		gal = omci_mib_find_const(mib, OMCI_CLASS_GAL_ETHERNET,
			pointer);
		if (!gal || attribute_u16(gal, 1, &payload))
			continue;
		if (payload != 48)
			return -EOPNOTSUPP;
	}
	return 0;
}

static int compile_handoffs(struct xpon_service_plan *plan)
{
	size_t index;

	for (index = 0; index < plan->endpoint_count; index++) {
		const struct xpon_v4_endpoint *endpoint = &plan->endpoint[index];
		struct xpon_plan_handoff *handoff;

		if (plan->handoff_count == XPON_PLAN_MAX_HANDOFFS)
			return -ENOSPC;
		handoff = &plan->handoff[plan->handoff_count++];
		handoff->service_id = endpoint->service_id;
		handoff->endpoint_service_id = endpoint->service_id;
		handoff->type =
			endpoint->type == XPON_V4_ENDPOINT_VEIP ?
			AIROHA_XPON_HANDOFF_VEIP :
			AIROHA_XPON_HANDOFF_PPTP_UNI;
		handoff->local_slot =
			endpoint->type == XPON_V4_ENDPOINT_VEIP ?
			0 : endpoint->port_number;
	}
	return 0;
}

int xpon_service_plan_compile(const struct omci_mib *mib,
	struct xpon_service_plan *plan)
{
	int ret;

	if (!mib || !plan)
		return -EINVAL;
	memset(plan, 0, sizeof(*plan));
	ret = validate_connectivity_mode(mib);
	if (ret)
		return ret;
	ret = validate_gal_profiles(mib);
	if (!ret)
		ret = compile_tconts(mib, plan);
	if (!ret)
		ret = compile_gems(mib, plan);
	if (!ret)
		ret = compile_mapper_rules(mib, plan);
	if (!ret)
		ret = compile_handoffs(plan);
	if (ret)
		memset(plan, 0, sizeof(*plan));
	return ret;
}

bool xpon_service_plan_requires_v4(const struct xpon_service_plan *plan)
{
	size_t index;

	if (!plan)
		return false;
	if (plan->endpoint_count)
		return true;
	for (index = 0; index < plan->rule_count; index++)
		if (plan->rule[index].transform.flags &
		    XPON_V4_RULE_REQUIRES_V4)
			return true;
	return false;
}

static bool attribute_changed(const struct omci_mib_instance *old,
	const struct omci_mib_instance *new, uint8_t attribute_index)
{
	const struct omci_me_schema *schema;
	uint16_t mask = OMCI_MASK(attribute_index);
	size_t offset;

	if (!old || !new)
		return old != new;
	if ((old->present_mask & mask) != (new->present_mask & mask))
		return true;
	if (!(old->present_mask & mask))
		return false;
	schema = omci_schema_find(new->class_id);
	if (!schema ||
	    omci_schema_attribute_offset(schema, attribute_index, &offset))
		return true;
	return memcmp(old->data + offset, new->data + offset,
		omci_schema_attribute(schema, attribute_index)->length);
}

static bool attribute_nonzero(const struct omci_mib_instance *instance,
	uint8_t attribute_index)
{
	const struct omci_attribute_schema *attribute;
	const uint8_t *value;
	size_t index;

	if (!instance)
		return false;
	attribute = omci_schema_attribute(
		omci_schema_find(instance->class_id), attribute_index);
	if (!attribute ||
	    attribute_pointer(instance, attribute_index, attribute->length,
		    &value))
		return false;
	for (index = 0; index < attribute->length; index++)
		if (value[index])
			return true;
	return false;
}

static int validate_instance_transition(const struct omci_mib *committed,
	const struct omci_mib_instance *new, uint16_t qos_flex)
{
	const struct omci_mib_instance *old = omci_mib_find_const(committed,
		new->class_id, new->entity_id);
	uint8_t attribute;

	switch (new->class_id) {
	case OMCI_CLASS_UNI_G:
		/* Administrative state is implemented as an endpoint ancestor lock.
		 * Non-OMCI management and DHCP relay-agent pointers describe
		 * independent backends that xpon-wan intentionally does not provide. */
		if (attribute_nonzero(new, 4) || attribute_nonzero(new, 5))
			return -EOPNOTSUPP;
		break;
	case OMCI_CLASS_GEM_IWTP: {
		uint16_t pointer;

		/*
		 * Interworking option 5 is implemented through the mapper.  A
		 * non-null interworking TP pointer (attribute 4) describes a
		 * second backend that this compiler does not provide.
		 */
		if (!attribute_u16(new, 4, &pointer) && !pointer_null(pointer))
			return -EOPNOTSUPP;
		break;
	}
	case OMCI_CLASS_GEM_CTP:
		/* Attribute 10 is not part of the reviewed v4 GEM backend. */
		if (attribute_nonzero(new, 10))
			return -EOPNOTSUPP;
		break;
	case OMCI_CLASS_BRIDGE_PROFILE:
		/*
		 * The profile is a relationship anchor.  Linux bridge policy
		 * (STP, ageing, learning and priority) remains local OpenWrt
		 * policy, so only the standard all-zero defaults are accepted.
		 */
		for (attribute = 1; attribute <= 10; attribute++)
			if (attribute_nonzero(new, attribute))
				return -EOPNOTSUPP;
		break;
	case OMCI_CLASS_BRIDGE_PORT:
		/* Attributes 1..4 are the implemented ownership tuple. */
		for (attribute = 5; attribute <= 13; attribute++)
			if (attribute != 10 &&
			    attribute_nonzero(new, attribute))
				return -EOPNOTSUPP;
		break;
	case OMCI_CLASS_TCONT:
		if (attribute_changed(old, new, 3) && !(qos_flex & 0x10))
			return -EOPNOTSUPP;
		break;
	case OMCI_CLASS_PRIORITY_QUEUE:
		if (attribute_changed(old, new, 6) &&
		    (qos_flex & 0x21) != 0x21)
			return -EOPNOTSUPP;
		if (attribute_changed(old, new, 7) && !(qos_flex & 0x02))
			return -EOPNOTSUPP;
		/*
		 * The v4 datapath exposes allocation and WRR weight.  WRED,
		 * backpressure hysteresis and colour marking are not silently
		 * accepted until they have an equivalent kernel object.
		 */
		for (attribute = 4; attribute <= 16; attribute++) {
			if (attribute == 6 || attribute == 7 ||
			    attribute == 8)
				continue;
			if (attribute_changed(old, new, attribute))
				return -EOPNOTSUPP;
		}
		break;
	case OMCI_CLASS_SCHEDULER:
		if (attribute_changed(old, new, 1) && !(qos_flex & 0x04))
			return -EOPNOTSUPP;
		if (attribute_changed(old, new, 3) && !(qos_flex & 0x08))
			return -EOPNOTSUPP;
		break;
	default:
		break;
	}
	return 0;
}

int xpon_service_plan_validate_transition(const struct omci_mib *committed,
	const struct omci_mib *candidate)
{
	const struct omci_mib_instance *onu2;
	uint16_t qos_flex = 0;
	size_t ordinal;

	if (!committed || !candidate)
		return -EINVAL;
	onu2 = omci_mib_find_const(candidate, OMCI_CLASS_ONU2_G, 0);
	(void)attribute_u16(onu2, 13, &qos_flex);
	for (ordinal = 0; ordinal < omci_mib_count(candidate); ordinal++) {
		const struct omci_mib_instance *instance =
			omci_mib_nth(candidate, ordinal);
		int ret = validate_instance_transition(committed, instance,
			qos_flex);

		if (ret)
			return ret;
	}
	return 0;
}
