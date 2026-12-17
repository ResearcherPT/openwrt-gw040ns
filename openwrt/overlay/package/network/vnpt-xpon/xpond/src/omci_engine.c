// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "airoha_xpon_uapi.h"
#include "omci_engine.h"
#include "omci_schema.h"

#define OMCI_DEVICE_ID_BASELINE 0x0a
#define OMCI_DEVICE_ID_EXTENDED 0x0b
#define OMCI_RESPONSE_BIT 0x20
#define OMCI_ATTRIBUTE_MASK_LENGTH 2
#define OMCI_BASELINE_UPLOAD_VALUE_LENGTH 26
#define OMCI_EXTENDED_UPLOAD_VALUE_LENGTH 256
#define OMCI_BASELINE_TRAILER_LENGTH 4
#define OMCI_BASELINE_TRAILER_BYTE 0x28
#define OMCI_MASK(index) (UINT16_C(1) << (OMCI_MAX_ATTRIBUTES - (index)))
#define OMCI_TCI_CACHE_SIZE 16
#define OMCI_TCI_CACHE_WIRE_MAX 2048
#define OMCI_TCI_CACHE_TTL_MS 30000
#define OMCI_SNAPSHOT_VERSION 4
#define OMCI_SNAPSHOT_PATH_MAX 256
#define OMCI_ALARM_BITMAP_LENGTH 28
#define OMCI_ALARM_MAX_ENTRIES 32
#define OMCI_AUTONOMOUS_QUEUE_SIZE 32
#define OMCI_PM_INTERVAL_MS (15U * 60U * 1000U)
#define OMCI_PM_SNAPSHOT_PERIOD_MS (60U * 1000U)
#define OMCI_ARC_INTERVAL_MS (60U * 1000U)
/* Baseline Get reserves the last four content octets for the unsupported and
 * failed attribute masks, so only 25 of the 32 octets carry values. */
#define OMCI_BASELINE_GET_VALUE_LENGTH \
	(OMCI_BASELINE_CONTENT_LENGTH - 3 - 4)

struct omci_snapshot_header {
	uint8_t magic[8];
	uint32_t version;
	uint32_t mib_size;
	uint64_t activation_epoch;
	uint32_t generation;
	uint32_t checksum;
};

struct omci_tci_cache_entry {
	uint64_t timestamp_ms;
	size_t request_length;
	size_t response_length;
	bool valid;
	uint8_t request[OMCI_TCI_CACHE_WIRE_MAX];
	uint8_t response[OMCI_TCI_CACHE_WIRE_MAX];
};

struct omci_alarm_entry {
	uint16_t class_id;
	uint16_t entity_id;
	bool used;
	uint8_t bitmap[OMCI_ALARM_BITMAP_LENGTH];
};

struct omci_autonomous_entry {
	size_t length;
	uint8_t wire[OMCI_BASELINE_WIRE_LENGTH];
};

struct omci_pm_interval {
	struct omci_runtime_telemetry last;
	struct omci_runtime_telemetry current;
	struct omci_runtime_telemetry previous;
	uint64_t started_ms;
	bool initialized;
};

/* Version 3 makes restart semantics part of the durable transaction and
 * stores the multi-table MIB layout used by multicast MEs.  In
 * particular, successful mutating responses are persisted together with the
 * MIB so a retransmission after daemon restart cannot re-apply Create/Delete
 * or return a result that contradicts the already committed kernel graph. */
struct omci_snapshot_v3 {
	struct omci_mib mib;
	uint64_t saved_monotonic_ms;
	uint32_t cache_next;
	struct omci_tci_cache_entry cache[OMCI_TCI_CACHE_SIZE];
	struct omci_alarm_entry alarm[OMCI_ALARM_MAX_ENTRIES];
	uint8_t alarm_sequence;
	struct omci_autonomous_entry autonomous[OMCI_AUTONOMOUS_QUEUE_SIZE];
	uint32_t autonomous_head;
	uint32_t autonomous_count;
	bool autonomous_extended;
	struct omci_pm_interval pm;
	struct omci_runtime_telemetry telemetry;
	bool telemetry_valid;
};

struct omci_engine {
	struct omci_mib *committed;
	struct omci_mib *candidate;
	struct omci_mib *upload_snapshot;
	const struct omci_provider_ops *provider;
	void *provider_private;
	struct omci_inventory inventory;
	bool upload_valid;
	bool table_snapshot_valid;
	uint16_t table_snapshot_class;
	uint16_t table_snapshot_entity;
	uint16_t table_snapshot_mask;
	uint16_t table_snapshot_length;
	uint8_t table_snapshot[OMCI_MIB_MAX_TABLE_DATA];
	size_t cache_next;
	struct omci_tci_cache_entry cache[OMCI_TCI_CACHE_SIZE];
	struct omci_alarm_entry alarm[OMCI_ALARM_MAX_ENTRIES];
	struct omci_alarm_entry alarm_snapshot[OMCI_ALARM_MAX_ENTRIES];
	size_t alarm_snapshot_count;
	bool alarm_snapshot_valid;
	uint8_t alarm_sequence;
	struct omci_autonomous_entry autonomous[OMCI_AUTONOMOUS_QUEUE_SIZE];
	size_t autonomous_head;
	size_t autonomous_count;
	struct omci_pm_interval pm;
	bool telemetry_valid;
	bool autonomous_extended;
	struct omci_runtime_telemetry telemetry;
	uint64_t snapshot_epoch;
	uint64_t snapshot_last_ms;
	bool snapshot_dirty;
	bool snapshot_force;
	char snapshot_path[OMCI_SNAPSHOT_PATH_MAX];
};

struct omci_upload_chunk {
	const struct omci_mib_instance *instance;
	uint16_t mask;
};

static uint16_t omci_get_be16(const uint8_t *value)
{
	return (uint16_t)value[0] << 8 | value[1];
}

static uint64_t monotonic_ms(void)
{
	struct timespec value;

	if (clock_gettime(CLOCK_MONOTONIC, &value))
		return 0;
	return (uint64_t)value.tv_sec * 1000U +
		(uint64_t)value.tv_nsec / 1000000U;
}

static uint32_t snapshot_crc32c(const uint8_t *data, size_t length)
{
	uint32_t crc = UINT32_MAX;

	while (length--) {
		unsigned int bit;

		crc ^= *data++;
		for (bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^
				(UINT32_C(0x82f63b78) & (0U - (crc & 1U)));
	}
	return ~crc;
}

static int write_all(int fd, const void *data, size_t length)
{
	const uint8_t *bytes = data;

	while (length) {
		ssize_t written = write(fd, bytes, length);

		if (written < 0)
			return -errno;
		if (!written)
			return -EIO;
		bytes += written;
		length -= written;
	}
	return 0;
}

static int read_all(int fd, void *data, size_t length)
{
	uint8_t *bytes = data;

	while (length) {
		ssize_t received = read(fd, bytes, length);

		if (received < 0)
			return -errno;
		if (!received)
			return -ENODATA;
		bytes += received;
		length -= received;
	}
	return 0;
}

static int omci_cache_lookup(struct omci_engine *engine,
	const uint8_t *request, size_t request_length, uint8_t *response,
	size_t response_capacity, size_t *response_length)
{
	uint64_t now = monotonic_ms();
	size_t index;

	if (request_length > OMCI_TCI_CACHE_WIRE_MAX)
		return -ENOENT;
	for (index = 0; index < OMCI_TCI_CACHE_SIZE; index++) {
		struct omci_tci_cache_entry *entry = &engine->cache[index];

		if (!entry->valid)
			continue;
		if (!now || now < entry->timestamp_ms ||
		    now - entry->timestamp_ms > OMCI_TCI_CACHE_TTL_MS) {
			memset(entry, 0, sizeof(*entry));
			continue;
		}
		if (entry->request_length == request_length &&
		    !memcmp(entry->request, request, request_length)) {
			if (entry->response_length > response_capacity)
				return -EMSGSIZE;
			memcpy(response, entry->response, entry->response_length);
			*response_length = entry->response_length;
			return 0;
		}
		/* A reused TCI carrying different content supersedes the old
		 * transaction immediately instead of waiting for TTL expiry. */
		if (entry->request_length >= 2 && request_length >= 2 &&
		    !memcmp(entry->request, request, 2))
			memset(entry, 0, sizeof(*entry));
	}
	return -ENOENT;
}

static void omci_cache_store(struct omci_engine *engine,
	const uint8_t *request, size_t request_length, const uint8_t *response,
	size_t response_length)
{
	struct omci_tci_cache_entry *entry;

	if (request_length > OMCI_TCI_CACHE_WIRE_MAX ||
	    response_length > OMCI_TCI_CACHE_WIRE_MAX)
		return;
	entry = &engine->cache[engine->cache_next++ % OMCI_TCI_CACHE_SIZE];
	memset(entry, 0, sizeof(*entry));
	memcpy(entry->request, request, request_length);
	memcpy(entry->response, response, response_length);
	entry->request_length = request_length;
	entry->response_length = response_length;
	entry->timestamp_ms = monotonic_ms();
	entry->valid = entry->timestamp_ms != 0;
}

static void omci_put_be16(uint8_t *value, uint16_t data)
{
	value[0] = data >> 8;
	value[1] = data;
}

static bool bytes_nonzero(const uint8_t *bytes, size_t length)
{
	while (length--)
		if (*bytes++)
			return true;
	return false;
}

static int omci_autonomous_push(struct omci_engine *engine,
	uint8_t action, uint16_t class_id, uint16_t entity_id,
	const uint8_t *content, size_t content_length)
{
	struct omci_autonomous_entry *entry;

	if (!engine || (!content && content_length) ||
	    content_length > OMCI_BASELINE_CONTENT_LENGTH)
		return -EINVAL;
	if (engine->autonomous_count == OMCI_AUTONOMOUS_QUEUE_SIZE)
		return -ENOSPC;
	entry = &engine->autonomous[
		(engine->autonomous_head + engine->autonomous_count) %
		OMCI_AUTONOMOUS_QUEUE_SIZE];
	memset(entry, 0, sizeof(*entry));
	entry->wire[2] = action;
	omci_put_be16(entry->wire + 4, class_id);
	omci_put_be16(entry->wire + 6, entity_id);
	if (engine->autonomous_extended) {
		if (content_length >
		    sizeof(entry->wire) - OMCI_EXTENDED_HEADER_LENGTH)
			return -EMSGSIZE;
		entry->wire[3] = OMCI_DEVICE_ID_EXTENDED;
		omci_put_be16(entry->wire + 8, content_length);
		memcpy(entry->wire + OMCI_EXTENDED_HEADER_LENGTH, content,
			content_length);
		entry->length = OMCI_EXTENDED_HEADER_LENGTH + content_length;
	} else {
		if (content_length > OMCI_BASELINE_CONTENT_LENGTH)
			return -EMSGSIZE;
		entry->wire[3] = OMCI_DEVICE_ID_BASELINE;
		memcpy(entry->wire + 8, content, content_length);
		entry->wire[OMCI_BASELINE_WIRE_LENGTH - 1] =
			OMCI_BASELINE_TRAILER_BYTE;
		entry->length = OMCI_BASELINE_WIRE_LENGTH;
	}
	engine->autonomous_count++;
	return 0;
}

static struct omci_alarm_entry *omci_alarm_find(struct omci_engine *engine,
	uint16_t class_id, uint16_t entity_id, bool create)
{
	struct omci_alarm_entry *free_entry = NULL;
	size_t index;

	for (index = 0; index < OMCI_ALARM_MAX_ENTRIES; index++) {
		struct omci_alarm_entry *entry = &engine->alarm[index];

		if (entry->used && entry->class_id == class_id &&
		    entry->entity_id == entity_id)
			return entry;
		if (!entry->used && !free_entry)
			free_entry = entry;
	}
	if (!create || !free_entry)
		return NULL;
	memset(free_entry, 0, sizeof(*free_entry));
	free_entry->used = true;
	free_entry->class_id = class_id;
	free_entry->entity_id = entity_id;
	return free_entry;
}

static int omci_alarm_update(struct omci_engine *engine, uint16_t class_id,
	uint16_t entity_id, const uint8_t bitmap[OMCI_ALARM_BITMAP_LENGTH])
{
	struct omci_alarm_entry *entry =
		omci_alarm_find(engine, class_id, entity_id, true);
	uint8_t content[OMCI_ALARM_BITMAP_LENGTH + 1];
	uint8_t sequence;
	int ret;

	if (!entry)
		return -ENOSPC;
	if (!memcmp(entry->bitmap, bitmap, sizeof(entry->bitmap)))
		return 0;
	/* Do not publish the new alarm state until its autonomous notification
	 * is durably queued.  Otherwise a full queue loses the transition: the
	 * next observation sees the already-updated bitmap and never retries. */
	if (engine->autonomous_count == OMCI_AUTONOMOUS_QUEUE_SIZE)
		return -ENOSPC;
	memcpy(content, bitmap, OMCI_ALARM_BITMAP_LENGTH);
	sequence = engine->alarm_sequence + 1;
	if (!sequence)
		sequence++;
	content[OMCI_ALARM_BITMAP_LENGTH] = sequence;
	ret = omci_autonomous_push(engine, OMCI_ACTION_ALARM_NOTIFICATION,
		class_id, entity_id, content, sizeof(content));
	if (ret)
		return ret;
	memcpy(entry->bitmap, bitmap, sizeof(entry->bitmap));
	engine->alarm_sequence = sequence;
	engine->snapshot_dirty = true;
	engine->snapshot_force = true;
	return 0;
}

static int omci_avc_u8(struct omci_engine *engine, uint16_t class_id,
	uint16_t entity_id, uint8_t attribute_index, uint8_t value)
{
	const struct omci_me_schema *schema = omci_schema_find(class_id);
	uint8_t content[3];
	uint8_t old_value;
	size_t old_length = 0;
	int ret;

	if (!schema)
		return -EINVAL;
	ret = omci_mib_read(engine->committed, schema, entity_id,
		OMCI_MASK(attribute_index), &old_value, sizeof(old_value),
		&old_length);
	if (ret)
		return ret;
	if (old_length != sizeof(old_value))
		return -EBADMSG;
	if (old_value == value)
		return 0;
	/* Keep the runtime attribute and its AVC atomic from the engine's point
	 * of view.  A queue-full result must leave the old value visible so the
	 * next telemetry observation can retry the transition. */
	if (engine->autonomous_count == OMCI_AUTONOMOUS_QUEUE_SIZE)
		return -ENOSPC;
	ret = omci_mib_set_runtime(engine->committed, class_id, entity_id,
		attribute_index, &value, sizeof(value));
	if (ret)
		return ret;
	omci_put_be16(content, OMCI_MASK(attribute_index));
	content[2] = value;
	ret = omci_autonomous_push(engine,
		OMCI_ACTION_ATTRIBUTE_VALUE_CHANGE, class_id, entity_id,
		content, sizeof(content));
	if (ret) {
		(void)omci_mib_set_runtime(engine->committed, class_id,
			entity_id, attribute_index, &old_value,
			sizeof(old_value));
		return ret;
	}
	engine->upload_valid = false;
	engine->snapshot_dirty = true;
	engine->snapshot_force = true;
	return 0;
}

static bool omci_attribute_permits_action(
	const struct omci_attribute_schema *attribute, uint8_t action)
{
	switch (action) {
	case OMCI_ACTION_GET:
	case OMCI_ACTION_GET_CURRENT_DATA:
		return attribute->access == OMCI_ATTR_READ ||
			attribute->access == OMCI_ATTR_READ_WRITE ||
			attribute->access == OMCI_ATTR_READ_SET_CREATE ||
			attribute->access ==
				OMCI_ATTR_READ_WRITE_SET_CREATE;
	case OMCI_ACTION_SET:
		return !attribute->table &&
			(attribute->access == OMCI_ATTR_READ_WRITE ||
			 attribute->access ==
				OMCI_ATTR_READ_WRITE_SET_CREATE);
	case OMCI_ACTION_SET_TABLE:
		return attribute->table &&
			(attribute->access == OMCI_ATTR_READ_WRITE ||
			 attribute->access ==
				OMCI_ATTR_READ_WRITE_SET_CREATE);
	case OMCI_ACTION_CREATE:
		return !attribute->table &&
			(attribute->access == OMCI_ATTR_READ_SET_CREATE ||
			 attribute->access ==
				OMCI_ATTR_READ_WRITE_SET_CREATE);
	default:
		return false;
	}
}

static uint8_t omci_validate_attribute_mask(
	const struct omci_me_schema *schema, uint8_t action,
	const uint8_t *payload, size_t payload_length,
	uint16_t *mask_out, size_t *values_length_out)
{
	uint16_t mask;
	size_t values_length = 0;
	uint8_t index;

	if (action != OMCI_ACTION_CREATE && action != OMCI_ACTION_SET &&
	    action != OMCI_ACTION_GET &&
	    action != OMCI_ACTION_GET_CURRENT_DATA &&
	    action != OMCI_ACTION_SET_TABLE) {
		*mask_out = 0;
		*values_length_out = 0;
		return OMCI_RESULT_SUCCESS;
	}
	if (payload_length < OMCI_ATTRIBUTE_MASK_LENGTH)
		return OMCI_RESULT_PARAMETER_ERROR;
	mask = omci_get_be16(payload);
	*mask_out = mask;
	if (!mask)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (action == OMCI_ACTION_SET_TABLE && (mask & (mask - 1)))
		return OMCI_RESULT_PARAMETER_ERROR;
	for (index = 1; index <= OMCI_MAX_ATTRIBUTES; index++) {
		const struct omci_attribute_schema *attribute;

		if (!(mask & OMCI_MASK(index)))
			continue;
		attribute = omci_schema_attribute(schema, index);
		if (!attribute || !omci_attribute_permits_action(attribute, action))
			return action == OMCI_ACTION_CREATE ?
				OMCI_RESULT_PARAMETER_ERROR :
				OMCI_RESULT_ATTRIBUTE_FAILURE;
		if (action == OMCI_ACTION_SET_TABLE) {
			values_length = payload_length -
				OMCI_ATTRIBUTE_MASK_LENGTH;
			if (values_length % attribute->length)
				return OMCI_RESULT_PARAMETER_ERROR;
		} else {
			values_length += attribute->length;
		}
	}
	if (action != OMCI_ACTION_GET &&
	    values_length > payload_length - OMCI_ATTRIBUTE_MASK_LENGTH)
		return OMCI_RESULT_PARAMETER_ERROR;
	*mask_out = mask;
	*values_length_out = values_length;
	return OMCI_RESULT_SUCCESS;
}

static int omci_build_response(const uint8_t *request, bool baseline,
	const uint8_t *content, size_t content_length,
	uint8_t *response, size_t capacity, size_t *length)
{
	if (baseline) {
		if (content_length > OMCI_BASELINE_CONTENT_LENGTH ||
		    capacity < OMCI_BASELINE_WIRE_LENGTH)
			return -EMSGSIZE;
		memcpy(response, request, 8);
		/* Preserve the request priority bit.  Stock clears the autonomous
		 * message bit (0x40) and sets ACK/response (0x20). */
		response[2] = (request[2] & (uint8_t)~0x40U) |
			OMCI_RESPONSE_BIT;
		memset(response + 8, 0, OMCI_BASELINE_WIRE_LENGTH - 8);
		memcpy(response + 8, content, content_length);
		/* Stock omciPktSend writes the four-octet baseline trailer before
		 * moving the generic payload from offset 10 to wire offset 8. */
		response[OMCI_BASELINE_WIRE_LENGTH - 1] =
			OMCI_BASELINE_TRAILER_BYTE;
		*length = OMCI_BASELINE_WIRE_LENGTH;
		return 0;
	}
	if (content_length > UINT16_MAX ||
	    capacity < OMCI_EXTENDED_HEADER_LENGTH + content_length)
		return -EMSGSIZE;
	memcpy(response, request, 8);
	response[2] = (request[2] & (uint8_t)~0x40U) |
		OMCI_RESPONSE_BIT;
	omci_put_be16(response + 8, content_length);
	memcpy(response + OMCI_EXTENDED_HEADER_LENGTH, content,
	       content_length);
	*length = OMCI_EXTENDED_HEADER_LENGTH + content_length;
	return 0;
}

static uint8_t omci_errno_result(int error)
{
	switch (-error) {
	case 0:
		return OMCI_RESULT_SUCCESS;
	case EEXIST:
		return OMCI_RESULT_INSTANCE_EXISTS;
	case ENOENT:
		return OMCI_RESULT_UNKNOWN_INSTANCE;
	case EINVAL:
	case EMSGSIZE:
	case ENODATA:
		return OMCI_RESULT_PARAMETER_ERROR;
	case EBUSY:
	case EAGAIN:
		return OMCI_RESULT_DEVICE_BUSY;
	case EOPNOTSUPP:
	case ENOSYS:
		return OMCI_RESULT_NOT_SUPPORTED;
	default:
		return OMCI_RESULT_PROCESSING_ERROR;
	}
}

static size_t omci_format_result(uint8_t action, bool baseline,
	uint8_t result, uint16_t request_mask, uint8_t *content)
{
	content[0] = result;
	switch (action) {
	case OMCI_ACTION_CREATE:
		if (baseline || result == OMCI_RESULT_PARAMETER_ERROR) {
			omci_put_be16(content + 1,
				result == OMCI_RESULT_PARAMETER_ERROR ? request_mask : 0);
			return 3;
		}
		return 1;
	case OMCI_ACTION_SET:
		if (baseline || result == OMCI_RESULT_ATTRIBUTE_FAILURE) {
			/* The validator is all-or-nothing, so an access/schema failure
			 * leaves every requested attribute unsupported and none partly
			 * executed. */
			omci_put_be16(content + 1,
				result == OMCI_RESULT_ATTRIBUTE_FAILURE ? request_mask : 0);
			omci_put_be16(content + 3, 0);
			return 5;
		}
		return 1;
	case OMCI_ACTION_GET:
		if (baseline && result == OMCI_RESULT_ATTRIBUTE_FAILURE) {
			omci_put_be16(content + 1, 0);
			memset(content + 3, 0, OMCI_BASELINE_CONTENT_LENGTH - 3);
			omci_put_be16(content + OMCI_BASELINE_CONTENT_LENGTH - 4,
				request_mask);
			omci_put_be16(content + OMCI_BASELINE_CONTENT_LENGTH - 2, 0);
			return OMCI_BASELINE_CONTENT_LENGTH;
		}
		if (!baseline) {
			omci_put_be16(content + 1, 0);
			omci_put_be16(content + 3,
				result == OMCI_RESULT_ATTRIBUTE_FAILURE ? request_mask : 0);
			omci_put_be16(content + 5, 0);
			return 7;
		}
		return 1;
	default:
		return 1;
	}
}

static void omci_update_data_sync(struct omci_mib *mib)
{
	struct omci_mib_instance *onu_data;

	mib->data_sync++;
	onu_data = omci_mib_find(mib, 2, 0);
	if (onu_data && onu_data->data_length)
		onu_data->data[0] = mib->data_sync;
}

static uint16_t omci_engine_schema_mask(const struct omci_me_schema *schema)
{
	uint16_t mask = 0;
	size_t index;

	for (index = 0; index < schema->attribute_count; index++)
		mask |= OMCI_MASK(schema->attributes[index].index);
	return mask;
}

static int omci_create_bridge_configuration(struct omci_engine *engine,
	uint16_t entity_id)
{
	const struct omci_me_schema *schema = omci_schema_find(46);
	uint8_t zero[OMCI_MIB_MAX_DATA] = { 0 };
	size_t length;
	int ret;

	if (!schema)
		return -EOPNOTSUPP;
	length = omci_schema_data_length(schema);
	if (length > sizeof(zero))
		return -E2BIG;
	ret = omci_mib_create(engine->candidate, schema, entity_id,
		omci_engine_schema_mask(schema), zero, length, false);
	if (!ret && engine->inventory.mac_valid)
		ret = omci_mib_set_runtime(engine->candidate, 46, entity_id, 1,
			engine->inventory.mac, sizeof(engine->inventory.mac));
	memset(zero, 0, sizeof(zero));
	return ret;
}

static int omci_commit_candidate(struct omci_engine *engine,
	const struct omci_me_schema *schema)
{
	struct omci_mib *old;
	uint32_t generation = engine->committed->generation +
		(schema->service_affecting ? 1U : 0U);
	int ret = 0;

	engine->candidate->generation = generation;
	if (schema->service_affecting) {
		if (!engine->provider || !engine->provider->apply)
			return -EOPNOTSUPP;
		ret = engine->provider->apply(engine->provider_private,
			engine->committed, engine->candidate, generation);
		if (ret)
			return ret;
	}
	omci_update_data_sync(engine->candidate);
	old = engine->committed;
	engine->committed = engine->candidate;
	engine->candidate = old;
	engine->upload_valid = false;
	engine->table_snapshot_valid = false;
	engine->snapshot_dirty = true;
	engine->snapshot_force = true;
	return 0;
}

static int omci_candidate_u8(const struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t attribute_index, uint8_t *value)
{
	const struct omci_me_schema *schema = omci_schema_find(class_id);
	size_t length = 0;
	int ret;

	if (!schema || !value)
		return -EINVAL;
	ret = omci_mib_read(mib, schema, entity_id, OMCI_MASK(attribute_index),
		value, sizeof(*value), &length);
	return ret ? ret : length == sizeof(*value) ? 0 : -EBADMSG;
}

static int omci_candidate_u16(const struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t attribute_index, uint16_t *value)
{
	const struct omci_me_schema *schema = omci_schema_find(class_id);
	uint8_t wire[2];
	size_t length = 0;
	int ret;

	if (!schema || !value)
		return -EINVAL;
	ret = omci_mib_read(mib, schema, entity_id, OMCI_MASK(attribute_index),
		wire, sizeof(wire), &length);
	if (ret)
		return ret;
	if (length != sizeof(wire))
		return -EBADMSG;
	*value = omci_get_be16(wire);
	return 0;
}

static int omci_candidate_bytes(const struct omci_mib *mib,
	uint16_t class_id, uint16_t entity_id, uint8_t attribute_index,
	uint8_t *value, size_t value_length)
{
	const struct omci_me_schema *schema = omci_schema_find(class_id);
	size_t length = 0;
	int ret;

	if (!schema || !value || !value_length)
		return -EINVAL;
	ret = omci_mib_read(mib, schema, entity_id, OMCI_MASK(attribute_index),
		value, value_length, &length);
	return ret ? ret : length == value_length ? 0 : -EBADMSG;
}

static bool omci_mask_has(uint16_t mask, uint8_t attribute_index)
{
	return !!(mask & OMCI_MASK(attribute_index));
}

/*
 * The stock ME table marks several equipment controls as writable even when
 * their callback reaches switch, optics or TCP/UDP backends which this
 * clean-room daemon deliberately does not expose.  Retain the wire layout,
 * but acknowledge only values that have an actual runtime meaning here.  A
 * successful Set must never be reduced to storing an unsupported setting in
 * the MIB.
 */
static int omci_validate_candidate_values(const struct omci_engine *engine,
	const struct omci_me_schema *schema, uint16_t entity_id, uint16_t mask)
{
	uint16_t value16;
	uint8_t value;
	int ret;

	if (!engine || !schema)
		return -EINVAL;
	switch (schema->class_id) {
	case 5: /* Cardholder */
		/* Expected inventory controls have no alarm/equipment backend yet.
		 * Preserve the stock access bits but only acknowledge their already
		 * effective value, rather than accepting inert changes. */
		if (mask) {
			const struct omci_mib_instance *committed =
				omci_mib_find_const(engine->committed, 5, entity_id);
			uint8_t attribute;

			if (!committed)
				return -ENOENT;
			for (attribute = 2; attribute <= 9; attribute++) {
				const struct omci_attribute_schema *definition;
				size_t offset;
				uint8_t candidate[20];

				if (!omci_mask_has(mask, attribute))
					continue;
				definition = omci_schema_attribute(schema, attribute);
				if (!definition || definition->length > sizeof(candidate) ||
				    omci_schema_attribute_offset(schema, attribute, &offset))
					return -EBADMSG;
				ret = omci_candidate_bytes(engine->candidate, 5, entity_id,
					attribute, candidate, definition->length);
				if (ret || memcmp(candidate, committed->data + offset,
					definition->length))
					return ret ? ret : -EOPNOTSUPP;
			}
		}
		break;
	case 6: /* Circuit pack */
		if (omci_mask_has(mask, 6)) {
			ret = omci_candidate_u8(engine->candidate, 6, entity_id, 6,
				&value);
			if (ret || value > 1)
				return ret ? ret : -EINVAL;
		}
		if (omci_mask_has(mask, 8) || omci_mask_has(mask, 10) ||
		    omci_mask_has(mask, 14)) {
			uint8_t attribute;

			for (attribute = 8; attribute <= 14; attribute++) {
				uint8_t zero[4] = { 0 };
				uint8_t candidate[4];
				size_t length = attribute == 14 ? sizeof(candidate) : 1;

				if ((attribute != 8 && attribute != 10 &&
				     attribute != 14) || !omci_mask_has(mask, attribute))
					continue;
				ret = omci_candidate_bytes(engine->candidate, 6, entity_id,
					attribute, candidate, length);
				if (ret || memcmp(candidate, zero, length))
					return ret ? ret : -EOPNOTSUPP;
			}
		}
		break;
	case 11: /* PPTP Ethernet UNI */
		if (omci_mask_has(mask, 1)) {
			ret = omci_candidate_u8(engine->candidate, 11, entity_id, 1,
				&value);
			if (ret || value != engine->inventory.ethernet_expected_type)
				return ret ? ret : -EOPNOTSUPP;
		}
		if (omci_mask_has(mask, 3) || omci_mask_has(mask, 4) ||
		    omci_mask_has(mask, 9) || omci_mask_has(mask, 10) ||
		    omci_mask_has(mask, 11) || omci_mask_has(mask, 14) ||
		    omci_mask_has(mask, 15)) {
			uint8_t attribute;

			for (attribute = 3; attribute <= 15; attribute++) {
				if ((attribute != 3 && attribute != 4 &&
				     attribute != 9 && attribute != 10 &&
				     attribute != 11 && attribute != 14 &&
				     attribute != 15) ||
				    !omci_mask_has(mask, attribute))
					continue;
				if (attribute == 10) {
					ret = omci_candidate_u16(engine->candidate, 11,
						entity_id, attribute, &value16);
					if (ret || value16)
						return ret ? ret : -EOPNOTSUPP;
					continue;
				}
				ret = omci_candidate_u8(engine->candidate, 11,
					entity_id, attribute, &value);
				if (ret || value)
					return ret ? ret : -EOPNOTSUPP;
			}
		}
		if (omci_mask_has(mask, 5)) {
			ret = omci_candidate_u8(engine->candidate, 11, entity_id, 5,
				&value);
			if (ret || value > 1)
				return ret ? ret : -EINVAL;
		}
		if (omci_mask_has(mask, 8)) {
			ret = omci_candidate_u16(engine->candidate, 11, entity_id, 8,
				&value16);
			if (ret || value16 != engine->inventory.ethernet_max_frame_size)
				return ret ? ret : -EOPNOTSUPP;
		}
		/* ARC and its timer need a real alarm suppressor; zero is the
		 * supported disabled state until that backend exists. */
		if (omci_mask_has(mask, 12) || omci_mask_has(mask, 13)) {
			uint8_t attribute;

			for (attribute = 12; attribute <= 13; attribute++) {
				if (!omci_mask_has(mask, attribute))
					continue;
				ret = omci_candidate_u8(engine->candidate, 11,
					entity_id, attribute, &value);
				if (ret || value)
					return ret ? ret : -EOPNOTSUPP;
			}
		}
		break;
	case 256: /* ONU-G */
		if (omci_mask_has(mask, 6) || omci_mask_has(mask, 12)) {
			uint8_t attribute = omci_mask_has(mask, 6) ? 6 : 12;

			ret = omci_candidate_u8(engine->candidate, 256, entity_id,
				attribute, &value);
			if (ret || value)
				return ret ? ret : -EOPNOTSUPP;
			if (attribute == 6 && omci_mask_has(mask, 12)) {
				ret = omci_candidate_u8(engine->candidate, 256,
					entity_id, 12, &value);
				if (ret || value)
					return ret ? ret : -EOPNOTSUPP;
			}
		}
		if (omci_mask_has(mask, 7)) {
			ret = omci_candidate_u8(engine->candidate, 256, entity_id, 7,
				&value);
			if (ret || value > 1)
				return ret ? ret : -EINVAL;
		}
		break;
	case 257: /* ONU2-G */
		if (omci_mask_has(mask, 5)) {
			ret = omci_candidate_u8(engine->candidate, 257, entity_id, 5,
				&value);
			if (ret || value != engine->inventory.security_mode)
				return ret ? ret : -EOPNOTSUPP;
		}
		if (omci_mask_has(mask, 12)) {
			ret = omci_candidate_u8(engine->candidate, 257, entity_id, 12,
				&value);
			if (ret)
				return ret;
			if (value != 0 && value != 2 && value != 3 && value != 5)
				return -EOPNOTSUPP;
		}
		if (omci_mask_has(mask, 14)) {
			ret = omci_candidate_u16(engine->candidate, 257, entity_id, 14,
				&value16);
			/* Stock initializes the writable PQ scale field to zero.
			 * Both zero and one mean an effective scale of one in the
			 * service compiler; larger scales need resource proof. */
			if (ret || value16 > 1)
				return ret ? ret : -EOPNOTSUPP;
		}
		break;
	case 263: /* ANI-G */
		if (omci_mask_has(mask, 3)) {
			ret = omci_candidate_u16(engine->candidate, 263, entity_id, 3,
				&value16);
			if (ret || value16 != engine->inventory.gem_block_length)
				return ret ? ret : -EOPNOTSUPP;
		}
		if (omci_mask_has(mask, 6) || omci_mask_has(mask, 7)) {
			uint8_t attribute = omci_mask_has(mask, 6) ? 6 : 7;
			uint8_t expected = attribute == 6 ?
				engine->inventory.sf_threshold :
				engine->inventory.sd_threshold;

			ret = omci_candidate_u8(engine->candidate, 263, entity_id,
				attribute, &value);
			if (ret || value != expected)
				return ret ? ret : -EOPNOTSUPP;
			if (attribute == 6 && omci_mask_has(mask, 7)) {
				ret = omci_candidate_u8(engine->candidate, 263,
					entity_id, 7, &value);
				if (ret || value != engine->inventory.sd_threshold)
					return ret ? ret : -EOPNOTSUPP;
			}
		}
		if (omci_mask_has(mask, 8) || omci_mask_has(mask, 9)) {
			uint8_t attribute;

			for (attribute = 8; attribute <= 9; attribute++) {
				if (!omci_mask_has(mask, attribute))
					continue;
				ret = omci_candidate_u8(engine->candidate, 263,
					entity_id, attribute, &value);
				if (ret || value)
					return ret ? ret : -EOPNOTSUPP;
			}
		}
		break;
	case 266: /* GEM IWTP */
		if (omci_mask_has(mask, 8)) {
			ret = omci_candidate_u8(engine->candidate, 266, entity_id, 8,
				&value);
			if (ret || value)
				return ret ? ret : -EOPNOTSUPP;
		}
		break;
	case 329: /* VEIP */
		if (omci_mask_has(mask, 1)) {
			ret = omci_candidate_u8(engine->candidate, 329, entity_id, 1,
				&value);
			if (ret || value > 1)
				return ret ? ret : -EINVAL;
		}
		if (omci_mask_has(mask, 4)) {
			ret = omci_candidate_u16(engine->candidate, 329, entity_id, 4,
				&value16);
			if (ret || (value16 && value16 != UINT16_MAX))
				return ret ? ret : -EOPNOTSUPP;
		}
		break;
	default:
		break;
	}
	return 0;
}

static int omci_apply_olt_vendor_compat(struct omci_engine *engine,
	uint16_t entity_id, uint16_t mask)
{
	static const uint8_t zte_vendor[4] = { 'Z', 'T', 'E', 'G' };
	static const uint8_t zte_software_version[14] = {
		'V', '5', '.', '0', '.', '1', '0', 'P', '1', 'T', '4', 0, 0, 0,
	};
	const struct omci_me_schema *schema = omci_schema_find(131);
	uint8_t vendor[sizeof(zte_vendor)];
	size_t length = 0;
	int ret;

	if (entity_id || !omci_mask_has(mask, 1))
		return 0;
	if (!schema)
		return -EOPNOTSUPP;
	ret = omci_mib_read(engine->candidate, schema, entity_id,
		OMCI_MASK(1), vendor, sizeof(vendor), &length);
	if (ret)
		return ret;
	if (length != sizeof(vendor))
		return -EINVAL;
	if (memcmp(vendor, zte_vendor, sizeof(vendor)))
		return 0;

	/* Exact stock setOLTVendorIdValue() compatibility fingerprint.  Only
	 * the two read-only Software Image version fields change; the vendor
	 * tcapi flag and OLT-triggered reboot/factory-reset callbacks are not
	 * part of the clean-room management boundary. */
	ret = omci_mib_set_runtime(engine->candidate, 7, 0, 1,
		zte_software_version, sizeof(zte_software_version));
	if (!ret)
		ret = omci_mib_set_runtime(engine->candidate, 7, 1, 1,
			zte_software_version, sizeof(zte_software_version));
	return ret;
}

static uint8_t omci_apply_mutation(struct omci_engine *engine,
	const struct omci_me_schema *schema, uint8_t action, uint16_t entity_id,
	uint16_t mask, const uint8_t *values, size_t values_length)
{
	int ret;

	memcpy(engine->candidate, engine->committed,
	       sizeof(*engine->candidate));
	switch (action) {
	case OMCI_ACTION_CREATE:
		ret = omci_mib_create(engine->candidate, schema, entity_id, mask,
				      values, values_length, false);
		if (!ret && schema->class_id == 45)
			ret = omci_create_bridge_configuration(engine, entity_id);
		break;
	case OMCI_ACTION_SET:
		ret = omci_mib_set(engine->candidate, schema, entity_id, mask,
				   values, values_length);
		break;
	case OMCI_ACTION_DELETE:
		ret = omci_mib_delete(engine->candidate, schema->class_id,
				      entity_id);
		if (!ret && schema->class_id == 45)
			ret = omci_mib_delete(engine->candidate, 46, entity_id);
		break;
	default:
		return OMCI_RESULT_NOT_SUPPORTED;
	}
	if (!ret && action != OMCI_ACTION_DELETE)
		ret = omci_validate_candidate_values(engine, schema, entity_id,
			mask);
	if (!ret && action == OMCI_ACTION_SET && schema->class_id == 131)
		ret = omci_apply_olt_vendor_compat(engine, entity_id, mask);
	if (!ret && schema->class_id == 0xfffa &&
	    action == OMCI_ACTION_SET) {
		uint8_t status;
		size_t length = 0;

		ret = omci_mib_read(engine->candidate, schema, entity_id,
			OMCI_MASK(4), &status, sizeof(status), &length);
		if (!ret && (length != 1 || status > 4))
			ret = -EINVAL;
		if (!ret && engine->provider &&
		    engine->provider->authentication_status)
			ret = engine->provider->authentication_status(
				engine->provider_private, status);
		else if (!ret && status > 1)
			ret = -EOPNOTSUPP;
	}
	if (!ret)
		ret = omci_commit_candidate(engine, schema);
	return omci_errno_result(ret);
}

static uint8_t omci_apply_set_table(struct omci_engine *engine,
	const struct omci_me_schema *schema, uint16_t entity_id, uint16_t mask,
	const uint8_t *rows, size_t rows_length)
{
	struct omci_mib *old;
	uint32_t generation = engine->committed->generation + 1;
	uint8_t attribute_index;
	int ret;

	memcpy(engine->candidate, engine->committed,
	       sizeof(*engine->candidate));
	for (attribute_index = 1; attribute_index <= OMCI_MAX_ATTRIBUTES;
	     attribute_index++)
		if (mask & OMCI_MASK(attribute_index))
			break;
	ret = omci_mib_set_table(engine->candidate, schema, entity_id,
		attribute_index, rows, rows_length);
	if (ret)
		return omci_errno_result(ret);
	engine->candidate->generation = generation;
	if (engine->provider && engine->provider->apply)
		ret = engine->provider->apply(engine->provider_private,
			engine->committed, engine->candidate, generation);
	else
		ret = -EOPNOTSUPP;
	if (ret)
		return omci_errno_result(ret);
	omci_update_data_sync(engine->candidate);
	old = engine->committed;
	engine->committed = engine->candidate;
	engine->candidate = old;
	engine->upload_valid = false;
	engine->table_snapshot_valid = false;
	engine->snapshot_dirty = true;
	engine->snapshot_force = true;
	return OMCI_RESULT_SUCCESS;
}

static size_t omci_upload_chunk_count(const struct omci_mib *mib,
	size_t value_limit)
{
	size_t instance_index;
	size_t count = 0;

	for (instance_index = 0; instance_index < omci_mib_count(mib);
	     instance_index++) {
		const struct omci_mib_instance *instance =
			omci_mib_nth(mib, instance_index);
		const struct omci_me_schema *schema =
			omci_schema_find(instance->class_id);
		size_t chunk_length = 0;
		uint8_t attribute_index;

		if (!schema)
			continue;
		for (attribute_index = 1;
		     attribute_index <= OMCI_MAX_ATTRIBUTES; attribute_index++) {
			const struct omci_attribute_schema *attribute;

			if (!(instance->present_mask & OMCI_MASK(attribute_index)))
				continue;
			attribute = omci_schema_attribute(schema, attribute_index);
			if (!attribute || attribute->table ||
			    attribute->length > value_limit)
				continue;
			if (chunk_length &&
			    chunk_length + attribute->length > value_limit) {
				count++;
				chunk_length = 0;
			}
			chunk_length += attribute->length;
		}
		if (chunk_length)
			count++;
	}
	return count;
}

static int omci_upload_chunk_at(const struct omci_mib *mib,
	size_t value_limit, size_t ordinal, struct omci_upload_chunk *chunk)
{
	size_t instance_index;

	for (instance_index = 0; instance_index < omci_mib_count(mib);
	     instance_index++) {
		const struct omci_mib_instance *instance =
			omci_mib_nth(mib, instance_index);
		const struct omci_me_schema *schema =
			omci_schema_find(instance->class_id);
		size_t chunk_length = 0;
		uint16_t mask = 0;
		uint8_t attribute_index;

		if (!schema)
			continue;
		for (attribute_index = 1;
		     attribute_index <= OMCI_MAX_ATTRIBUTES; attribute_index++) {
			const struct omci_attribute_schema *attribute;

			if (!(instance->present_mask & OMCI_MASK(attribute_index)))
				continue;
			attribute = omci_schema_attribute(schema, attribute_index);
			if (!attribute || attribute->table ||
			    attribute->length > value_limit)
				continue;
			if (mask && chunk_length + attribute->length > value_limit) {
				if (!ordinal) {
					chunk->instance = instance;
					chunk->mask = mask;
					return 0;
				}
				ordinal--;
				mask = 0;
				chunk_length = 0;
			}
			mask |= OMCI_MASK(attribute_index);
			chunk_length += attribute->length;
		}
		if (mask) {
			if (!ordinal) {
				chunk->instance = instance;
				chunk->mask = mask;
				return 0;
			}
			ordinal--;
		}
	}
	return -ENOENT;
}

static uint8_t omci_process_mib_reset(struct omci_engine *engine)
{
	struct omci_mib *old;
	uint32_t generation = engine->committed->generation + 1;
	int ret;

	ret = omci_mib_initialize(engine->candidate, &engine->inventory);
	if (ret)
		return omci_errno_result(ret);
	engine->candidate->generation = generation;
	/* Reset is the same all-or-nothing graph replacement as every other
	 * service mutation.  A provider must tear down dynamic services while
	 * preserving OMCI/PLOAM and leave the old graph untouched on failure. */
	if (!engine->provider || !engine->provider->apply)
		return OMCI_RESULT_NOT_SUPPORTED;
	ret = engine->provider->apply(engine->provider_private,
		engine->committed, engine->candidate, generation);
	if (ret)
		return omci_errno_result(ret);
	old = engine->committed;
	engine->committed = engine->candidate;
	engine->candidate = old;
	engine->upload_valid = false;
	engine->table_snapshot_valid = false;
	engine->snapshot_dirty = true;
	engine->snapshot_force = true;
	return OMCI_RESULT_SUCCESS;
}

static int omci_process_get(struct omci_engine *engine,
	const struct omci_me_schema *schema, uint16_t entity_id, uint16_t mask,
	bool baseline, uint8_t *content, size_t capacity, size_t *content_length)
{
	const size_t header_length = baseline ? 3 : 7;
	const struct omci_attribute_schema *table_attribute = NULL;
	size_t value_length = 0;
	uint8_t attribute_index;
	int ret;

	if (capacity < header_length)
		return -EMSGSIZE;
	for (attribute_index = 1; attribute_index <= OMCI_MAX_ATTRIBUTES;
	     attribute_index++) {
		const struct omci_attribute_schema *attribute;

		if (!(mask & OMCI_MASK(attribute_index)))
			continue;
		attribute = omci_schema_attribute(schema, attribute_index);
		if (!attribute || !attribute->table)
			continue;
		if (table_attribute || mask != OMCI_MASK(attribute_index))
			return -EINVAL;
		table_attribute = attribute;
	}
	if (table_attribute) {
		const struct omci_mib_instance *instance =
			omci_mib_find_const(engine->committed, schema->class_id,
				entity_id);
		const uint8_t *rows = NULL;
		size_t rows_length = 0;

		if (!instance) {
			content[0] = OMCI_RESULT_UNKNOWN_INSTANCE;
			if (!baseline) {
				omci_put_be16(content + 1, 0);
				omci_put_be16(content + 3, 0);
				omci_put_be16(content + 5, 0);
				*content_length = header_length;
			} else {
				*content_length = 1;
			}
			return 0;
		}
		ret = omci_mib_table(instance, table_attribute->index, &rows,
			&rows_length);
		if (ret != -ENOENT && ret)
			return ret;
		if (rows_length > sizeof(engine->table_snapshot) ||
		    capacity < header_length + 4)
			return -EOVERFLOW;
		if (rows_length)
			memcpy(engine->table_snapshot, rows, rows_length);
		engine->table_snapshot_class = schema->class_id;
		engine->table_snapshot_entity = entity_id;
		engine->table_snapshot_mask = mask;
		engine->table_snapshot_length = rows_length;
		engine->table_snapshot_valid = true;
		content[0] = OMCI_RESULT_SUCCESS;
		omci_put_be16(content + 1, mask);
		if (!baseline) {
			omci_put_be16(content + 3, 0);
			omci_put_be16(content + 5, 0);
		}
		content[header_length] = rows_length >> 24;
		content[header_length + 1] = rows_length >> 16;
		content[header_length + 2] = rows_length >> 8;
		content[header_length + 3] = rows_length;
		*content_length = header_length + 4;
		return 0;
	}
	ret = omci_mib_read(engine->committed, schema, entity_id, mask,
			    content + header_length, capacity - header_length,
			    &value_length);
	if (ret == -ENODATA) {
		/* A dynamically created ME may not have all of its writable
		 * attributes present yet.  This is an attribute failure, not a bad
		 * request.  Report every requested attribute as failed and do not
		 * leak a partial value vector. */
		content[0] = OMCI_RESULT_ATTRIBUTE_FAILURE;
		omci_put_be16(content + 1, 0);
		if (baseline) {
			memset(content + 3, 0, OMCI_BASELINE_CONTENT_LENGTH - 3);
			omci_put_be16(content + OMCI_BASELINE_CONTENT_LENGTH - 4, 0);
			omci_put_be16(content + OMCI_BASELINE_CONTENT_LENGTH - 2,
				mask);
			*content_length = OMCI_BASELINE_CONTENT_LENGTH;
		} else {
			omci_put_be16(content + 3, 0);
			omci_put_be16(content + 5, mask);
			*content_length = header_length;
		}
		return 0;
	}
	content[0] = omci_errno_result(ret);
	omci_put_be16(content + 1, ret ? 0 : mask);
	if (!baseline) {
		/* Extended Get always carries unsupported and failed masks before
		 * values.  They are zero for an all-or-nothing successful read. */
		omci_put_be16(content + 3, 0);
		omci_put_be16(content + 5, 0);
	}
	*content_length = ret ? (baseline ? 1 : header_length) :
		header_length + value_length;
	if (baseline && *content_length > OMCI_BASELINE_CONTENT_LENGTH) {
		content[0] = OMCI_RESULT_ATTRIBUTE_FAILURE;
		omci_put_be16(content + 1, 0);
		/* Baseline Get reserves the last four content octets for masks when
		 * reporting attribute failure.  Reject the whole requested vector so
		 * no partial value is accidentally acknowledged. */
		memset(content + 3, 0, OMCI_BASELINE_CONTENT_LENGTH - 3);
		omci_put_be16(content + OMCI_BASELINE_CONTENT_LENGTH - 4, 0);
		omci_put_be16(content + OMCI_BASELINE_CONTENT_LENGTH - 2, mask);
		*content_length = OMCI_BASELINE_CONTENT_LENGTH;
	}
	return 0;
}

static int omci_refresh_runtime_me(struct omci_engine *engine,
	const struct omci_me_schema *schema, uint16_t entity_id,
	bool current_data)
{
	struct omci_mib *old;
	bool required = current_data ||
		schema->required_backend == OMCI_BACKEND_OBJECT_PM ||
		schema->required_backend == OMCI_BACKEND_MULTICAST_STATS;
	int ret;

	if (!engine->provider || !engine->provider->refresh_runtime_me)
		return required ? -EOPNOTSUPP : 0;
	memcpy(engine->candidate, engine->committed, sizeof(*engine->candidate));
	ret = engine->provider->refresh_runtime_me(engine->provider_private,
		engine->candidate, schema->class_id, entity_id, current_data);
	if (ret)
		return ret;
	old = engine->committed;
	engine->committed = engine->candidate;
	engine->candidate = old;
	engine->upload_valid = false;
	engine->table_snapshot_valid = false;
	return 0;
}

static int omci_process_get_next(struct omci_engine *engine,
	uint16_t class_id, uint16_t entity_id, const uint8_t *payload,
	size_t payload_length, bool baseline, uint8_t *content,
	size_t capacity, size_t *content_length)
{
	size_t limit = baseline ? OMCI_BASELINE_CONTENT_LENGTH - 3 :
		OMCI_EXTENDED_UPLOAD_VALUE_LENGTH;
	size_t offset, available;
	uint16_t mask, sequence;

	if (payload_length < 4)
		return -EINVAL;
	mask = omci_get_be16(payload);
	sequence = omci_get_be16(payload + 2);
	if (!engine->table_snapshot_valid ||
	    engine->table_snapshot_class != class_id ||
	    engine->table_snapshot_entity != entity_id ||
	    engine->table_snapshot_mask != mask)
		return -EAGAIN;
	if (sequence && limit > SIZE_MAX / sequence)
		return -EOVERFLOW;
	offset = (size_t)sequence * limit;
	if (offset >= engine->table_snapshot_length)
		return -ENOENT;
	available = engine->table_snapshot_length - offset;
	if (available > limit)
		available = limit;
	if (capacity < 3 + available)
		return -EMSGSIZE;
	content[0] = OMCI_RESULT_SUCCESS;
	omci_put_be16(content + 1, mask);
	memcpy(content + 3, engine->table_snapshot + offset, available);
	*content_length = 3 + available;
	return 0;
}

static int omci_process_get_all_alarms(struct omci_engine *engine,
	uint8_t *content, size_t *content_length)
{
	size_t index;

	engine->alarm_snapshot_count = 0;
	for (index = 0; index < OMCI_ALARM_MAX_ENTRIES; index++) {
		const struct omci_alarm_entry *entry = &engine->alarm[index];

		if (!entry->used ||
		    !bytes_nonzero(entry->bitmap, sizeof(entry->bitmap)))
			continue;
		if (engine->alarm_snapshot_count == OMCI_ALARM_MAX_ENTRIES)
			return -EOVERFLOW;
		engine->alarm_snapshot[engine->alarm_snapshot_count++] = *entry;
	}
	engine->alarm_snapshot_valid = true;
	if (engine->alarm_snapshot_count > UINT16_MAX)
		return -EOVERFLOW;
	omci_put_be16(content, engine->alarm_snapshot_count);
	*content_length = 2;
	return 0;
}

static int omci_process_get_all_alarms_next(struct omci_engine *engine,
	const uint8_t *payload, size_t payload_length, uint8_t *content,
	size_t capacity, size_t *content_length)
{
	const struct omci_alarm_entry *entry;
	uint16_t sequence;

	if (!engine->alarm_snapshot_valid)
		return -EAGAIN;
	if (payload_length < 2)
		return -EINVAL;
	sequence = omci_get_be16(payload);
	if (sequence >= engine->alarm_snapshot_count)
		return -ENOENT;
	if (capacity < 4 + OMCI_ALARM_BITMAP_LENGTH)
		return -EMSGSIZE;
	entry = &engine->alarm_snapshot[sequence];
	omci_put_be16(content, entry->class_id);
	omci_put_be16(content + 2, entry->entity_id);
	memcpy(content + 4, entry->bitmap, OMCI_ALARM_BITMAP_LENGTH);
	*content_length = 4 + OMCI_ALARM_BITMAP_LENGTH;
	return 0;
}

static int omci_process_upload(struct omci_engine *engine, bool baseline,
	uint8_t *content, size_t *content_length)
{
	size_t count;

	memcpy(engine->upload_snapshot, engine->committed,
	       sizeof(*engine->upload_snapshot));
	engine->upload_valid = true;
	count = omci_upload_chunk_count(engine->upload_snapshot,
		baseline ? OMCI_BASELINE_UPLOAD_VALUE_LENGTH :
		OMCI_EXTENDED_UPLOAD_VALUE_LENGTH);
	if (count > UINT16_MAX)
		return -EOVERFLOW;
	/* G.988 and stock both encode only NumberOfCommands here. */
	omci_put_be16(content, count);
	*content_length = 2;
	return 0;
}

static int omci_process_upload_next(struct omci_engine *engine,
	const uint8_t *payload, size_t payload_length, bool baseline,
	uint8_t *content, size_t capacity, size_t *content_length)
{
	struct omci_upload_chunk chunk;
	const struct omci_me_schema *schema;
	size_t value_length = 0;
	size_t limit = baseline ? OMCI_BASELINE_UPLOAD_VALUE_LENGTH :
		OMCI_EXTENDED_UPLOAD_VALUE_LENGTH;
	uint16_t sequence;
	int ret;

	if (!engine->upload_valid)
		return -EAGAIN;
	if (payload_length < 2)
		return -EINVAL;
	sequence = omci_get_be16(payload);
	ret = omci_upload_chunk_at(engine->upload_snapshot, limit, sequence,
				   &chunk);
	if (ret)
		return ret;
	schema = omci_schema_find(chunk.instance->class_id);
	if (!schema || capacity < (baseline ? 6U : 8U))
		return -EMSGSIZE;
	/* A MIB Upload Next response is a reported ME block, not a normal
	 * result-coded action response.  Extended format adds the first ME's
	 * attribute-value length before the block. */
	if (baseline) {
		omci_put_be16(content, chunk.instance->class_id);
		omci_put_be16(content + 2, chunk.instance->entity_id);
		omci_put_be16(content + 4, chunk.mask);
	} else {
		omci_put_be16(content + 2, chunk.instance->class_id);
		omci_put_be16(content + 4, chunk.instance->entity_id);
		omci_put_be16(content + 6, chunk.mask);
	}
	ret = omci_mib_read(engine->upload_snapshot, schema,
			    chunk.instance->entity_id, chunk.mask,
			    content + (baseline ? 6 : 8),
			    capacity - (baseline ? 6 : 8), &value_length);
	if (ret)
		return ret;
	if (!baseline)
		omci_put_be16(content, value_length);
	*content_length = (baseline ? 6 : 8) + value_length;
	return 0;
}

struct omci_engine *omci_engine_create(const struct omci_provider_ops *ops,
	void *private_data, const struct omci_inventory *inventory)
{
	struct omci_engine *engine = calloc(1, sizeof(*engine));
	int ret;

	if (!engine)
		return NULL;
	engine->committed = calloc(1, sizeof(*engine->committed));
	engine->candidate = calloc(1, sizeof(*engine->candidate));
	engine->upload_snapshot = calloc(1, sizeof(*engine->upload_snapshot));
	if (!engine->committed || !engine->candidate || !engine->upload_snapshot) {
		omci_engine_destroy(engine);
		return NULL;
	}
	engine->provider = ops;
	engine->provider_private = private_data;
	if (inventory)
		memcpy(&engine->inventory, inventory, sizeof(engine->inventory));
	else
		omci_inventory_defaults(&engine->inventory);
	ret = omci_mib_initialize(engine->committed, &engine->inventory);
	if (ret) {
		omci_engine_destroy(engine);
		return NULL;
	}
	return engine;
}

void omci_engine_destroy(struct omci_engine *engine)
{
	if (!engine)
		return;
	free(engine->upload_snapshot);
	free(engine->candidate);
	free(engine->committed);
	omci_inventory_clear(&engine->inventory);
	free(engine);
}

const struct omci_mib *omci_engine_committed_mib(
	const struct omci_engine *engine)
{
	return engine ? engine->committed : NULL;
}

static bool omci_engine_backend_supported(const struct omci_engine *engine,
	const struct omci_me_schema *schema)
{
	if (!schema || schema->required_backend == OMCI_BACKEND_NONE)
		return true;
	return engine->provider && engine->provider->supports_backend &&
		engine->provider->supports_backend(engine->provider_private,
			schema->required_backend);
}

static int omci_snapshot_sanitize_ctc_auth(struct omci_mib *mib)
{
	const struct omci_mib_instance *instance;
	uint8_t status = 0;

	instance = omci_mib_find_const(mib, 0xfffa, 0);
	if (!instance)
		return 0;
	return omci_mib_set_runtime(mib, 0xfffa, 0, 4, &status,
		sizeof(status));
}

static int omci_snapshot_validate_layout(const struct omci_engine *engine,
	const struct omci_mib *snapshot)
{
	size_t index;

	for (index = 0; index < OMCI_MIB_MAX_INSTANCES; index++) {
		const struct omci_mib_instance *instance =
			&snapshot->instance[index];
		const struct omci_me_schema *schema;
		uint16_t schema_mask;
		size_t other;

		if (!instance->used)
			continue;
		schema = omci_schema_find(instance->class_id);
		if (!schema || (instance->class_id == 0xfffa &&
		    !engine->inventory.ctc_loid_enabled) ||
		    !omci_engine_backend_supported(engine, schema))
			return -EBADMSG;
		if (instance->data_length != omci_schema_data_length(schema) ||
		    instance->data_length > OMCI_MIB_MAX_DATA)
			return -EBADMSG;
		schema_mask = omci_engine_schema_mask(schema);
		if (instance->present_mask & ~schema_mask)
			return -EBADMSG;
		if (instance->table_count > OMCI_MIB_MAX_TABLES ||
		    instance->table_data_length > OMCI_MIB_MAX_TABLE_DATA)
			return -EBADMSG;
		{
			size_t table_index;
			size_t total_table_length = 0;

			for (table_index = 0; table_index < instance->table_count;
			     table_index++) {
				const struct omci_mib_table *table =
					&instance->table[table_index];
				const struct omci_attribute_schema *attribute =
					omci_schema_attribute(schema,
						table->attribute);
				size_t previous;

				if (!attribute || !attribute->table ||
				    !table->row_size ||
				    table->row_size != attribute->length ||
				    table->length % table->row_size ||
				    table->length / table->row_size >
					OMCI_MIB_MAX_TABLE_ROWS ||
				    table->offset > instance->table_data_length ||
				    table->length > instance->table_data_length -
					table->offset ||
				    !(instance->present_mask &
				      OMCI_MASK(table->attribute)))
					return -EBADMSG;
				for (previous = 0; previous < table_index; previous++) {
					const struct omci_mib_table *other =
						&instance->table[previous];

					if (other->attribute == table->attribute ||
					    (table->length && other->length &&
					     table->offset < other->offset +
						other->length &&
					     other->offset < table->offset +
						table->length))
						return -EBADMSG;
				}
				total_table_length += table->length;
			}
			if (total_table_length != instance->table_data_length)
				return -EBADMSG;
		}
		for (other = index + 1; other < OMCI_MIB_MAX_INSTANCES;
		     other++)
			if (snapshot->instance[other].used &&
			    snapshot->instance[other].class_id ==
				instance->class_id &&
			    snapshot->instance[other].entity_id ==
				instance->entity_id)
				return -EBADMSG;
	}
	{
		const struct omci_mib_instance *onu_data =
			omci_mib_find_const(snapshot, 2, 0);

		if (!onu_data || !onu_data->data_length ||
		    onu_data->data[0] != snapshot->data_sync)
			return -EBADMSG;
	}
	return 0;
}

static bool omci_snapshot_runtime_attribute(uint16_t class_id,
	uint8_t attribute_index)
{
	return (class_id == 11 && attribute_index == 6) ||
		(class_id == 263 &&
		 (attribute_index == 10 || attribute_index == 14)) ||
		(class_id == 329 && attribute_index == 2) ||
		(class_id == 2 && attribute_index == 1);
}

static int omci_snapshot_validate_fingerprint(
	const struct omci_engine *engine, const struct omci_mib *snapshot)
{
	struct omci_mib *reference = calloc(1, sizeof(*reference));
	size_t ordinal;
	int ret;

	if (!reference)
		return -ENOMEM;
	ret = omci_mib_initialize(reference, &engine->inventory);
	if (ret)
		goto out;
	for (ordinal = 0; ordinal < omci_mib_count(reference); ordinal++) {
		const struct omci_mib_instance *expected =
			omci_mib_nth(reference, ordinal);
		const struct omci_mib_instance *actual = omci_mib_find_const(
			snapshot, expected->class_id, expected->entity_id);
		const struct omci_me_schema *schema =
			omci_schema_find(expected->class_id);
		size_t attribute_index;

		if (!actual || !actual->baseline || !schema ||
		    actual->data_length != expected->data_length) {
			ret = -ESTALE;
			goto out;
		}
		for (attribute_index = 1;
		     attribute_index <= OMCI_MAX_ATTRIBUTES; attribute_index++) {
			const struct omci_attribute_schema *attribute =
				omci_schema_attribute(schema, attribute_index);
			size_t offset;

			if (!attribute || attribute->table ||
			    attribute->access != OMCI_ATTR_READ ||
			    omci_snapshot_runtime_attribute(expected->class_id,
				attribute_index))
				continue;
			if (omci_schema_attribute_offset(schema, attribute_index,
			    &offset) ||
			    memcmp(actual->data + offset, expected->data + offset,
				attribute->length)) {
				ret = -ESTALE;
				goto out;
			}
		}
	}
	/* No dynamic ME may acquire the baseline bit and become undeletable. */
	for (ordinal = 0; ordinal < omci_mib_count(snapshot); ordinal++) {
		const struct omci_mib_instance *actual =
			omci_mib_nth(snapshot, ordinal);

		if (actual->baseline && !omci_mib_find_const(reference,
		    actual->class_id, actual->entity_id)) {
			ret = -EBADMSG;
			goto out;
		}
	}
out:
	memset(reference, 0, sizeof(*reference));
	free(reference);
	return ret;
}

static int omci_snapshot_validate_ctc_identity(
	const struct omci_engine *engine, struct omci_mib *snapshot)
{
	const struct omci_mib_instance *instance;
	const struct omci_me_schema *schema;
	uint8_t identity[OMCI_CTC_OPERATOR_LENGTH + OMCI_CTC_LOID_LENGTH +
		OMCI_CTC_PASSWORD_LENGTH];
	size_t length = 0;
	size_t ordinal;
	int ret;

	instance = omci_mib_find_const(snapshot, 0xfffa, 0);
	if (!!instance != engine->inventory.ctc_loid_enabled)
		return -ESTALE;
	for (ordinal = 0; ordinal < omci_mib_count(snapshot); ordinal++) {
		const struct omci_mib_instance *candidate =
			omci_mib_nth(snapshot, ordinal);

		if (candidate->class_id == 0xfffa && candidate->entity_id != 0)
			return -EBADMSG;
	}
	if (!instance)
		return 0;
	schema = omci_schema_find(0xfffa);
	if (!schema)
		return -EOPNOTSUPP;
	ret = omci_mib_read(snapshot, schema, 0,
		OMCI_MASK(1) | OMCI_MASK(2) | OMCI_MASK(3),
		identity, sizeof(identity), &length);
	if (ret)
		goto out;
	if (length != sizeof(identity) ||
	    memcmp(identity, engine->inventory.ctc_operator_id,
		OMCI_CTC_OPERATOR_LENGTH) ||
	    memcmp(identity + OMCI_CTC_OPERATOR_LENGTH,
		engine->inventory.ctc_loid, OMCI_CTC_LOID_LENGTH) ||
	    memcmp(identity + OMCI_CTC_OPERATOR_LENGTH +
		OMCI_CTC_LOID_LENGTH, engine->inventory.ctc_password,
		OMCI_CTC_PASSWORD_LENGTH))
		ret = -ESTALE;
	if (!ret)
		ret = omci_snapshot_sanitize_ctc_auth(snapshot);
out:
	memset(identity, 0, sizeof(identity));
	return ret;
}

static int omci_snapshot_validate_inventory(struct omci_engine *engine,
	struct omci_mib *snapshot)
{
	const struct omci_me_schema *ethernet = omci_schema_find(11);
	const struct omci_me_schema *bridge_data = omci_schema_find(46);
	uint8_t down = 1;
	size_t ethernet_count = 0;
	size_t ordinal;
	int ret;

	if (!ethernet || !bridge_data)
		return -EOPNOTSUPP;
	for (ordinal = 0; ordinal < omci_mib_count(snapshot); ordinal++) {
		const struct omci_mib_instance *instance =
			omci_mib_nth(snapshot, ordinal);

		if (instance->class_id == 11) {
			uint8_t value[4];
			size_t length = 0;
			uint16_t port;

			if (instance->entity_id < 0x0101 ||
			    instance->entity_id >
				0x0100U + engine->inventory.ethernet_ports)
				return -ESTALE;
			port = instance->entity_id - 0x0100U;
			if (!port || port > engine->inventory.ethernet_ports)
				return -EBADMSG;
			ret = omci_mib_read(snapshot, ethernet,
				instance->entity_id,
				OMCI_MASK(1) | OMCI_MASK(2) | OMCI_MASK(8),
				value, sizeof(value), &length);
			if (ret || length != sizeof(value) ||
			    value[0] != engine->inventory.ethernet_expected_type ||
			    value[1] != engine->inventory.ethernet_expected_type ||
			    omci_get_be16(value + 2) !=
				engine->inventory.ethernet_max_frame_size)
				return -ESTALE;
			ret = omci_mib_set_runtime(snapshot, 11,
				instance->entity_id, 6, &down, sizeof(down));
			if (ret)
				return ret;
			ethernet_count++;
		} else if (instance->class_id == 45) {
			if (!omci_mib_find_const(snapshot, 46,
				instance->entity_id))
				return -EBADMSG;
		} else if (instance->class_id == 46) {
			uint8_t mac[6];
			size_t length = 0;

			if (!omci_mib_find_const(snapshot, 45,
				instance->entity_id))
				return -EBADMSG;
			if (!engine->inventory.mac_valid)
				continue;
			ret = omci_mib_read(snapshot, bridge_data,
				instance->entity_id, OMCI_MASK(1), mac,
				sizeof(mac), &length);
			if (ret || length != sizeof(mac) ||
			    memcmp(mac, engine->inventory.mac, sizeof(mac)))
				return -ESTALE;
		}
	}
	if (ethernet_count != engine->inventory.ethernet_ports)
		return -ESTALE;
	/* Operational state is runtime, never a persistence contract. */
	ret = omci_mib_set_runtime(snapshot, 329, 0x0a01, 2,
		&down, sizeof(down));
	return ret;
}

static bool omci_cache_entry_is_mutation(
	const struct omci_tci_cache_entry *entry)
{
	uint8_t action;

	if (!entry->valid || entry->request_length < 8 ||
	    entry->request_length > sizeof(entry->request) ||
	    entry->response_length > sizeof(entry->response))
		return false;
	action = entry->request[2] & 0x1f;
	return action == OMCI_ACTION_CREATE || action == OMCI_ACTION_DELETE ||
		action == OMCI_ACTION_SET || action == OMCI_ACTION_SET_TABLE ||
		action == OMCI_ACTION_MIB_RESET;
}

int omci_engine_snapshot_save(struct omci_engine *engine)
{
	struct omci_snapshot_header header = {
		.magic = { 'X', 'P', 'O', 'N', 'M', 'I', 'B', '1' },
		.version = OMCI_SNAPSHOT_VERSION,
		.mib_size = sizeof(struct omci_snapshot_v3),
	};
	struct omci_snapshot_v3 *snapshot;
	struct stat status;
	char temporary[OMCI_SNAPSHOT_PATH_MAX + 8];
	size_t index;
	int fd;
	int ret;

	if (!engine || !engine->snapshot_path[0])
		return -EINVAL;
	snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return -ENOMEM;
	memcpy(&snapshot->mib, engine->committed, sizeof(snapshot->mib));
	snapshot->saved_monotonic_ms = monotonic_ms();
	snapshot->cache_next = engine->cache_next % OMCI_TCI_CACHE_SIZE;
	for (index = 0; index < OMCI_TCI_CACHE_SIZE; index++)
		if (omci_cache_entry_is_mutation(&engine->cache[index]))
			snapshot->cache[index] = engine->cache[index];
	memcpy(snapshot->alarm, engine->alarm, sizeof(snapshot->alarm));
	snapshot->alarm_sequence = engine->alarm_sequence;
	memcpy(snapshot->autonomous, engine->autonomous,
		sizeof(snapshot->autonomous));
	snapshot->autonomous_head = engine->autonomous_head;
	snapshot->autonomous_count = engine->autonomous_count;
	snapshot->autonomous_extended = engine->autonomous_extended;
	snapshot->pm = engine->pm;
	snapshot->telemetry = engine->telemetry;
	snapshot->telemetry_valid = engine->telemetry_valid;
	ret = omci_snapshot_sanitize_ctc_auth(&snapshot->mib);
	if (ret) {
		memset(snapshot, 0, sizeof(*snapshot));
		free(snapshot);
		return ret;
	}
	if (snprintf(temporary, sizeof(temporary), "%s.tmp",
		engine->snapshot_path) >= (int)sizeof(temporary)) {
		memset(snapshot, 0, sizeof(*snapshot));
		free(snapshot);
		return -ENAMETOOLONG;
	}
	header.activation_epoch = engine->snapshot_epoch;
	header.generation = snapshot->mib.generation;
	header.checksum = snapshot_crc32c(
		(const uint8_t *)snapshot, sizeof(*snapshot));
	fd = open(temporary, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC |
		O_NOFOLLOW, 0600);
	if (fd < 0) {
		ret = -errno;
		memset(snapshot, 0, sizeof(*snapshot));
		free(snapshot);
		return ret;
	}
	if (fstat(fd, &status) || !S_ISREG(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & 0077)) {
		ret = -EPERM;
		goto out;
	}
	ret = write_all(fd, &header, sizeof(header));
	if (!ret)
		ret = write_all(fd, snapshot, sizeof(*snapshot));
	if (!ret && fsync(fd))
		ret = -errno;
out:
	if (close(fd) && !ret)
		ret = -errno;
	if (!ret && rename(temporary, engine->snapshot_path))
		ret = -errno;
	if (ret)
		(void)unlink(temporary);
	else {
		engine->snapshot_last_ms = snapshot->saved_monotonic_ms;
		engine->snapshot_dirty = false;
		engine->snapshot_force = false;
	}
	memset(snapshot, 0, sizeof(*snapshot));
	free(snapshot);
	return ret;
}

static int omci_snapshot_validate_runtime(struct omci_snapshot_v3 *snapshot)
{
	size_t index, other;
	uint64_t now = monotonic_ms();

	if (snapshot->cache_next >= OMCI_TCI_CACHE_SIZE)
		return -EBADMSG;
	for (index = 0; index < OMCI_TCI_CACHE_SIZE; index++) {
		struct omci_tci_cache_entry *entry = &snapshot->cache[index];

		if (!entry->valid)
			continue;
		if (!omci_cache_entry_is_mutation(entry))
			return -EBADMSG;
		/* CLOCK_MONOTONIC survives daemon restart but not reboot.  An epoch
		 * match normally rules out reboot; still discard impossible/fossil
		 * entries instead of trusting their time base. */
		if (!now || now < entry->timestamp_ms ||
		    now - entry->timestamp_ms > OMCI_TCI_CACHE_TTL_MS)
			memset(entry, 0, sizeof(*entry));
	}
	for (index = 0; index < OMCI_ALARM_MAX_ENTRIES; index++) {
		const struct omci_alarm_entry *entry = &snapshot->alarm[index];

		if (!entry->used)
			continue;
		if (!omci_schema_find(entry->class_id) ||
		    !omci_mib_find_const(&snapshot->mib, entry->class_id,
			entry->entity_id))
			return -EBADMSG;
		for (other = index + 1; other < OMCI_ALARM_MAX_ENTRIES; other++)
			if (snapshot->alarm[other].used &&
			    snapshot->alarm[other].class_id == entry->class_id &&
			    snapshot->alarm[other].entity_id == entry->entity_id)
				return -EBADMSG;
	}
	if (snapshot->autonomous_head >= OMCI_AUTONOMOUS_QUEUE_SIZE ||
	    snapshot->autonomous_count > OMCI_AUTONOMOUS_QUEUE_SIZE)
		return -EBADMSG;
	for (index = 0; index < OMCI_AUTONOMOUS_QUEUE_SIZE; index++) {
		const struct omci_autonomous_entry *entry =
			&snapshot->autonomous[index];
		bool active = false;
		size_t queued;

		for (queued = 0; queued < snapshot->autonomous_count; queued++)
			if ((snapshot->autonomous_head + queued) %
			    OMCI_AUTONOMOUS_QUEUE_SIZE == index) {
				active = true;
				break;
			}
		if (!active) {
			if (entry->length)
				return -EBADMSG;
			continue;
		}
		if (entry->length < 8 || entry->length > sizeof(entry->wire) ||
		    (entry->wire[3] == OMCI_DEVICE_ID_BASELINE &&
		     entry->length != OMCI_BASELINE_WIRE_LENGTH) ||
		    (entry->wire[3] == OMCI_DEVICE_ID_EXTENDED &&
		     (entry->length < OMCI_EXTENDED_HEADER_LENGTH ||
		      entry->length != (size_t)OMCI_EXTENDED_HEADER_LENGTH +
			omci_get_be16(entry->wire + 8))) ||
		    (entry->wire[3] != OMCI_DEVICE_ID_BASELINE &&
		     entry->wire[3] != OMCI_DEVICE_ID_EXTENDED))
			return -EBADMSG;
	}
	if (snapshot->pm.initialized && (!snapshot->pm.started_ms ||
	    !now || now < snapshot->pm.started_ms))
		memset(&snapshot->pm, 0, sizeof(snapshot->pm));
	return 0;
}

int omci_engine_snapshot_configure(struct omci_engine *engine,
	const char *path, uint64_t activation_epoch)
{
	struct omci_snapshot_header header;
	struct omci_snapshot_v3 *snapshot = NULL;
	struct stat status;
	uint8_t extra;
	ssize_t trailing;
	int fd;
	int ret;

	if (!engine || !path || !*path ||
	    strlen(path) >= sizeof(engine->snapshot_path))
		return -EINVAL;
	memcpy(engine->snapshot_path, path, strlen(path) + 1);
	engine->snapshot_epoch = activation_epoch;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &status) || !S_ISREG(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & 0077)) {
		ret = -EPERM;
		goto out_fd;
	}
	ret = read_all(fd, &header, sizeof(header));
	if (ret)
		goto out_fd;
	if (memcmp(header.magic, "XPONMIB1", 8) ||
	    header.activation_epoch != activation_epoch ||
	    !((header.version == 1 &&
	       header.mib_size == sizeof(struct omci_mib)) ||
	      (header.version == OMCI_SNAPSHOT_VERSION &&
	       header.mib_size == sizeof(*snapshot)))) {
		ret = -ESTALE;
		goto out_fd;
	}
	snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot) {
		ret = -ENOMEM;
		goto out_fd;
	}
	if (header.version == 1)
		ret = read_all(fd, &snapshot->mib, sizeof(snapshot->mib));
	else
		ret = read_all(fd, snapshot, sizeof(*snapshot));
	if (!ret) {
		trailing = read(fd, &extra, 1);
		if (trailing < 0)
			ret = -errno;
		else if (trailing)
			ret = -EPROTO;
	}
	if (!ret &&
	    (snapshot->mib.generation != header.generation ||
	     snapshot_crc32c((const uint8_t *)snapshot,
		     header.mib_size) != header.checksum))
		ret = -EBADMSG;
	if (!ret)
		ret = omci_snapshot_validate_layout(engine, &snapshot->mib);
	if (!ret)
		ret = omci_snapshot_validate_ctc_identity(engine,
			&snapshot->mib);
	if (!ret)
		ret = omci_snapshot_validate_fingerprint(engine, &snapshot->mib);
	if (!ret)
		ret = omci_snapshot_validate_inventory(engine, &snapshot->mib);
	if (!ret && header.version == OMCI_SNAPSHOT_VERSION)
		ret = omci_snapshot_validate_runtime(snapshot);
	if (!ret) {
		memcpy(engine->committed, &snapshot->mib,
			sizeof(snapshot->mib));
		memcpy(engine->candidate, &snapshot->mib,
			sizeof(snapshot->mib));
		memset(engine->upload_snapshot, 0,
			sizeof(*engine->upload_snapshot));
		if (header.version == OMCI_SNAPSHOT_VERSION) {
			memcpy(engine->cache, snapshot->cache,
				sizeof(engine->cache));
			engine->cache_next = snapshot->cache_next;
			memcpy(engine->alarm, snapshot->alarm,
				sizeof(engine->alarm));
			engine->alarm_sequence = snapshot->alarm_sequence;
			memcpy(engine->autonomous, snapshot->autonomous,
				sizeof(engine->autonomous));
			engine->autonomous_head = snapshot->autonomous_head;
			engine->autonomous_count = snapshot->autonomous_count;
			engine->autonomous_extended =
				snapshot->autonomous_extended;
			engine->pm = snapshot->pm;
			engine->telemetry = snapshot->telemetry;
			engine->telemetry_valid = snapshot->telemetry_valid;
		} else {
			memset(engine->cache, 0, sizeof(engine->cache));
			engine->cache_next = 0;
			engine->snapshot_dirty = true;
			engine->snapshot_force = true;
		}
		engine->upload_valid = false;
		engine->table_snapshot_valid = false;
		engine->snapshot_last_ms = monotonic_ms();
	}
	memset(snapshot, 0, sizeof(*snapshot));
	free(snapshot);
out_fd:
	if (close(fd) && !ret)
		ret = -errno;
	return ret;
}

int omci_engine_set_generation(struct omci_engine *engine,
	uint32_t generation)
{
	bool changed;

	if (!engine)
		return -EINVAL;
	changed = engine->committed->generation != generation;
	engine->committed->generation = generation;
	engine->candidate->generation = generation;
	engine->upload_valid = false;
	engine->table_snapshot_valid = false;
	if (changed) {
		memset(engine->cache, 0, sizeof(engine->cache));
		engine->cache_next = 0;
		engine->snapshot_dirty = true;
		engine->snapshot_force = true;
	}
	return 0;
}

static uint64_t counter_delta_u64(uint64_t previous, uint64_t current)
{
	return current >= previous ? current - previous : current;
}

static void omci_pm_observe(struct omci_engine *engine,
	const struct omci_runtime_telemetry *telemetry)
{
	struct omci_pm_interval *pm = &engine->pm;
	uint64_t now = monotonic_ms();

	if (!pm->initialized) {
		pm->last = *telemetry;
		pm->started_ms = now;
		pm->initialized = true;
		return;
	}
	if (now && pm->started_ms && now >= pm->started_ms &&
	    now - pm->started_ms >= OMCI_PM_INTERVAL_MS) {
		pm->previous = pm->current;
		memset(&pm->current, 0, sizeof(pm->current));
		pm->started_ms = now;
	}
	pm->current.ploamd_rx += counter_delta_u64(pm->last.ploamd_rx,
		telemetry->ploamd_rx);
	pm->current.ploamu_tx += counter_delta_u64(pm->last.ploamu_tx,
		telemetry->ploamu_tx);
	pm->current.rx_drops += counter_delta_u64(pm->last.rx_drops,
		telemetry->rx_drops);
	pm->current.tx_drops += counter_delta_u64(pm->last.tx_drops,
		telemetry->tx_drops);
	pm->current.qdma_resets += counter_delta_u64(pm->last.qdma_resets,
		telemetry->qdma_resets);
	pm->current.grant_done += counter_delta_u64(pm->last.grant_done,
		telemetry->grant_done);
	pm->current.bwmap_errors += counter_delta_u64(pm->last.bwmap_errors,
		telemetry->bwmap_errors);
	pm->current.fifo_errors += counter_delta_u64(pm->last.fifo_errors,
		telemetry->fifo_errors);
	pm->current.gem_interleave_errors += counter_delta_u64(
		pm->last.gem_interleave_errors,
		telemetry->gem_interleave_errors);
	pm->current.tx_late += counter_delta_u64(pm->last.tx_late,
		telemetry->tx_late);
	pm->current.alignment_underrun += counter_delta_u64(
		pm->last.alignment_underrun,
		telemetry->alignment_underrun);
	pm->current.pop_up_irqs += counter_delta_u64(pm->last.pop_up_irqs,
		telemetry->pop_up_irqs);
	pm->current.fec_stop_events += counter_delta_u64(
		pm->last.fec_stop_events, telemetry->fec_stop_events);
	pm->current.optical_watchdog_resets += counter_delta_u64(
		pm->last.optical_watchdog_resets,
		telemetry->optical_watchdog_resets);
	pm->current.ber_intervals += counter_delta_u64(
		pm->last.ber_intervals, telemetry->ber_intervals);
	pm->current.bip_errors += counter_delta_u64(pm->last.bip_errors,
		telemetry->bip_errors);
	pm->current.rei_tx += counter_delta_u64(pm->last.rei_tx,
		telemetry->rei_tx);
	pm->current.fec_corrected_bytes += counter_delta_u64(
		pm->last.fec_corrected_bytes, telemetry->fec_corrected_bytes);
	pm->current.fec_corrected_codewords += counter_delta_u64(
		pm->last.fec_corrected_codewords,
		telemetry->fec_corrected_codewords);
	pm->current.fec_uncorrectable_codewords += counter_delta_u64(
		pm->last.fec_uncorrectable_codewords,
		telemetry->fec_uncorrectable_codewords);
	pm->current.fec_total_codewords += counter_delta_u64(
		pm->last.fec_total_codewords, telemetry->fec_total_codewords);
	pm->current.fec_seconds += counter_delta_u64(pm->last.fec_seconds,
		telemetry->fec_seconds);
	pm->current.state = telemetry->state;
	pm->current.los = telemetry->los;
	pm->current.lof = telemetry->lof;
	pm->current.rogue = telemetry->rogue;
	pm->current.carrier = telemetry->carrier;
	pm->last = *telemetry;
}

static int omci_update_operational_state(struct omci_engine *engine,
	uint16_t class_id, uint8_t attribute_index, uint8_t state,
	bool notify)
{
	size_t ordinal;

	for (ordinal = 0; ordinal < omci_mib_count(engine->committed);
	     ordinal++) {
		const struct omci_mib_instance *instance =
			omci_mib_nth(engine->committed, ordinal);
		int ret;

		if (instance->class_id != class_id)
			continue;
		if (notify)
			ret = omci_avc_u8(engine, class_id, instance->entity_id,
				attribute_index, state);
		else
			ret = omci_mib_set_runtime(engine->committed, class_id,
				instance->entity_id, attribute_index, &state,
				sizeof(state));
		if (ret)
			return ret;
	}
	return 0;
}

static int omci_update_ethernet_unis(struct omci_engine *engine,
	const struct omci_runtime_telemetry *telemetry)
{
	size_t slot;

	for (slot = 0; slot < engine->inventory.ethernet_ports; slot++) {
		uint8_t alarm[OMCI_ALARM_BITMAP_LENGTH] = { 0 };
		uint16_t entity_id = UINT16_C(0x0101) + slot;
		bool link = telemetry->uni_present[slot] &&
			telemetry->uni_carrier[slot];
		bool changed = engine->telemetry_valid &&
			(engine->telemetry.uni_present[slot] !=
				telemetry->uni_present[slot] ||
			 engine->telemetry.uni_carrier[slot] !=
				telemetry->uni_carrier[slot]);
		uint8_t operational_state = link ? 0 : 1;
		int ret;

		/* The stock class-11 alarm table maps alarm 0 to LAN LOS. */
		if (!link)
			alarm[0] = 0x80;
		ret = omci_alarm_update(engine, 11, entity_id, alarm);
		if (ret)
			return ret;
		if (changed)
			ret = omci_avc_u8(engine, 11, entity_id, 6,
				operational_state);
		else
			ret = omci_mib_set_runtime(engine->committed, 11,
				entity_id, 6, &operational_state,
				sizeof(operational_state));
		if (ret)
			return ret;
	}
	return 0;
}

static int omci_power_01uw_to_level(uint16_t power, uint8_t wire[2])
{
	float level;
	int32_t encoded;

	if (!power || !wire)
		return -ERANGE;
	/* Stock ANI-G callbacks receive SFF-8472 power in 0.1 uW, then encode
	 * 500 times dBm: 500 * 10 * (log10(power * 0.1) - 3). */
	level = (log10f((float)power * 0.1f) - 3.0f) * 10.0f * 500.0f;
	encoded = (int32_t)level; /* stock soft-float conversion truncates */
	if (encoded < INT16_MIN || encoded > INT16_MAX)
		return -ERANGE;
	omci_put_be16(wire, (uint16_t)(int16_t)encoded);
	return 0;
}

static int omci_update_ani_optical(struct omci_engine *engine,
	const struct omci_runtime_telemetry *telemetry)
{
	uint8_t wire[2];
	int ret;

	if ((telemetry->ddmi_valid & AIROHA_XPON_DDMI_RX_POWER_VALID) &&
	    telemetry->ddmi_rx_power) {
		ret = omci_power_01uw_to_level(telemetry->ddmi_rx_power, wire);
		if (ret)
			return ret;
		ret = omci_mib_set_runtime(engine->committed, 263, 0x8001, 10,
			wire, sizeof(wire));
		if (ret)
			return ret;
	}
	if ((telemetry->ddmi_valid & AIROHA_XPON_DDMI_TX_POWER_VALID) &&
	    telemetry->ddmi_tx_power) {
		ret = omci_power_01uw_to_level(telemetry->ddmi_tx_power, wire);
		if (ret)
			return ret;
		ret = omci_mib_set_runtime(engine->committed, 263, 0x8001, 14,
			wire, sizeof(wire));
		if (ret)
			return ret;
	}
	return 0;
}

int omci_engine_observe(struct omci_engine *engine,
	const struct omci_runtime_telemetry *telemetry)
{
	uint8_t ani_alarm[OMCI_ALARM_BITMAP_LENGTH] = { 0 };
	uint8_t operational_state;
	bool carrier_changed;
	int ret;

	if (!engine || !telemetry)
		return -EINVAL;
	carrier_changed = engine->telemetry_valid &&
		engine->telemetry.carrier != telemetry->carrier;
	operational_state = telemetry->carrier ? 0 : 1;
	/* ANI-G alarm numbers 0/1 are signal fail/signal degrade.  LOS is a
	 * fail; LOF without LOS is reported as degrade.  Rogue has no portable
	 * ANI-G alarm number and remains visible only in local status. */
	if (telemetry->los_valid || telemetry->optical_fault) {
		if ((telemetry->los_valid && telemetry->los) ||
		    telemetry->optical_fault)
			ani_alarm[0] |= 0x80;
		if (telemetry->lof && !telemetry->los)
			ani_alarm[0] |= 0x40;
		ret = omci_alarm_update(engine, 263, 0x8001, ani_alarm);
		if (ret)
			return ret;
	}
	ret = omci_update_ani_optical(engine, telemetry);
	if (ret)
		return ret;
	ret = omci_update_ethernet_unis(engine, telemetry);
	if (!ret)
		ret = omci_update_operational_state(engine, 329, 2,
			operational_state, carrier_changed);
	if (ret)
		return ret;
	omci_pm_observe(engine, telemetry);
	engine->telemetry = *telemetry;
	engine->telemetry_valid = true;
	engine->snapshot_dirty = true;
	{
		uint64_t now = monotonic_ms();

		if (engine->snapshot_path[0] &&
		    (engine->snapshot_force || !engine->snapshot_last_ms ||
		     !now || now < engine->snapshot_last_ms ||
		     now - engine->snapshot_last_ms >=
			OMCI_PM_SNAPSHOT_PERIOD_MS))
			return omci_engine_snapshot_save(engine);
	}
	return 0;
}

int omci_engine_poll_autonomous(struct omci_engine *engine,
	uint8_t *wire, size_t capacity, size_t *wire_length)
{
	struct omci_autonomous_entry *entry;

	if (!engine || !wire || !wire_length)
		return -EINVAL;
	if (!engine->autonomous_count)
		return -EAGAIN;
	entry = &engine->autonomous[engine->autonomous_head];
	if (entry->length > capacity)
		return -EMSGSIZE;
	memcpy(wire, entry->wire, entry->length);
	*wire_length = entry->length;
	memset(entry, 0, sizeof(*entry));
	engine->autonomous_head =
		(engine->autonomous_head + 1) % OMCI_AUTONOMOUS_QUEUE_SIZE;
	engine->autonomous_count--;
	engine->snapshot_dirty = true;
	engine->snapshot_force = true;
	return 0;
}

int omci_engine_process(struct omci_engine *engine,
			const uint8_t *request, size_t request_length,
			uint8_t *response, size_t response_capacity,
			size_t *response_length)
{
	const struct omci_me_schema *schema;
	uint8_t content[OMCI_MIB_MAX_DATA + 16] = { 0 };
	uint16_t class_id, entity_id, mask = 0;
	uint16_t request_mask = 0;
	uint8_t action, result;
	size_t values_length = 0;
	size_t content_length = 1;
	const uint8_t *payload;
	size_t payload_length;
	bool baseline;
	int ret = 0;

	if (!engine || !request || !response || !response_length ||
	    request_length < 8)
		return -EINVAL;
	ret = omci_cache_lookup(engine, request, request_length, response,
		response_capacity, response_length);
	if (!ret) {
		/* A prior response may have been built after the graph commit but
		 * before its snapshot reached stable storage.  Do not release the
		 * cached acknowledgement until MIB + response cache are durable. */
		if (engine->snapshot_dirty && engine->snapshot_path[0])
			return omci_engine_snapshot_save(engine);
		return 0;
	}
	if (ret != -ENOENT)
		return ret;
	ret = 0;
	baseline = request[3] == OMCI_DEVICE_ID_BASELINE;
	if (baseline) {
		if (request_length != OMCI_BASELINE_WIRE_LENGTH)
			return -EMSGSIZE;
		payload = request + 8;
		payload_length = OMCI_BASELINE_CONTENT_LENGTH;
	} else if (request[3] == OMCI_DEVICE_ID_EXTENDED) {
		if (request_length < OMCI_EXTENDED_HEADER_LENGTH ||
		    request_length != (size_t)OMCI_EXTENDED_HEADER_LENGTH +
			omci_get_be16(request + 8))
			return -EMSGSIZE;
		payload = request + OMCI_EXTENDED_HEADER_LENGTH;
		payload_length = request_length - OMCI_EXTENDED_HEADER_LENGTH;
	} else {
		return -EPROTO;
	}
	engine->autonomous_extended = !baseline;
	if (request[2] & OMCI_RESPONSE_BIT)
		return -EPROTO;
	action = request[2] & 0x1f;
	class_id = omci_get_be16(request + 4);
	entity_id = omci_get_be16(request + 6);
	if (payload_length >= OMCI_ATTRIBUTE_MASK_LENGTH)
		request_mask = omci_get_be16(payload);
	schema = omci_schema_find(class_id);
	if (!schema) {
		result = OMCI_RESULT_UNKNOWN_CLASS;
		goto result_only;
	}
	if (!omci_engine_backend_supported(engine, schema)) {
		result = OMCI_RESULT_NOT_SUPPORTED;
		goto result_only;
	}
	if (!omci_schema_action_allowed(schema, action)) {
		result = OMCI_RESULT_NOT_SUPPORTED;
		goto result_only;
	}
	if (baseline && action == OMCI_ACTION_SET_TABLE) {
		result = OMCI_RESULT_NOT_SUPPORTED;
		goto result_only;
	}
	result = omci_validate_attribute_mask(schema, action, payload,
					      payload_length, &mask,
					      &values_length);
	if (result != OMCI_RESULT_SUCCESS)
		goto result_only;
	switch (action) {
	case OMCI_ACTION_CREATE:
	case OMCI_ACTION_SET:
	case OMCI_ACTION_DELETE:
		result = omci_apply_mutation(engine, schema, action, entity_id,
			mask, action == OMCI_ACTION_DELETE ? payload :
				payload + OMCI_ATTRIBUTE_MASK_LENGTH,
			values_length);
		content_length = omci_format_result(action, baseline, result,
			mask, content);
		break;
	case OMCI_ACTION_SET_TABLE:
		content[0] = omci_apply_set_table(engine, schema, entity_id,
			mask, payload + OMCI_ATTRIBUTE_MASK_LENGTH,
			values_length);
		content_length = 1;
		break;
	case OMCI_ACTION_GET:
	case OMCI_ACTION_GET_CURRENT_DATA:
		ret = omci_refresh_runtime_me(engine, schema, entity_id,
			action == OMCI_ACTION_GET_CURRENT_DATA);
		if (ret) {
			content[0] = omci_errno_result(ret);
			content_length = 1;
			ret = 0;
			break;
		}
		ret = omci_process_get(engine, schema, entity_id, mask, baseline,
				       content, sizeof(content), &content_length);
		break;
	case OMCI_ACTION_GET_ALL_ALARMS:
		ret = omci_process_get_all_alarms(engine, content,
			&content_length);
		break;
	case OMCI_ACTION_GET_ALL_ALARMS_NEXT:
		ret = omci_process_get_all_alarms_next(engine, payload,
			payload_length, content, sizeof(content),
			&content_length);
		if (ret) {
			/* Like stock table retrieval, an invalid sequence returns an
			 * all-zero alarm block rather than a fabricated result field. */
			memset(content, 0, 4 + OMCI_ALARM_BITMAP_LENGTH);
			content_length = 4 + OMCI_ALARM_BITMAP_LENGTH;
			ret = 0;
		}
		break;
	case OMCI_ACTION_MIB_UPLOAD:
		ret = omci_process_upload(engine, baseline, content,
					  &content_length);
		break;
	case OMCI_ACTION_MIB_UPLOAD_NEXT:
		ret = omci_process_upload_next(engine, payload, payload_length,
			baseline, content, sizeof(content), &content_length);
		if (ret) {
			/* Stock returns an all-zero reported-ME block when the command
			 * sequence is invalid.  There is no result field in this action. */
			memset(content, 0, baseline ? OMCI_BASELINE_CONTENT_LENGTH : 8);
			content_length = baseline ? OMCI_BASELINE_CONTENT_LENGTH : 8;
			ret = 0;
		}
		break;
	case OMCI_ACTION_GET_NEXT:
		ret = omci_process_get_next(engine, class_id, entity_id, payload,
			payload_length, baseline, content, sizeof(content),
			&content_length);
		if (ret) {
			content[0] = omci_errno_result(ret);
			content_length = 1;
			ret = 0;
		}
		break;
	case OMCI_ACTION_MIB_RESET:
		content[0] = omci_process_mib_reset(engine);
		break;
	default:
		content[0] = OMCI_RESULT_NOT_SUPPORTED;
		break;
	}
	if (ret)
		return ret;
	ret = omci_build_response(request, baseline, content, content_length,
		response, response_capacity, response_length);
	if (!ret) {
		omci_cache_store(engine, request, request_length, response,
			*response_length);
		if (engine->snapshot_dirty && engine->snapshot_path[0])
			ret = omci_engine_snapshot_save(engine);
	}
	return ret;

result_only:
	content_length = omci_format_result(action, baseline, result,
		request_mask, content);
	ret = omci_build_response(request, baseline, content, content_length,
		response, response_capacity, response_length);
	if (!ret) {
		omci_cache_store(engine, request, request_length, response,
			*response_length);
		if (engine->snapshot_dirty && engine->snapshot_path[0])
			ret = omci_engine_snapshot_save(engine);
	}
	return ret;
}
