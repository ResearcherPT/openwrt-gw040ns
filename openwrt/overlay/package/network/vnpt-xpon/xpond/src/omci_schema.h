/* SPDX-License-Identifier: GPL-2.0-only */
/* Clean-room OMCI schema for the Internet-service subset of G-040NS.
 *
 * This is deliberately a data description, not a vendor ABI.  It lets the
 * MIB engine validate attribute masks and construct a candidate service graph
 * before any PON/QDMA state is changed.  It does not contain credentials,
 * calibration data or stock configuration values. */
#ifndef XPOND_OMCI_SCHEMA_H
#define XPOND_OMCI_SCHEMA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define OMCI_MAX_ATTRIBUTES 16

enum omci_action {
	OMCI_ACTION_CREATE = 4,
	OMCI_ACTION_DELETE = 6,
	OMCI_ACTION_SET = 8,
	OMCI_ACTION_GET = 9,
	OMCI_ACTION_GET_ALL_ALARMS = 11,
	OMCI_ACTION_GET_ALL_ALARMS_NEXT = 12,
	OMCI_ACTION_MIB_UPLOAD = 13,
	OMCI_ACTION_MIB_UPLOAD_NEXT = 14,
	OMCI_ACTION_MIB_RESET = 15,
	OMCI_ACTION_ALARM_NOTIFICATION = 16,
	OMCI_ACTION_ATTRIBUTE_VALUE_CHANGE = 17,
	OMCI_ACTION_GET_NEXT = 26,
	OMCI_ACTION_GET_CURRENT_DATA = 28,
	OMCI_ACTION_SET_TABLE = 29,
};

enum omci_result {
	OMCI_RESULT_SUCCESS = 0,
	OMCI_RESULT_PROCESSING_ERROR = 1,
	OMCI_RESULT_NOT_SUPPORTED = 2,
	OMCI_RESULT_PARAMETER_ERROR = 3,
	OMCI_RESULT_UNKNOWN_CLASS = 4,
	OMCI_RESULT_UNKNOWN_INSTANCE = 5,
	OMCI_RESULT_DEVICE_BUSY = 6,
	OMCI_RESULT_INSTANCE_EXISTS = 7,
	OMCI_RESULT_ATTRIBUTE_FAILURE = 9,
};

/* Values are the access classes disclosed by the stock ME table. */
enum omci_attribute_access {
	OMCI_ATTR_READ = 1,
	OMCI_ATTR_READ_WRITE = 3,
	OMCI_ATTR_READ_SET_CREATE = 5,
	OMCI_ATTR_READ_WRITE_SET_CREATE = 7,
};

struct omci_attribute_schema {
	uint8_t index;
	uint8_t length;
	uint8_t access;
	bool table;
	uint8_t table_semantics;
};

enum omci_table_semantics {
	OMCI_TABLE_NONE,
	OMCI_TABLE_EXTENDED_VLAN,
	OMCI_TABLE_MULTICAST_ADDRESS,
	OMCI_TABLE_MULTICAST_ACL,
	OMCI_TABLE_MULTICAST_PACKAGE,
	OMCI_TABLE_RUNTIME,
};

enum omci_backend_feature {
	OMCI_BACKEND_NONE,
	OMCI_BACKEND_MULTICAST,
	OMCI_BACKEND_MULTICAST_STATS,
	OMCI_BACKEND_OBJECT_PM,
};

struct omci_me_schema {
	uint16_t class_id;
	const char *name;
	const struct omci_attribute_schema *attributes;
	size_t attribute_count;
	uint32_t allowed_actions;
	bool service_affecting;
	uint8_t required_backend;
};

#define OMCI_ACTION_BIT(action) (UINT32_C(1) << (action))

const struct omci_me_schema *omci_schema_find(uint16_t class_id);
const struct omci_attribute_schema *omci_schema_attribute(
	const struct omci_me_schema *schema, uint8_t index);
bool omci_schema_action_allowed(const struct omci_me_schema *schema,
	uint8_t action);
size_t omci_schema_count(void);
const struct omci_me_schema *omci_schema_at(size_t index);
size_t omci_schema_data_length(const struct omci_me_schema *schema);
int omci_schema_attribute_offset(const struct omci_me_schema *schema,
	uint8_t attribute_index, size_t *offset);

#endif
