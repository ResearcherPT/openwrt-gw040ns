/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_OMCI_MIB_H
#define XPOND_OMCI_MIB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "omci_schema.h"
#include "omci_inventory.h"

#define OMCI_MIB_MAX_INSTANCES 512
#define OMCI_MIB_MAX_DATA 256
/* Stock getExtVlanTagOpMaxNumValue() reports 32 entries.  With the three
 * autonomous fallbacks this also bounds the worst-case 8-P-bit expansion to
 * XPON_PLAN_MAX_RULES (29 * 8 + 3 * 8 = 256). */
#define OMCI_MIB_MAX_TABLE_ROWS 32
#define OMCI_MIB_MAX_TABLES 3
#define OMCI_MIB_MAX_TABLE_ROW_SIZE 58
/* Aggregate capacity covers 32 rows in each of the three class-309 tables:
 * 32 * (24-byte dynamic ACL + 24-byte static ACL + 10-byte lost-groups). */
#define OMCI_MIB_MAX_TABLE_DATA 2048

struct omci_mib_table {
	uint8_t attribute;
	uint8_t row_size;
	uint16_t offset;
	uint16_t length;
};

struct omci_mib_instance {
	uint16_t class_id;
	uint16_t entity_id;
	uint16_t present_mask;
	uint16_t data_length;
	bool used;
	bool baseline;
	uint8_t data[OMCI_MIB_MAX_DATA];
	uint8_t table_count;
	uint16_t table_data_length;
	struct omci_mib_table table[OMCI_MIB_MAX_TABLES];
	uint8_t table_data[OMCI_MIB_MAX_TABLE_DATA];
};

struct omci_mib {
	uint32_t generation;
	uint8_t data_sync;
	struct omci_mib_instance instance[OMCI_MIB_MAX_INSTANCES];
};

int omci_mib_initialize(struct omci_mib *mib,
	const struct omci_inventory *inventory);
int omci_mib_reset(struct omci_mib *mib,
	const struct omci_inventory *inventory);
struct omci_mib_instance *omci_mib_find(struct omci_mib *mib,
	uint16_t class_id, uint16_t entity_id);
const struct omci_mib_instance *omci_mib_find_const(const struct omci_mib *mib,
	uint16_t class_id, uint16_t entity_id);
int omci_mib_create(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint16_t mask, const uint8_t *values, size_t values_length,
	bool baseline);
int omci_mib_set(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint16_t mask, const uint8_t *values, size_t values_length);
int omci_mib_set_table(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint8_t attribute_index, const uint8_t *rows, size_t rows_length);
int omci_mib_table(const struct omci_mib_instance *instance,
	uint8_t attribute_index, const uint8_t **rows, size_t *rows_length);
int omci_mib_replace_runtime_table(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint8_t attribute_index, const uint8_t *rows, size_t rows_length);
int omci_mib_delete(struct omci_mib *mib,
	uint16_t class_id, uint16_t entity_id);
int omci_mib_read(const struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint16_t mask, uint8_t *values, size_t capacity, size_t *length);
int omci_mib_set_runtime(struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t attribute_index, const void *value,
	size_t length);
size_t omci_mib_count(const struct omci_mib *mib);
const struct omci_mib_instance *omci_mib_nth(const struct omci_mib *mib,
	size_t ordinal);

#endif
