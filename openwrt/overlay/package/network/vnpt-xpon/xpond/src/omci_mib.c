// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "omci_mib.h"

#define OMCI_MASK(index) (UINT16_C(1) << (OMCI_MAX_ATTRIBUTES - (index)))

struct omci_initial_instance {
	uint16_t class_id;
	uint16_t entity_id;
};

/* Independently extracted from stock onuInitInst_StdMeTable.  Only classes
 * with a locally reviewed schema are included; unsupported stock classes are
 * never synthesized with guessed attributes. */
static const struct omci_initial_instance fixed_initial_instances[] = {
	{ 256, 0x0000 }, { 257, 0x0000 }, { 2, 0x0000 },
	{ 5, 0x0180 }, { 5, 0x0101 }, { 5, 0x010a },
	{ 6, 0x0180 }, { 6, 0x0101 }, { 6, 0x010a },
	{ 131, 0x0000 },
	{ 263, 0x8001 }, { 329, 0x0a01 },
	{ 7, 0x0000 }, { 7, 0x0001 },
};

static void put_be16(uint8_t *value, uint16_t number)
{
	value[0] = number >> 8;
	value[1] = number;
}

static void put_be32(uint8_t *value, uint32_t number)
{
	value[0] = number >> 24;
	value[1] = number >> 16;
	value[2] = number >> 8;
	value[3] = number;
}

static uint16_t get_be16(const uint8_t *value)
{
	return ((uint16_t)value[0] << 8) | value[1];
}

static int omci_mib_seed_extended_vlan_defaults(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id)
{
	uint8_t rows[48] = { 0 };
	uint32_t no_tag = (UINT32_C(15) << 28) |
		(UINT32_C(4096) << 15);
	uint32_t default_tag = (UINT32_C(14) << 28) |
		(UINT32_C(4096) << 15);
	uint32_t no_add_outer = UINT32_C(15) << 16;
	uint32_t no_add_inner = UINT32_C(15) << 16;

	/* G.988 class 171 autonomously starts with transparent fallbacks for
	 * untagged, single-tagged and double-tagged frames. */
	put_be32(rows, no_tag);
	put_be32(rows + 4, no_tag);
	put_be32(rows + 8, no_add_outer);
	put_be32(rows + 12, no_add_inner);
	put_be32(rows + 16, no_tag);
	put_be32(rows + 20, default_tag);
	put_be32(rows + 24, no_add_outer);
	put_be32(rows + 28, no_add_inner);
	put_be32(rows + 32, default_tag);
	put_be32(rows + 36, default_tag);
	put_be32(rows + 40, no_add_outer);
	put_be32(rows + 44, no_add_inner);
	return omci_mib_set_table(mib, schema, entity_id, 6, rows,
		sizeof(rows));
}

static uint16_t omci_schema_mask(const struct omci_me_schema *schema)
{
	uint16_t mask = 0;
	size_t index;

	for (index = 0; index < schema->attribute_count; index++)
		mask |= OMCI_MASK(schema->attributes[index].index);
	return mask;
}

static struct omci_mib_instance *omci_mib_allocate(struct omci_mib *mib)
{
	size_t index;

	for (index = 0; index < OMCI_MIB_MAX_INSTANCES; index++)
		if (!mib->instance[index].used)
			return &mib->instance[index];
	return NULL;
}

struct omci_mib_instance *omci_mib_find(struct omci_mib *mib,
	uint16_t class_id, uint16_t entity_id)
{
	size_t index;

	for (index = 0; index < OMCI_MIB_MAX_INSTANCES; index++)
		if (mib->instance[index].used &&
		    mib->instance[index].class_id == class_id &&
		    mib->instance[index].entity_id == entity_id)
			return &mib->instance[index];
	return NULL;
}

const struct omci_mib_instance *omci_mib_find_const(const struct omci_mib *mib,
	uint16_t class_id, uint16_t entity_id)
{
	size_t index;

	if (!mib)
		return NULL;
	for (index = 0; index < OMCI_MIB_MAX_INSTANCES; index++)
		if (mib->instance[index].used &&
		    mib->instance[index].class_id == class_id &&
		    mib->instance[index].entity_id == entity_id)
			return &mib->instance[index];
	return NULL;
}

static int omci_mib_write_vector(struct omci_mib_instance *instance,
	const struct omci_me_schema *schema, uint16_t mask,
	const uint8_t *values, size_t values_length)
{
	size_t consumed = 0;
	uint8_t attribute_index;

	for (attribute_index = 1; attribute_index <= OMCI_MAX_ATTRIBUTES;
	     attribute_index++) {
		const struct omci_attribute_schema *attribute;
		size_t offset;

		if (!(mask & OMCI_MASK(attribute_index)))
			continue;
		attribute = omci_schema_attribute(schema, attribute_index);
		if (!attribute ||
		    attribute->table ||
		    omci_schema_attribute_offset(schema, attribute_index, &offset))
			return -EINVAL;
		if (consumed > values_length ||
		    attribute->length > values_length - consumed)
			return -EMSGSIZE;
		memcpy(instance->data + offset, values + consumed,
		       attribute->length);
		consumed += attribute->length;
	}
	if (consumed != values_length)
		return -EMSGSIZE;
	instance->present_mask |= mask;
	return 0;
}

static int omci_mib_seed_extended_vlan_scalars(
	struct omci_mib_instance *instance, const struct omci_me_schema *schema)
{
	uint8_t value[2];
	int ret;

	/*
	 * Class 171 attributes 2..5 are not Set-by-create.  Expose a coherent
	 * freshly-created ME before the OLT performs its first Set/Get:
	 * stock advertises 32 rules; G.988 defaults both special TPIDs to
	 * 0x88a8 and downstream mode to inverse.
	 */
	put_be16(value, OMCI_MIB_MAX_TABLE_ROWS);
	ret = omci_mib_write_vector(instance, schema, OMCI_MASK(2),
		value, sizeof(value));
	put_be16(value, 0x88a8);
	if (!ret && !(instance->present_mask & OMCI_MASK(3)))
		ret = omci_mib_write_vector(instance, schema, OMCI_MASK(3),
			value, sizeof(value));
	if (!ret && !(instance->present_mask & OMCI_MASK(4)))
		ret = omci_mib_write_vector(instance, schema, OMCI_MASK(4),
			value, sizeof(value));
	value[0] = 0;
	if (!ret && !(instance->present_mask & OMCI_MASK(5)))
		ret = omci_mib_write_vector(instance, schema, OMCI_MASK(5),
			value, 1);
	return ret;
}

/*
 * G.988 gives the DSCP-to-P-bit vector of class 130 (attribute 11) and class
 * 171 (attribute 8) an all-zero default.  Neither is set-by-create, so a
 * freshly created ME would otherwise have no value at all: Get would report an
 * attribute failure and the compiler could not resolve a DSCP-derived P-bit.
 * Publish the standard default so both stay readable and deterministic.
 */
static int omci_mib_seed_dscp_default(struct omci_mib_instance *instance,
	const struct omci_me_schema *schema, uint8_t attribute_index)
{
	const struct omci_attribute_schema *attribute =
		omci_schema_attribute(schema, attribute_index);
	uint8_t zero[24] = { 0 };

	if (!attribute || attribute->table || attribute->length != sizeof(zero))
		return -EINVAL;
	if (instance->present_mask & OMCI_MASK(attribute_index))
		return 0;
	return omci_mib_write_vector(instance, schema,
		OMCI_MASK(attribute_index), zero, sizeof(zero));
}

int omci_mib_create(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint16_t mask, const uint8_t *values, size_t values_length,
	bool baseline)
{
	struct omci_mib_instance *instance;
	size_t data_length;
	int ret;

	if (!mib || !schema || (!values && values_length))
		return -EINVAL;
	if (omci_mib_find(mib, schema->class_id, entity_id))
		return -EEXIST;
	data_length = omci_schema_data_length(schema);
	if (data_length > OMCI_MIB_MAX_DATA)
		return -E2BIG;
	instance = omci_mib_allocate(mib);
	if (!instance)
		return -ENOSPC;
	memset(instance, 0, sizeof(*instance));
	instance->used = true;
	instance->baseline = baseline;
	instance->class_id = schema->class_id;
	instance->entity_id = entity_id;
	instance->data_length = data_length;
	ret = omci_mib_write_vector(instance, schema, mask, values,
				    values_length);
	if (!ret && schema->class_id == 130)
		ret = omci_mib_seed_dscp_default(instance, schema, 11);
	if (!ret && schema->class_id == 171) {
		ret = omci_mib_seed_dscp_default(instance, schema, 8);
		if (!ret)
			ret = omci_mib_seed_extended_vlan_scalars(instance, schema);
		if (!ret)
			ret = omci_mib_seed_extended_vlan_defaults(mib, schema,
				entity_id);
	}
	if (ret)
		memset(instance, 0, sizeof(*instance));
	return ret;
}

int omci_mib_set(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint16_t mask, const uint8_t *values, size_t values_length)
{
	struct omci_mib_instance *instance;

	if (!mib || !schema || (!values && values_length))
		return -EINVAL;
	instance = omci_mib_find(mib, schema->class_id, entity_id);
	if (!instance)
		return -ENOENT;
	return omci_mib_write_vector(instance, schema, mask, values,
				     values_length);
}

static bool omci_ext_vlan_delete_row(const uint8_t *row, size_t row_size)
{
	static const uint8_t deleted[8] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	};

	return row_size == 16 && !memcmp(row + 8, deleted, sizeof(deleted));
}

static struct omci_mib_table *omci_mib_table_find(
	struct omci_mib_instance *instance, uint8_t attribute_index)
{
	size_t index;

	for (index = 0; index < instance->table_count; index++)
		if (instance->table[index].attribute == attribute_index)
			return &instance->table[index];
	return NULL;
}

static const struct omci_mib_table *omci_mib_table_find_const(
	const struct omci_mib_instance *instance, uint8_t attribute_index)
{
	size_t index;

	for (index = 0; index < instance->table_count; index++)
		if (instance->table[index].attribute == attribute_index)
			return &instance->table[index];
	return NULL;
}

static struct omci_mib_table *omci_mib_table_allocate(
	struct omci_mib_instance *instance, uint8_t attribute_index,
	uint8_t row_size)
{
	struct omci_mib_table *table;

	if (instance->table_count >= OMCI_MIB_MAX_TABLES)
		return NULL;
	table = &instance->table[instance->table_count++];
	memset(table, 0, sizeof(*table));
	table->attribute = attribute_index;
	table->row_size = row_size;
	table->offset = instance->table_data_length;
	return table;
}

static void omci_mib_table_remove(struct omci_mib_instance *instance,
	struct omci_mib_table *table, size_t row_offset)
{
	size_t absolute = table->offset + row_offset;
	size_t index;

	memmove(instance->table_data + absolute,
		instance->table_data + absolute + table->row_size,
		instance->table_data_length - absolute - table->row_size);
	instance->table_data_length -= table->row_size;
	table->length -= table->row_size;
	for (index = 0; index < instance->table_count; index++)
		if (&instance->table[index] != table &&
		    instance->table[index].offset > absolute)
			instance->table[index].offset -= table->row_size;
}

static int omci_mib_table_insert(struct omci_mib_instance *instance,
	struct omci_mib_table *table, size_t row_offset, const uint8_t *row)
{
	size_t absolute = table->offset + row_offset;
	size_t index;

	if (table->length / table->row_size >= OMCI_MIB_MAX_TABLE_ROWS ||
	    instance->table_data_length > OMCI_MIB_MAX_TABLE_DATA ||
	    table->row_size > OMCI_MIB_MAX_TABLE_DATA -
		instance->table_data_length)
		return -ENOSPC;
	memmove(instance->table_data + absolute + table->row_size,
		instance->table_data + absolute,
		instance->table_data_length - absolute);
	for (index = 0; index < instance->table_count; index++)
		if (&instance->table[index] != table &&
		    instance->table[index].offset >= absolute)
			instance->table[index].offset += table->row_size;
	memcpy(instance->table_data + absolute, row, table->row_size);
	instance->table_data_length += table->row_size;
	table->length += table->row_size;
	return 0;
}

static void omci_mib_table_clear(struct omci_mib_instance *instance,
	struct omci_mib_table *table)
{
	while (table->length)
		omci_mib_table_remove(instance, table, 0);
}

static int omci_mib_table_row_compare(uint8_t semantics,
	const uint8_t *left, const uint8_t *right)
{
	uint16_t left_key, right_key;

	switch (semantics) {
	case OMCI_TABLE_EXTENDED_VLAN:
		return memcmp(left, right, 8);
	case OMCI_TABLE_MULTICAST_ADDRESS:
		return memcmp(left, right, 4);
	case OMCI_TABLE_MULTICAST_ACL:
		left_key = get_be16(left);
		right_key = get_be16(right);
		if ((left_key & 0x03ff) != (right_key & 0x03ff))
			return (left_key & 0x03ff) < (right_key & 0x03ff) ? -1 : 1;
		left_key = (left_key >> 11) & 7;
		right_key = (right_key >> 11) & 7;
		return left_key == right_key ? 0 : left_key < right_key ? -1 : 1;
	case OMCI_TABLE_MULTICAST_PACKAGE:
		left_key = get_be16(left) & 0x03ff;
		right_key = get_be16(right) & 0x03ff;
		return left_key == right_key ? 0 : left_key < right_key ? -1 : 1;
	default:
		return 0;
	}
}

static void omci_mib_table_sort(struct omci_mib_instance *instance,
	struct omci_mib_table *table, uint8_t semantics)
{
	uint8_t temporary[OMCI_MIB_MAX_TABLE_ROW_SIZE];
	size_t row;

	if (table->row_size > sizeof(temporary))
		return;
	for (row = table->row_size; row < table->length;
	     row += table->row_size) {
		size_t current = row;

		memcpy(temporary, instance->table_data + table->offset + row,
			table->row_size);
		while (current && omci_mib_table_row_compare(semantics,
		    temporary, instance->table_data + table->offset + current -
			table->row_size) < 0) {
			memmove(instance->table_data + table->offset + current,
				instance->table_data + table->offset + current -
				table->row_size, table->row_size);
			current -= table->row_size;
		}
		memcpy(instance->table_data + table->offset + current, temporary,
			table->row_size);
	}
}

static bool omci_mib_table_key_equal(uint8_t semantics,
	const uint8_t *stored, const uint8_t *row)
{
	uint16_t stored_key, row_key;

	switch (semantics) {
	case OMCI_TABLE_EXTENDED_VLAN:
		return !memcmp(stored, row, 8);
	case OMCI_TABLE_MULTICAST_ADDRESS:
		return !memcmp(stored, row, 4);
	case OMCI_TABLE_MULTICAST_ACL:
		stored_key = get_be16(stored);
		row_key = get_be16(row);
		return (stored_key & 0x3bff) == (row_key & 0x3bff);
	case OMCI_TABLE_MULTICAST_PACKAGE:
		return (get_be16(stored) & 0x03ff) ==
			(get_be16(row) & 0x03ff);
	default:
		return false;
	}
}

static int omci_mib_table_find_row(const struct omci_mib_instance *instance,
	const struct omci_mib_table *table, uint8_t semantics,
	const uint8_t *row, size_t *offset)
{
	size_t current;

	for (current = 0; current < table->length;
	     current += table->row_size)
		if (omci_mib_table_key_equal(semantics,
		    instance->table_data + table->offset + current, row)) {
			*offset = current;
			return 0;
		}
	return -ENOENT;
}

static int omci_mib_apply_table_row(struct omci_mib_instance *instance,
	struct omci_mib_table *table, uint8_t semantics, const uint8_t *row)
{
	uint8_t normalized[OMCI_MIB_MAX_TABLE_ROW_SIZE];
	size_t current = 0;
	bool found;

	if (table->row_size > sizeof(normalized))
		return -E2BIG;
	memcpy(normalized, row, table->row_size);
	found = !omci_mib_table_find_row(instance, table, semantics, row,
		&current);
	switch (semantics) {
	case OMCI_TABLE_EXTENDED_VLAN:
		if (omci_ext_vlan_delete_row(row, table->row_size)) {
			if (found)
				omci_mib_table_remove(instance, table, current);
			return 0;
		}
		break;
	case OMCI_TABLE_MULTICAST_ADDRESS: {
		static const uint8_t zero[OMCI_MIB_MAX_TABLE_ROW_SIZE] = { 0 };

		if (!memcmp(row + 4, zero, table->row_size - 4)) {
			if (!found)
				return -ENOENT;
			omci_mib_table_remove(instance, table, current);
			return 0;
		}
		break;
	}
	case OMCI_TABLE_MULTICAST_ACL: {
		uint16_t control = get_be16(row);
		uint8_t operation = control >> 14;
		uint8_t part = (control >> 11) & 7;
		uint16_t row_id = control & 0x03ff;

		if (!operation || part > 2)
			return -EINVAL;
		if (operation == 3) {
			omci_mib_table_clear(instance, table);
			return 0;
		}
		if (operation == 2) {
			for (current = 0; current < table->length; ) {
				const uint8_t *stored = instance->table_data +
					table->offset + current;

				if ((get_be16(stored) & 0x03ff) == row_id)
					omci_mib_table_remove(instance, table, current);
				else
					current += table->row_size;
			}
			return 0;
		}
		put_be16(normalized, ((uint16_t)part << 11) | row_id);
		break;
	}
	case OMCI_TABLE_MULTICAST_PACKAGE: {
		uint16_t control = get_be16(row);
		uint8_t operation = control >> 14;
		uint16_t row_id = control & 0x03ff;

		if (!operation)
			return -EINVAL;
		if (operation == 3) {
			omci_mib_table_clear(instance, table);
			return 0;
		}
		if (operation == 2) {
			if (!found)
				return -ENOENT;
			omci_mib_table_remove(instance, table, current);
			return 0;
		}
		put_be16(normalized, row_id);
		break;
	}
	default:
		return -EACCES;
	}
	if (found) {
		memcpy(instance->table_data + table->offset + current, normalized,
			table->row_size);
		return 0;
	}
	return omci_mib_table_insert(instance, table, table->length,
		normalized);
}

int omci_mib_set_table(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint8_t attribute_index, const uint8_t *rows, size_t rows_length)
{
	const struct omci_attribute_schema *attribute;
	struct omci_mib_instance *instance;
	struct omci_mib_table *table;
	size_t offset;

	if (!mib || !schema || !rows || !rows_length)
		return -EINVAL;
	attribute = omci_schema_attribute(schema, attribute_index);
	instance = omci_mib_find(mib, schema->class_id, entity_id);
	if (!attribute || !attribute->table || attribute->length < 8 ||
	    attribute->table_semantics == OMCI_TABLE_RUNTIME ||
	    !instance)
		return !instance ? -ENOENT : -EINVAL;
	if (rows_length % attribute->length)
		return -EMSGSIZE;
	table = omci_mib_table_find(instance, attribute_index);
	if (!table)
		table = omci_mib_table_allocate(instance, attribute_index,
			attribute->length);
	if (!table)
		return -ENOSPC;
	if (table->row_size != attribute->length)
		return -EINVAL;
	for (offset = 0; offset < rows_length; offset += attribute->length) {
		int ret = omci_mib_apply_table_row(instance, table,
			attribute->table_semantics, rows + offset);

		if (ret)
			return ret;
	}
	instance->present_mask |= OMCI_MASK(attribute_index);
	omci_mib_table_sort(instance, table, attribute->table_semantics);
	return 0;
}

int omci_mib_table(const struct omci_mib_instance *instance,
	uint8_t attribute_index, const uint8_t **rows, size_t *rows_length)
{
	const struct omci_mib_table *table;

	if (!instance || !rows || !rows_length)
		return -EINVAL;
	table = omci_mib_table_find_const(instance, attribute_index);
	if (!table)
		return -ENOENT;
	*rows = instance->table_data + table->offset;
	*rows_length = table->length;
	return 0;
}

int omci_mib_replace_runtime_table(struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint8_t attribute_index, const uint8_t *rows, size_t rows_length)
{
	const struct omci_attribute_schema *attribute;
	struct omci_mib_instance *instance;
	struct omci_mib_table *table;
	size_t offset;
	int ret;

	if (!mib || !schema || (!rows && rows_length))
		return -EINVAL;
	attribute = omci_schema_attribute(schema, attribute_index);
	instance = omci_mib_find(mib, schema->class_id, entity_id);
	if (!instance)
		return -ENOENT;
	if (!attribute || !attribute->table ||
	    attribute->table_semantics != OMCI_TABLE_RUNTIME ||
	    rows_length % attribute->length ||
	    rows_length / attribute->length > OMCI_MIB_MAX_TABLE_ROWS)
		return -EINVAL;
	table = omci_mib_table_find(instance, attribute_index);
	if (!table)
		table = omci_mib_table_allocate(instance, attribute_index,
			attribute->length);
	if (!table)
		return -ENOSPC;
	omci_mib_table_clear(instance, table);
	for (offset = 0; offset < rows_length; offset += attribute->length) {
		ret = omci_mib_table_insert(instance, table, table->length,
			rows + offset);
		if (ret)
			return ret;
	}
	instance->present_mask |= OMCI_MASK(attribute_index);
	return 0;
}

int omci_mib_delete(struct omci_mib *mib,
	uint16_t class_id, uint16_t entity_id)
{
	struct omci_mib_instance *instance;

	if (!mib)
		return -EINVAL;
	instance = omci_mib_find(mib, class_id, entity_id);
	if (!instance)
		return -ENOENT;
	if (instance->baseline)
		return -EPERM;
	memset(instance, 0, sizeof(*instance));
	return 0;
}

int omci_mib_read(const struct omci_mib *mib,
	const struct omci_me_schema *schema, uint16_t entity_id,
	uint16_t mask, uint8_t *values, size_t capacity, size_t *length)
{
	const struct omci_mib_instance *instance;
	size_t produced = 0;
	uint8_t attribute_index;

	if (!mib || !schema || !values || !length)
		return -EINVAL;
	instance = omci_mib_find_const(mib, schema->class_id, entity_id);
	if (!instance)
		return -ENOENT;
	if (mask & ~instance->present_mask)
		return -ENODATA;
	for (attribute_index = 1; attribute_index <= OMCI_MAX_ATTRIBUTES;
	     attribute_index++) {
		const struct omci_attribute_schema *attribute;
		size_t offset;

		if (!(mask & OMCI_MASK(attribute_index)))
			continue;
		attribute = omci_schema_attribute(schema, attribute_index);
		if (!attribute ||
		    attribute->table ||
		    omci_schema_attribute_offset(schema, attribute_index, &offset))
			return -EINVAL;
		if (produced > capacity || attribute->length > capacity - produced)
			return -EMSGSIZE;
		memcpy(values + produced, instance->data + offset,
		       attribute->length);
		produced += attribute->length;
	}
	*length = produced;
	return 0;
}

static int omci_mib_create_initial(struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id)
{
	const struct omci_me_schema *schema = omci_schema_find(class_id);
	uint8_t zero[OMCI_MIB_MAX_DATA] = { 0 };
	size_t length;

	if (!schema)
		return -ENOENT;
	length = omci_schema_data_length(schema);
	if (length > sizeof(zero))
		return -E2BIG;
	return omci_mib_create(mib, schema, entity_id,
		omci_schema_mask(schema), zero, length, true);
}

static int omci_mib_set_initial(struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t attribute_index, const void *value,
	size_t length)
{
	const struct omci_me_schema *schema = omci_schema_find(class_id);
	const struct omci_attribute_schema *attribute;
	struct omci_mib_instance *instance;
	size_t offset;

	if (!schema || !value)
		return -EINVAL;
	attribute = omci_schema_attribute(schema, attribute_index);
	instance = omci_mib_find(mib, class_id, entity_id);
	if (!attribute || !instance || attribute->length != length ||
	    omci_schema_attribute_offset(schema, attribute_index, &offset))
		return -EINVAL;
	memcpy(instance->data + offset, value, length);
	return 0;
}

int omci_mib_set_runtime(struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint8_t attribute_index, const void *value,
	size_t length)
{
	return omci_mib_set_initial(mib, class_id, entity_id,
		attribute_index, value, length);
}

static int omci_mib_seed_capabilities(struct omci_mib *mib,
	const struct omci_inventory *inventory)
{
	uint8_t value[4];
	int ret;

#define SET(class_id, entity_id, attribute, pointer, size) do { \
	ret = omci_mib_set_initial(mib, class_id, entity_id, attribute, \
		pointer, size); \
	if (ret) \
		return ret; \
} while (0)

	SET(256, 0, 1, inventory->serial, 4);
	SET(256, 0, 2, inventory->version, sizeof(inventory->version));
	SET(256, 0, 3, inventory->serial, sizeof(inventory->serial));
	SET(256, 0, 4, &inventory->tm_option, 1);
	SET(256, 0, 9, &inventory->survival_time, 1);
	put_be16(value, inventory->extended_tc_layer);
	SET(256, 0, 13, value, 2);

	SET(257, 0, 1, inventory->equipment_id,
		sizeof(inventory->equipment_id));
	SET(257, 0, 2, &inventory->omcc_version, 1);
	put_be16(value, inventory->vendor_product_code);
	SET(257, 0, 3, value, 2);
	SET(257, 0, 4, &inventory->security_capability, 1);
	/* Stock publishes SecurityCap together with a writable security mode.
	 * Seed the mode that the PLOAM key exchange actually implements so a
	 * Get before the first Set is not an attribute failure. */
	SET(257, 0, 5, &inventory->security_mode, 1);
	put_be16(value, inventory->total_priority_queues);
	SET(257, 0, 6, value, 2);
	SET(257, 0, 7, &inventory->total_schedulers, 1);
	/* initOnu2GStruct writes one to the deprecated byte.  Preserve the
	 * observed stock fingerprint even though it has no runtime meaning. */
	value[0] = 1;
	SET(257, 0, 8, value, 1);
	put_be16(value, inventory->total_gem_ports);
	SET(257, 0, 9, value, 2);
	put_be16(value, inventory->connectivity_capability);
	SET(257, 0, 11, value, 2);
	put_be16(value, inventory->qos_flexibility);
	SET(257, 0, 13, value, 2);
	/* Stock leaves the writable PQ scale factor zero.  service_plan.c
	 * interprets both zero and one as the only supported effective scale 1. */
	put_be16(value, 0);
	SET(257, 0, 14, value, 2);

	SET(263, 0x8001, 1, &inventory->sr_indication, 1);
	put_be16(value, inventory->total_tconts);
	SET(263, 0x8001, 2, value, 2);
	put_be16(value, inventory->gem_block_length);
	SET(263, 0x8001, 3, value, 2);
	SET(263, 0x8001, 4, &inventory->piggyback_dba, 1);
	SET(263, 0x8001, 6, &inventory->sf_threshold, 1);
	SET(263, 0x8001, 7, &inventory->sd_threshold, 1);
	/* Exact initAniGStruct defaults.  Threshold programming is intentionally
	 * not exposed until it has a transactional EN7571 backend. */
	value[0] = 0xff;
	SET(263, 0x8001, 11, value, 1);
	SET(263, 0x8001, 12, value, 1);
	put_be16(value, inventory->onu_response_time);
	SET(263, 0x8001, 13, value, 2);
	value[0] = 0x81;
	SET(263, 0x8001, 15, value, 1);
	SET(263, 0x8001, 16, value, 1);

	SET(7, 0, 1, inventory->software_image_version,
		sizeof(inventory->software_image_version));
	SET(7, 1, 1, inventory->software_image_version,
		sizeof(inventory->software_image_version));
	value[0] = 1;
	SET(7, 0, 2, value, 1);
	SET(7, 0, 3, value, 1);
	SET(7, 0, 4, value, 1);
	value[0] = 0;
	SET(7, 1, 2, value, 1);
	SET(7, 1, 3, value, 1);
	SET(7, 1, 4, value, 1);
#undef SET
	return 0;
}

static int omci_mib_seed_ctc_loid(struct omci_mib *mib,
	const struct omci_inventory *inventory)
{
	uint8_t status = 0;
	int ret;

	if (!inventory->ctc_loid_enabled)
		return 0;
	ret = omci_mib_create_initial(mib, 0xfffa, 0);
	if (!ret)
		ret = omci_mib_set_initial(mib, 0xfffa, 0, 1,
			inventory->ctc_operator_id,
			sizeof(inventory->ctc_operator_id));
	if (!ret)
		ret = omci_mib_set_initial(mib, 0xfffa, 0, 2,
			inventory->ctc_loid, sizeof(inventory->ctc_loid));
	if (!ret)
		ret = omci_mib_set_initial(mib, 0xfffa, 0, 3,
			inventory->ctc_password,
			sizeof(inventory->ctc_password));
	if (!ret)
		ret = omci_mib_set_initial(mib, 0xfffa, 0, 4,
			&status, sizeof(status));
	return ret;
}

static int omci_mib_seed_olt_g(struct omci_mib *mib)
{
	uint8_t vendor_id[4] = { 0 };
	uint8_t equipment_id[20] = { 0 };
	uint8_t version[14] = { 0 };
	uint8_t time_of_day[14] = { 0 };
	int ret;

	/* initOltGStruct() zeroes the complete stock instance.  The OLT fills
	 * these fields later; no value is borrowed from ONU identity. */
	ret = omci_mib_set_initial(mib, 131, 0, 1,
		vendor_id, sizeof(vendor_id));
	if (!ret)
		ret = omci_mib_set_initial(mib, 131, 0, 2,
			equipment_id, sizeof(equipment_id));
	if (!ret)
		ret = omci_mib_set_initial(mib, 131, 0, 3,
			version, sizeof(version));
	if (!ret)
		ret = omci_mib_set_initial(mib, 131, 0, 4,
			time_of_day, sizeof(time_of_day));
	return ret;
}

static int omci_mib_seed_equipment_unit(struct omci_mib *mib,
	const struct omci_inventory *inventory, uint16_t entity_id,
	uint8_t unit_type, uint8_t port_count)
{
	uint8_t zero = 0;
	uint8_t zero4[4] = { 0 };
	uint8_t total_tconts;
	uint8_t total_queues;
	uint8_t total_schedulers;
	int ret;

	/* initCardholderStruct(): actual/expected type, expected port count and
	 * two copies of the ONU equipment ID; all remaining fields start at 0. */
	ret = omci_mib_set_initial(mib, 5, entity_id, 1,
		&unit_type, sizeof(unit_type));
	if (!ret)
		ret = omci_mib_set_initial(mib, 5, entity_id, 2,
			&unit_type, sizeof(unit_type));
	if (!ret)
		ret = omci_mib_set_initial(mib, 5, entity_id, 3,
			&port_count, sizeof(port_count));
	if (!ret)
		ret = omci_mib_set_initial(mib, 5, entity_id, 4,
			inventory->equipment_id, sizeof(inventory->equipment_id));
	if (!ret)
		ret = omci_mib_set_initial(mib, 5, entity_id, 5,
			inventory->equipment_id, sizeof(inventory->equipment_id));
	if (ret)
		return ret;

	/* initCircuitPackStruct(): the stock Vendor ID field is zero, while the
	 * serial, version and equipment ID come from the ONU capability record. */
	ret = omci_mib_set_initial(mib, 6, entity_id, 1,
		&unit_type, sizeof(unit_type));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 2,
			&port_count, sizeof(port_count));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 3,
			inventory->serial, sizeof(inventory->serial));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 4,
			inventory->version, sizeof(inventory->version));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 5,
			zero4, sizeof(zero4));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 6,
			&zero, sizeof(zero));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 9,
			inventory->equipment_id, sizeof(inventory->equipment_id));
	if (ret || entity_id != UINT16_C(0x0180))
		return ret;

	/* Only the PON circuit pack receives the three resource totals.  The
	 * stock structure stores them as octets; all exact GW040-NS values fit. */
	if (inventory->total_tconts > UINT8_MAX ||
	    inventory->total_priority_queues > UINT8_MAX)
		return -ERANGE;
	total_tconts = inventory->total_tconts;
	total_queues = inventory->total_priority_queues;
	total_schedulers = inventory->total_schedulers;
	ret = omci_mib_set_initial(mib, 6, entity_id, 11,
		&total_tconts, sizeof(total_tconts));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 12,
			&total_queues, sizeof(total_queues));
	if (!ret)
		ret = omci_mib_set_initial(mib, 6, entity_id, 13,
			&total_schedulers, sizeof(total_schedulers));
	return ret;
}

static int omci_mib_seed_equipment(struct omci_mib *mib,
	const struct omci_inventory *inventory)
{
	int ret;

	/* getUnitTypeAndPortNumByInstId() on this exact PortList: GPON 0xf8,
	 * four-port GE 0x2f and VEIP 0x30. */
	ret = omci_mib_seed_equipment_unit(mib, inventory, 0x0180, 0xf8, 1);
	if (!ret)
		ret = omci_mib_seed_equipment_unit(mib, inventory, 0x0101, 0x2f,
			inventory->ethernet_ports);
	if (!ret)
		ret = omci_mib_seed_equipment_unit(mib, inventory, 0x010a, 0x30, 1);
	return ret;
}

static int omci_mib_seed_ethernet_unis(struct omci_mib *mib,
	const struct omci_inventory *inventory)
{
	uint8_t type = inventory->ethernet_expected_type;
	uint8_t down = 1;
	uint8_t admin_enabled = 0;
	uint8_t management_capability = 0;
	uint8_t zero16[2] = { 0 };
	uint8_t frame_size[2];
	uint8_t port;
	int ret;

	put_be16(frame_size, inventory->ethernet_max_frame_size);
	for (port = 1; port <= inventory->ethernet_ports; port++) {
		uint16_t entity_id = UINT16_C(0x0100) | port;

		ret = omci_mib_create_initial(mib, 11, entity_id);
		if (!ret)
			ret = omci_mib_set_initial(mib, 11, entity_id, 1,
				&type, sizeof(type));
		if (!ret)
			ret = omci_mib_set_initial(mib, 11, entity_id, 2,
				&type, sizeof(type));
		if (!ret)
			ret = omci_mib_set_initial(mib, 11, entity_id, 5,
				&admin_enabled, sizeof(admin_enabled));
		if (!ret)
			ret = omci_mib_set_initial(mib, 11, entity_id, 6,
				&down, sizeof(down));
		if (!ret)
			ret = omci_mib_set_initial(mib, 11, entity_id, 8,
				frame_size, sizeof(frame_size));
		/* initUniGStruct() creates the matching class-264 instance.  Stock
		 * advertises management capability 2, but this port truthfully reports
		 * OMCI-only (0) until attributes 4/5 have native backends.  Attribute 2
		 * is nevertheless consumed as a real endpoint lock. */
		if (!ret)
			ret = omci_mib_create_initial(mib, 264, entity_id);
		if (!ret)
			ret = omci_mib_set_initial(mib, 264, entity_id, 1,
				zero16, sizeof(zero16));
		if (!ret)
			ret = omci_mib_set_initial(mib, 264, entity_id, 2,
				&admin_enabled, sizeof(admin_enabled));
		if (!ret)
			ret = omci_mib_set_initial(mib, 264, entity_id, 3,
				&management_capability,
				sizeof(management_capability));
		if (!ret)
			ret = omci_mib_set_initial(mib, 264, entity_id, 4,
				zero16, sizeof(zero16));
		if (!ret)
			ret = omci_mib_set_initial(mib, 264, entity_id, 5,
				zero16, sizeof(zero16));
		if (ret)
			return ret;
	}
	ret = omci_mib_set_initial(mib, 329, 0x0a01, 2,
		&down, sizeof(down));
	if (!ret) {
		uint8_t iana_port[2] = { 0xff, 0xff };

		/* initVeipStruct advertises the unassigned IANA port value. */
		ret = omci_mib_set_initial(mib, 329, 0x0a01, 5,
			iana_port, sizeof(iana_port));
	}
	return ret;
}

static int omci_mib_seed_priority_queue(struct omci_mib *mib,
	uint16_t entity_id, uint16_t related_port, uint16_t priority)
{
	uint8_t one = 1;
	uint8_t value[4];
	int ret;

	ret = omci_mib_create_initial(mib, 277, entity_id);
	if (ret)
		return ret;
	ret = omci_mib_set_initial(mib, 277, entity_id, 1, &one, 1);
	put_be16(value, 0xffff);
	if (!ret)
		ret = omci_mib_set_initial(mib, 277, entity_id, 2, value, 2);
	put_be16(value, 4);
	if (!ret)
		ret = omci_mib_set_initial(mib, 277, entity_id, 3, value, 2);
	put_be16(value, related_port);
	put_be16(value + 2, priority);
	if (!ret)
		ret = omci_mib_set_initial(mib, 277, entity_id, 6, value, 4);
	if (!ret)
		ret = omci_mib_set_initial(mib, 277, entity_id, 8, &one, 1);
	/* Stock initializes backpressure occurrence threshold to 0xffff while
	 * operation (attribute 9) remains disabled. */
	put_be16(value, 0xffff);
	if (!ret)
		ret = omci_mib_set_initial(mib, 277, entity_id, 11, value, 2);
	return ret;
}

static int omci_mib_seed_qos(struct omci_mib *mib,
	const struct omci_inventory *inventory)
{
	uint16_t tcont;
	uint16_t queue_count = inventory->total_priority_queues;
	uint16_t scheduler_count = inventory->total_schedulers;
	uint16_t index;
	uint8_t value[4];
	int ret;

	if (queue_count > inventory->total_tconts * 8U)
		queue_count = inventory->total_tconts * 8U;
	if (scheduler_count > inventory->total_tconts)
		scheduler_count = inventory->total_tconts;
	for (tcont = 0; tcont < inventory->total_tconts; tcont++) {
		uint16_t entity = 0x8000U + tcont;
		uint8_t one = 1;

		ret = omci_mib_create_initial(mib, 262, entity);
		if (ret)
			return ret;
		put_be16(value, 0x00ff);
		ret = omci_mib_set_initial(mib, 262, entity, 1, value, 2);
		if (!ret)
			ret = omci_mib_set_initial(mib, 262, entity, 2, &one, 1);
		if (!ret)
			ret = omci_mib_set_initial(mib, 262, entity, 3, &one, 1);
		if (ret)
			return ret;
	}
	for (index = 0; index < queue_count; index++) {
		uint16_t entity = 0x8000U + index;
		uint16_t tcont_entity = 0x8000U + index / 8U;

		ret = omci_mib_seed_priority_queue(mib, entity, tcont_entity,
			7U - index % 8U);
		if (ret)
			return ret;
	}
	/* getInstNum and initPriorityQueueStruct create eight ONU-owned
	 * downstream queues per physical Ethernet UNI, entities 0..31 on this
	 * four-port model.  Omitting them makes non-zero downstream PQ pointers
	 * in GEM Port Network CTP impossible to resolve; zero retains stock's
	 * implicit default-queue meaning. */
	for (index = 0; index < inventory->ethernet_ports * 8U; index++) {
		uint16_t uni = UINT16_C(0x0101) + index / 8U;

		ret = omci_mib_seed_priority_queue(mib, index, uni, index % 8U);
		if (ret)
			return ret;
	}
	for (index = 0; index < scheduler_count; index++) {
		uint16_t entity = 0x8000U + index;
		uint8_t one = 1;

		ret = omci_mib_create_initial(mib, 278, entity);
		if (ret)
			return ret;
		put_be16(value, entity);
		ret = omci_mib_set_initial(mib, 278, entity, 1, value, 2);
		if (!ret)
			ret = omci_mib_set_initial(mib, 278, entity, 3, &one, 1);
		if (ret)
			return ret;
	}
	return 0;
}

int omci_mib_initialize(struct omci_mib *mib,
	const struct omci_inventory *inventory)
{
	size_t index;
	int ret;

	if (!mib || !inventory || !inventory->total_tconts ||
	    !inventory->ethernet_ports || inventory->ethernet_ports > 4 ||
	    inventory->ethernet_max_frame_size < 1518)
		return -EINVAL;

	memset(mib, 0, sizeof(*mib));
	for (index = 0; index < sizeof(fixed_initial_instances) /
					 sizeof(fixed_initial_instances[0]); index++) {
		ret = omci_mib_create_initial(mib,
			fixed_initial_instances[index].class_id,
			fixed_initial_instances[index].entity_id);
		if (ret)
			return ret;
	}
	ret = omci_mib_seed_capabilities(mib, inventory);
	if (ret)
		return ret;
	ret = omci_mib_seed_equipment(mib, inventory);
	if (ret)
		return ret;
	ret = omci_mib_seed_olt_g(mib);
	if (ret)
		return ret;
	ret = omci_mib_seed_ethernet_unis(mib, inventory);
	if (ret)
		return ret;
	ret = omci_mib_seed_ctc_loid(mib, inventory);
	if (ret)
		return ret;
	ret = omci_mib_seed_qos(mib, inventory);
	if (ret)
		return ret;
	/* ONU data attribute 1 mirrors data-sync. */
	mib->generation = 1;
	mib->data_sync = 0;
	return 0;
}

int omci_mib_reset(struct omci_mib *mib,
	const struct omci_inventory *inventory)
{
	uint32_t generation = mib ? mib->generation + 1 : 1;
	int ret;

	if (!mib || !inventory)
		return -EINVAL;
	ret = omci_mib_initialize(mib, inventory);
	if (ret)
		return ret;
	mib->generation = generation;
	/* Stock omciMIBResetAction explicitly calls setOmciDataSyncSeq(0). */
	mib->data_sync = 0;
	return 0;
}

size_t omci_mib_count(const struct omci_mib *mib)
{
	size_t count = 0;
	size_t index;

	for (index = 0; index < OMCI_MIB_MAX_INSTANCES; index++)
		count += mib->instance[index].used;
	return count;
}

const struct omci_mib_instance *omci_mib_nth(const struct omci_mib *mib,
	size_t ordinal)
{
	size_t index;

	for (index = 0; index < OMCI_MIB_MAX_INSTANCES; index++) {
		if (!mib->instance[index].used)
			continue;
		if (!ordinal--)
			return &mib->instance[index];
	}
	return NULL;
}
