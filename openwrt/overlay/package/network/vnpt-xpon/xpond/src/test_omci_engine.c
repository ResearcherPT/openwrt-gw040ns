// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "omci_engine.h"

#define REQUEST_AR 0x40
#define REQUEST_AK 0x80

static void baseline_request(uint8_t *frame, uint8_t action,
	uint16_t class_id, uint16_t entity_id)
{
	memset(frame, 0, OMCI_BASELINE_WIRE_LENGTH);
	frame[0] = 0x80;
	frame[1] = 1;
	frame[2] = REQUEST_AK | REQUEST_AR | action;
	frame[3] = 0x0a;
	frame[4] = class_id >> 8;
	frame[5] = class_id;
	frame[6] = entity_id >> 8;
	frame[7] = entity_id;
	frame[OMCI_BASELINE_WIRE_LENGTH - 1] = 0x28;
}

static void process(struct omci_engine *engine, uint8_t *request,
	uint8_t *response)
{
	size_t response_length = 0;
	int ret = omci_engine_process(engine, request,
		OMCI_BASELINE_WIRE_LENGTH, response,
		OMCI_BASELINE_WIRE_LENGTH, &response_length);

	if (ret)
		fprintf(stderr, "process failed: action=%u class=%u ret=%d\n",
			request[2] & 0x1f,
			(unsigned int)request[4] << 8 | request[5], ret);
	assert(ret == 0);
	assert(response_length == OMCI_BASELINE_WIRE_LENGTH);
	assert(response[2] == ((request[2] & (uint8_t)~REQUEST_AR) | 0x20));
	assert(response[OMCI_BASELINE_WIRE_LENGTH - 4] == 0);
	assert(response[OMCI_BASELINE_WIRE_LENGTH - 3] == 0);
	assert(response[OMCI_BASELINE_WIRE_LENGTH - 2] == 0);
	assert(response[OMCI_BASELINE_WIRE_LENGTH - 1] == 0x28);
}

static size_t extended_request(uint8_t *frame, uint8_t action,
	uint16_t class_id, uint16_t entity_id, uint16_t payload_length)
{
	memset(frame, 0, 64);
	frame[0] = 0x80;
	frame[1] = 1;
	frame[2] = REQUEST_AK | REQUEST_AR | action;
	frame[3] = 0x0b;
	frame[4] = class_id >> 8;
	frame[5] = class_id;
	frame[6] = entity_id >> 8;
	frame[7] = entity_id;
	frame[8] = payload_length >> 8;
	frame[9] = payload_length;
	return 10 + payload_length;
}

static void process_extended(struct omci_engine *engine, uint8_t *request,
	size_t request_length, uint8_t *response, size_t expected_length)
{
	size_t response_length = 0;
	int ret = omci_engine_process(engine, request, request_length, response,
		64, &response_length);

	assert(ret == 0);
	assert(response_length == expected_length);
	assert(response[2] == ((request[2] & (uint8_t)~REQUEST_AR) | 0x20));
}

static void test_upload(struct omci_engine *engine)
{
	uint8_t request[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t response[OMCI_BASELINE_WIRE_LENGTH];
	uint16_t commands;

	baseline_request(request, OMCI_ACTION_MIB_UPLOAD, 2, 0);
	process(engine, request, response);
	commands = (uint16_t)response[8] << 8 | response[9];
	assert(commands > 0);

	baseline_request(request, OMCI_ACTION_MIB_UPLOAD_NEXT, 2, 0);
	request[8] = 0;
	request[9] = 0;
	process(engine, request, response);
	/* First reported instance is ONU-G, and there is no leading result byte. */
	assert(response[8] == 0x01);
	assert(response[9] == 0x00);
	assert(response[10] == 0x00);
	assert(response[11] == 0x00);
}

static void test_get_and_error_layout(struct omci_engine *engine)
{
	uint8_t request[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t response[OMCI_BASELINE_WIRE_LENGTH];

	baseline_request(request, OMCI_ACTION_GET, 2, 0);
	request[8] = 0x80;
	request[9] = 0x00;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(response[9] == 0x80 && response[10] == 0x00);

	baseline_request(request, OMCI_ACTION_SET, 2, 0);
	request[8] = 0x40; /* Undefined attribute 2. */
	request[9] = 0x00;
	request[10] = 0;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_ATTRIBUTE_FAILURE);
	assert(response[9] == 0x40 && response[10] == 0x00);
	assert(response[11] == 0 && response[12] == 0);
}

struct provider_probe {
	unsigned int calls;
	int result;
};

static int provider_apply(void *private_data, const struct omci_mib *committed,
	const struct omci_mib *candidate, uint32_t generation)
{
	struct provider_probe *probe = private_data;

	(void)committed;
	(void)candidate;
	(void)generation;
	probe->calls++;
	return probe->result;
}

static void test_set_table_cow(void)
{
	const struct omci_provider_ops ops = { .apply = provider_apply };
	const struct omci_mib_instance *instance;
	const uint8_t *table;
	size_t table_length;
	uint8_t committed_table[OMCI_MIB_MAX_TABLE_DATA];
	uint8_t request[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t response[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t extended[64], extended_response[64];
	struct provider_probe probe = { 0 };
	struct omci_engine *engine = omci_engine_create(&ops, &probe, NULL);
	size_t request_length;

	assert(engine != NULL);
	baseline_request(request, OMCI_ACTION_CREATE, 171, 0x0700);
	request[8] = 0x82;
	request[9] = 0x00;
	request[10] = 2;		/* PPTP Ethernet UNI association */
	request[11] = 0x01;
	request[12] = 0x01;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	baseline_request(request, OMCI_ACTION_GET, 171, 0x0700);
	request[8] = 0x40;		/* autonomous table capacity */
	request[9] = 0x00;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(response[9] == 0x40 && response[10] == 0x00);
	assert(response[11] == 0 && response[12] == OMCI_MIB_MAX_TABLE_ROWS);
	baseline_request(request, OMCI_ACTION_GET, 171, 0x0700);
	request[8] = 0x38;		/* autonomous TPIDs + downstream mode */
	request[9] = 0x00;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(response[11] == 0x88 && response[12] == 0xa8);
	assert(response[13] == 0x88 && response[14] == 0xa8);
	assert(response[15] == 0);
	baseline_request(request, OMCI_ACTION_SET, 171, 0x0700);
	request[8] = 0x38;
	request[9] = 0x00;
	request[10] = 0x88;
	request[11] = 0xa8;
	request[12] = 0x81;
	request[13] = 0x00;
	request[14] = 0;		/* downstream inverse */
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);

	request_length = extended_request(extended, OMCI_ACTION_SET_TABLE,
		171, 0x0700, 18);
	extended[10] = 0x04;
	extended[11] = 0x00;
	/* Default untagged key and transparent treatment. */
	extended[12] = 0xf8;
	extended[13] = 0x00;
	extended[14] = 0x00;
	extended[15] = 0x00;
	extended[16] = 0xf8;
	memset(extended + 17, 0, 11);
	process_extended(engine, extended, request_length, extended_response,
		11);
	assert(extended_response[10] == OMCI_RESULT_SUCCESS);
	instance = omci_mib_find_const(omci_engine_committed_mib(engine),
		171, 0x0700);
	assert(instance != NULL);
	assert(omci_mib_table(instance, 6, &table, &table_length) == 0);
	assert(table_length == 48);
	memcpy(committed_table, table, table_length);
	baseline_request(request, OMCI_ACTION_GET, 171, 0x0700);
	request[8] = 0x04;
	request[9] = 0x00;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(response[9] == 0x04 && response[10] == 0x00);
	assert(response[11] == 0 && response[12] == 0);
	assert(response[13] == 0 && response[14] == 48);
	baseline_request(request, OMCI_ACTION_GET_NEXT, 171, 0x0700);
	request[8] = 0x04;
	request[9] = 0x00;
	request[10] = 0;
	request[11] = 0;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(response[9] == 0x04 && response[10] == 0x00);
	assert(!memcmp(response + 11, table, 29));

	/* Provider failure rolls the complete table update back. */
	probe.result = -EIO;
	extended[12] = 0x78;
	process_extended(engine, extended, request_length, extended_response,
		11);
	assert(extended_response[10] == OMCI_RESULT_PROCESSING_ERROR);
	instance = omci_mib_find_const(omci_engine_committed_mib(engine),
		171, 0x0700);
	assert(omci_mib_table(instance, 6, &table, &table_length) == 0);
	assert(table_length == 48);
	assert(!memcmp(table, committed_table, table_length));

	/* Set Table exists only in the extended message set. */
	baseline_request(request, OMCI_ACTION_SET_TABLE, 171, 0x0700);
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_NOT_SUPPORTED);
	omci_engine_destroy(engine);
}

static void test_get_missing_created_attribute(void)
{
	const struct omci_provider_ops ops = { .apply = provider_apply };
	uint8_t request[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t response[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t extended_request_frame[64];
	uint8_t extended_response[64];
	struct provider_probe probe = { 0 };
	struct omci_engine *engine = omci_engine_create(&ops, &probe, NULL);

	assert(engine != NULL);
	/* Create just GEM CTP attribute 1.  Attributes 2..10 are valid by
	 * schema but intentionally absent until provisioned by later commands. */
	baseline_request(request, OMCI_ACTION_CREATE, 268, 0x0100);
	request[8] = 0x80;
	request[9] = 0x00;
	request[10] = 0x03;
	request[11] = 0x21;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(probe.calls == 1);
	/* Exact retransmission returns the cached response and never repeats
	 * the provider transaction. */
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(probe.calls == 1);

	baseline_request(request, OMCI_ACTION_GET, 268, 0x0100);
	request[8] = 0x40; /* Valid GEM CTP attribute 2, absent in this ME. */
	request[9] = 0x00;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_ATTRIBUTE_FAILURE);
	assert(response[9] == 0 && response[10] == 0);
	assert(response[36] == 0 && response[37] == 0);
	assert(response[38] == 0x40 && response[39] == 0);

	assert(extended_request(extended_request_frame, OMCI_ACTION_GET, 268,
		0x0100, 2) == 12);
	extended_request_frame[10] = 0x40;
	extended_request_frame[11] = 0x00;
	process_extended(engine, extended_request_frame, 12, extended_response,
		17);
	assert(extended_response[8] == 0 && extended_response[9] == 7);
	assert(extended_response[10] == OMCI_RESULT_ATTRIBUTE_FAILURE);
	assert(extended_response[11] == 0 && extended_response[12] == 0);
	assert(extended_response[13] == 0 && extended_response[14] == 0);
	assert(extended_response[15] == 0x40 && extended_response[16] == 0);
	omci_engine_destroy(engine);
}

static void test_provider_failure_keeps_mib_committed(void)
{
	const struct omci_provider_ops ops = { .apply = provider_apply };
	const struct omci_mib_instance *instance;
	uint8_t request[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t response[OMCI_BASELINE_WIRE_LENGTH];
	struct provider_probe probe = { 0 };
	struct omci_engine *engine = omci_engine_create(&ops, &probe, NULL);

	assert(engine != NULL);
	baseline_request(request, OMCI_ACTION_CREATE, 268, 0x0100);
	request[8] = 0x80;
	request[9] = 0x00;
	request[10] = 0x03;
	request[11] = 0x21;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(probe.calls == 1);

	probe.result = -EIO; /* Provider refuses the next graph transaction. */
	baseline_request(request, OMCI_ACTION_SET, 268, 0x0100);
	request[8] = 0x40;
	request[9] = 0x00;
	request[10] = 0x80;
	request[11] = 0x01;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_PROCESSING_ERROR);
	assert(probe.calls == 2);
	instance = omci_mib_find_const(omci_engine_committed_mib(engine),
		268, 0x0100);
	assert(instance != NULL);
	assert((instance->present_mask & 0x4000) == 0);

	/* A semantic profile not representable by the active datapath ABI is
	 * rejected explicitly and must not leak into the committed MIB. */
	probe.result = -EOPNOTSUPP;
	baseline_request(request, OMCI_ACTION_SET, 268, 0x0100);
	request[1] = 2;
	request[8] = 0x40;
	request[9] = 0x00;
	request[10] = 0x80;
	request[11] = 0x01;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_NOT_SUPPORTED);
	instance = omci_mib_find_const(omci_engine_committed_mib(engine),
		268, 0x0100);
	assert(instance != NULL);
	assert((instance->present_mask & 0x4000) == 0);

	/* MIB reset follows the same provider-before-publish rule. */
	probe.result = -EIO;
	baseline_request(request, OMCI_ACTION_MIB_RESET, 2, 0);
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_PROCESSING_ERROR);
	assert(probe.calls == 4);
	instance = omci_mib_find_const(omci_engine_committed_mib(engine),
		268, 0x0100);
	assert(instance != NULL);

	probe.result = 0;
	baseline_request(request, OMCI_ACTION_MIB_RESET, 2, 0);
	request[1] = 3;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(probe.calls == 5);
	assert(omci_mib_find_const(omci_engine_committed_mib(engine),
		268, 0x0100) == NULL);
	omci_engine_destroy(engine);
}

static void test_gw040ns_ethernet_inventory(struct omci_engine *engine)
{
	const struct omci_me_schema *schema = omci_schema_find(11);
	const struct omci_mib *mib = omci_engine_committed_mib(engine);
	uint8_t value[6];
	size_t length;
	uint16_t port;

	assert(schema);
	for (port = 1; port <= 4; port++) {
		const struct omci_mib_instance *instance =
			omci_mib_find_const(mib, 11, 0x0100U + port);

		assert(instance);
		assert(omci_mib_read(mib, schema, instance->entity_id,
			0x8000 | 0x4000 | 0x0800 | 0x0400 | 0x0100,
			value, sizeof(value), &length) == 0);
		assert(length == sizeof(value));
		assert(value[0] == 47 && value[1] == 47);
		assert(value[2] == 0 && value[3] == 1);
		assert(value[4] == 0x05 && value[5] == 0xee);
	}
	assert(!omci_mib_find_const(mib, 11, 0x0105));
}

static void test_uni_alarm_and_avc(void)
{
	struct omci_runtime_telemetry telemetry = {
		.state = 5,
		.carrier = true,
		.uni_present = { true, true, true, true },
		.uni_carrier = { true, false, true, true },
	};
	const struct omci_me_schema *schema = omci_schema_find(11);
	const struct omci_mib *mib;
	struct omci_engine *engine = omci_engine_create(NULL, NULL, NULL);
	uint8_t wire[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t extended[64];
	uint8_t extended_response[64];
	uint8_t value;
	size_t length;
	size_t response_length;

	assert(engine);
	assert(omci_engine_observe(engine, &telemetry) == 0);
	mib = omci_engine_committed_mib(engine);
	assert(omci_mib_read(mib, schema, 0x0101, 0x0400,
		&value, sizeof(value), &length) == 0);
	assert(length == 1 && value == 0);
	assert(omci_mib_read(mib, schema, 0x0102, 0x0400,
		&value, sizeof(value), &length) == 0);
	assert(length == 1 && value == 1);
	assert(omci_engine_poll_autonomous(engine, wire, sizeof(wire),
		&length) == 0);
	assert(wire[2] == OMCI_ACTION_ALARM_NOTIFICATION);
	assert(wire[4] == 0 && wire[5] == 11);
	assert(wire[6] == 0x01 && wire[7] == 0x02);
	assert(wire[8] == 0x80);
	assert(omci_engine_poll_autonomous(engine, wire, sizeof(wire),
		&length) == -EAGAIN);

	telemetry.uni_carrier[1] = true;
	assert(omci_engine_observe(engine, &telemetry) == 0);
	assert(omci_engine_poll_autonomous(engine, wire, sizeof(wire),
		&length) == 0);
	assert(wire[2] == OMCI_ACTION_ALARM_NOTIFICATION);
	assert(wire[8] == 0);
	assert(omci_engine_poll_autonomous(engine, wire, sizeof(wire),
		&length) == 0);
	assert(wire[2] == OMCI_ACTION_ATTRIBUTE_VALUE_CHANGE);
	assert(wire[4] == 0 && wire[5] == 11);
	assert(wire[6] == 0x01 && wire[7] == 0x02);
	assert(omci_engine_poll_autonomous(engine, wire, sizeof(wire),
		&length) == -EAGAIN);

	assert(extended_request(extended, OMCI_ACTION_GET, 2, 0, 2) == 12);
	extended[10] = 0x80;
	extended[11] = 0;
	assert(omci_engine_process(engine, extended, 12, extended_response,
		sizeof(extended_response), &response_length) == 0);
	telemetry.uni_carrier[1] = false;
	assert(omci_engine_observe(engine, &telemetry) == 0);
	assert(omci_engine_poll_autonomous(engine, wire, sizeof(wire),
		&length) == 0);
	assert(length == 39 && wire[3] == 0x0b);
	assert(wire[8] == 0 && wire[9] == 29 && wire[10] == 0x80);
	assert(omci_engine_poll_autonomous(engine, wire, sizeof(wire),
		&length) == 0);
	assert(length == 13 && wire[3] == 0x0b);
	assert(wire[8] == 0 && wire[9] == 3);
	omci_engine_destroy(engine);
}

static void test_bridge_configuration_companion(void)
{
	const struct omci_provider_ops ops = { .apply = provider_apply };
	struct provider_probe probe = { 0 };
	struct omci_inventory inventory;
	struct omci_engine *engine;
	const struct omci_mib_instance *instance;
	uint8_t request[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t response[OMCI_BASELINE_WIRE_LENGTH];
	uint8_t mac[6];
	size_t length;

	omci_inventory_defaults(&inventory);
	memcpy(inventory.mac, "\x02\x04\x00\x00\x00\x01",
		sizeof(inventory.mac));
	inventory.mac_valid = true;
	engine = omci_engine_create(&ops, &probe, &inventory);
	assert(engine);
	baseline_request(request, OMCI_ACTION_CREATE, 45, 0x0201);
	request[8] = 0x80;
	request[9] = 0;
	request[10] = 0;
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	instance = omci_mib_find_const(omci_engine_committed_mib(engine),
		46, 0x0201);
	assert(instance);
	assert(omci_mib_read(omci_engine_committed_mib(engine),
		omci_schema_find(46), 0x0201, 0x8000, mac, sizeof(mac),
		&length) == 0);
	assert(length == sizeof(mac));
	assert(!memcmp(mac, inventory.mac, sizeof(mac)));

	baseline_request(request, OMCI_ACTION_DELETE, 45, 0x0201);
	process(engine, request, response);
	assert(response[8] == OMCI_RESULT_SUCCESS);
	assert(!omci_mib_find_const(omci_engine_committed_mib(engine),
		45, 0x0201));
	assert(!omci_mib_find_const(omci_engine_committed_mib(engine),
		46, 0x0201));
	omci_engine_destroy(engine);
	omci_inventory_clear(&inventory);
}

int main(void)
{
	struct omci_engine *engine = omci_engine_create(NULL, NULL, NULL);

	assert(engine != NULL);
	assert(omci_schema_find(134) == NULL);
	assert(omci_schema_find(136) == NULL);
	assert(omci_mib_find_const(omci_engine_committed_mib(engine), 7, 0));
	assert(omci_mib_find_const(omci_engine_committed_mib(engine), 7, 1));
	test_gw040ns_ethernet_inventory(engine);
	test_upload(engine);
	test_get_and_error_layout(engine);
	omci_engine_destroy(engine);
	test_uni_alarm_and_avc();
	test_bridge_configuration_companion();
	test_get_missing_created_attribute();
	test_provider_failure_keeps_mib_committed();
	test_set_table_cow();
	puts("OMCI engine vectors: OK");
	return 0;
}
