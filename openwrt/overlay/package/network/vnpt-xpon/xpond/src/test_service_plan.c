// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "service_plan.h"

#define MASK(index) (UINT16_C(1) << (16 - (index)))

static void put16(uint8_t *data, uint16_t value)
{
	data[0] = value >> 8;
	data[1] = value;
}

static void put32(uint8_t *data, uint32_t value)
{
	data[0] = value >> 24;
	data[1] = value >> 16;
	data[2] = value >> 8;
	data[3] = value;
}

static uint32_t crc32c(uint32_t crc, const uint8_t *data, size_t length)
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

static void create(struct omci_mib *mib, uint16_t class_id,
	uint16_t entity_id, uint16_t mask, const uint8_t *data, size_t length)
{
	assert(omci_mib_create(mib, omci_schema_find(class_id), entity_id,
		mask, data, length, false) == 0);
}

static void build_mapper_path(struct omci_mib *mib, bool bridge)
{
	struct omci_inventory inventory;
	uint8_t data[64] = { 0 };
	uint8_t alloc[2] = { 0x01, 0x23 };
	uint16_t mask = 0;
	unsigned int index;

	omci_inventory_defaults(&inventory);
	assert(omci_mib_initialize(mib, &inventory) == 0);
	assert(omci_mib_set(mib, omci_schema_find(262), 0x8001,
		MASK(1), alloc, sizeof(alloc)) == 0);

	/* Bidirectional GEM 0x321 -> T-CONT 0x8001 -> upstream PQ 0x8008. */
	put16(data, 0x0321);
	put16(data + 2, 0x8001);
	data[4] = 3;
	put16(data + 5, 0x8008);
	create(mib, 268, 0x0100,
		MASK(1) | MASK(2) | MASK(3) | MASK(4), data, 7);
	put16(data, 48);
	create(mib, 272, 0x0400, MASK(1), data, 2);
	put16(data, 0x0100);
	data[2] = 5;
	put16(data + 3, 0x0200);
	put16(data + 5, 0x0400);
	create(mib, 266, 0x0300,
		MASK(1) | MASK(2) | MASK(3) | MASK(7), data, 7);

	/* Bridging mapper: all P-bits use IWTP 0x300, fixed unmarked P-bit 0. */
	memset(data, 0, sizeof(data));
	put16(data, 0xffff);
	for (index = 0; index < 8; index++)
		put16(data + 2 + index * 2, 0x0300);
	data[18] = 1;
	data[19] = 0;
	data[20] = 0;
	for (index = 1; index <= 10; index++)
		mask |= MASK(index);
	mask |= MASK(12) | MASK(13);
	create(mib, 130, 0x0200, mask, data, 21);

	if (!bridge)
		return;

	/* One bridge owns the mapper on its ANI side and physical UNI 0x101. */
	data[0] = 0;
	create(mib, 45, 0x0600, MASK(1), data, 1);
	put16(data, 0x0600);
	data[2] = 1;
	data[3] = 3;
	put16(data + 4, 0x0200);
	create(mib, 47, 0x0500,
		MASK(1) | MASK(2) | MASK(3) | MASK(4), data, 6);
	put16(data, 0x0600);
	data[2] = 2;
	data[3] = 1;
	put16(data + 4, 0x0101);
	create(mib, 47, 0x0501,
		MASK(1) | MASK(2) | MASK(3) | MASK(4), data, 6);
}

static void test_unowned_mapper_is_not_published(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;

	build_mapper_path(&mib, false);
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	assert(plan.gem_count == 1);
	assert(plan.endpoint_count == 0);
	assert(plan.rule_count == 0);
	assert(!xpon_service_plan_requires_v4(&plan));
}

static void test_incomplete_bridge_is_not_published(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	uint8_t data[6] = { 0 };

	build_mapper_path(&mib, false);
	create(&mib, 45, 0x0600, MASK(1), data, 1);
	put16(data, 0x0600);
	data[2] = 1;
	data[3] = 3;
	put16(data + 4, 0x0200);
	create(&mib, 47, 0x0500,
		MASK(1) | MASK(2) | MASK(3) | MASK(4), data, sizeof(data));
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	assert(plan.endpoint_count == 0);
	assert(plan.rule_count == 0);
}

static void test_direct_veip_identity(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	uint8_t root[3];

	build_mapper_path(&mib, false);
	put16(root, 0x0a01);
	root[2] = 7;
	assert(omci_mib_set(&mib, omci_schema_find(130), 0x0200,
		MASK(1) | MASK(13), root, sizeof(root)) == 0);
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	assert(plan.endpoint_count == 1);
	assert(plan.endpoint[0].bridge_id == UINT16_MAX);
	assert(plan.endpoint[0].entity_id == 0x0a01);
	assert(plan.endpoint[0].type == XPON_V4_ENDPOINT_VEIP);
	assert(plan.rule_count == 17);
	assert(xpon_service_plan_requires_v4(&plan));
}

static void test_bridge_identity(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	unsigned int index;

	build_mapper_path(&mib, true);
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	assert(plan.endpoint_count == 1);
	assert(plan.endpoint[0].bridge_id == 0x0600);
	assert(plan.endpoint[0].ani_bridge_port == 0x0500);
	assert(plan.endpoint[0].uni_bridge_port == 0x0501);
	assert(plan.endpoint[0].entity_id == 0x0101);
	assert(plan.endpoint[0].type == XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI);
	assert(plan.endpoint[0].port_number == 1);
	assert(plan.handoff_count == 1);
	assert(plan.handoff[0].local_slot == 1);
	{
		const uint8_t tuple[] = {
			'x', 'p', 's', 4, 0x06, 0x00, 0x05, 0x00,
			0x05, 0x01, 0x01, 0x01, 1, 1,
		};
		assert(plan.endpoint[0].service_id ==
			~crc32c(UINT32_MAX, tuple, sizeof(tuple)));
	}
	assert(plan.rule_count == 17);
	for (index = 0; index < 8; index++) {
		assert(plan.rule[index].match.tag_count ==
			XPON_V4_TAGS_SINGLE);
		assert(plan.rule[index].match.inner.pbit == index);
		assert(plan.rule[index].gem_port == 0x0321);
		assert(plan.rule[index].endpoint == 0);
	}
	for (index = 8; index < 16; index++) {
		assert(plan.rule[index].match.tag_count ==
			XPON_V4_TAGS_DOUBLE);
		assert(plan.rule[index].match.outer.pbit == index - 8);
	}
	assert(plan.rule[16].match.tag_count == XPON_V4_TAGS_UNTAGGED);
	assert(plan.rule[16].pbit == 0);
	assert(xpon_service_plan_requires_v4(&plan));
}

static void test_endpoint_tuple_conflict(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	uint8_t data[6] = { 0 };

	build_mapper_path(&mib, true);
	put16(data, 0x0600);
	data[2] = 3;
	data[3] = 1;
	put16(data + 4, 0x0101);
	create(&mib, 47, 0x0502,
		MASK(1) | MASK(2) | MASK(3) | MASK(4), data, sizeof(data));
	assert(xpon_service_plan_compile(&mib, &plan) == -EEXIST);
}

static void test_qos_closure_and_flexibility(void)
{
	struct xpon_service_plan plan;
	struct omci_mib committed, candidate;
	uint8_t td[20] = { 0 };
	uint8_t pointer[2];

	build_mapper_path(&committed, true);
	put32(td, 100000);
	put32(td + 4, 200000);
	put32(td + 8, 4096);
	put32(td + 12, 8192);
	td[16] = 0;
	td[17] = 0;
	td[18] = 1;
	td[19] = 2;
	create(&committed, 280, 0x0900,
		MASK(1) | MASK(2) | MASK(3) | MASK(4) |
		MASK(5) | MASK(6) | MASK(7) | MASK(8), td, sizeof(td));
	put16(pointer, 0x0900);
	assert(omci_mib_set(&committed, omci_schema_find(268), 0x0100,
		MASK(5), pointer, sizeof(pointer)) == 0);
	put16(pointer, 0x8001);
	assert(omci_mib_set(&committed, omci_schema_find(277), 0x8008,
		MASK(7), pointer, sizeof(pointer)) == 0);
	{
		int ret = xpon_service_plan_compile(&committed, &plan);

		if (ret)
			fprintf(stderr, "QoS compile failed: %d\n", ret);
		assert(ret == 0);
	}
	assert(plan.queue_count == 1);
	assert(plan.queue[0].entity_id == 0x8008);
	assert(plan.queue[0].hw_queue == 0);
	assert(plan.scheduler_count == 1);
	assert(plan.scheduler[0].entity_id == 0x8001);
	assert(plan.td_count == 1);
	assert(plan.td[0].cir == 100000);
	assert(plan.gem[0].upstream_td == 0x0900);

	memcpy(&candidate, &committed, sizeof(candidate));
	candidate.generation++;
	td[0] = AIROHA_XPON_SCHEDULER_WRR;
	assert(omci_mib_set(&candidate, omci_schema_find(278), 0x8001,
		MASK(3), td, 1) == 0);
	assert(xpon_service_plan_validate_transition(&committed, &candidate) ==
		-EOPNOTSUPP);
	memcpy(&candidate, &committed, sizeof(candidate));
	td[0] = 7;
	assert(omci_mib_set(&candidate, omci_schema_find(277), 0x8008,
		MASK(8), td, 1) == 0);
	assert(xpon_service_plan_validate_transition(&committed, &candidate) ==
		0);
	/*
	 * Priority-queue attribute 10 (back-pressure time) is parsed and staged
	 * but the kernel has no hardware object that applies it (only weight and
	 * the scheduler/T-CONT topology are programmed).  A live change to a
	 * back-end-less QoS attribute must fail closed rather than be silently
	 * dropped, matching validate_instance_transition()'s reject list.
	 */
	memcpy(&candidate, &committed, sizeof(candidate));
	put32(td, 1000);
	assert(omci_mib_set(&candidate, omci_schema_find(277), 0x8008,
		MASK(10), td, 4) == 0);
	assert(xpon_service_plan_validate_transition(&committed, &candidate) ==
		-EOPNOTSUPP);

	memcpy(&candidate, &committed, sizeof(candidate));
	td[0] = 1;
	assert(omci_mib_set(&candidate, omci_schema_find(45), 0x0600,
		MASK(2), td, 1) == 0);
	assert(xpon_service_plan_validate_transition(&committed, &candidate) ==
		-EOPNOTSUPP);

	memcpy(&candidate, &committed, sizeof(candidate));
	td[0] = 1;
	assert(omci_mib_set(&candidate, omci_schema_find(268), 0x0100,
		MASK(10), td, 1) == 0);
	assert(xpon_service_plan_validate_transition(&committed, &candidate) ==
		-EOPNOTSUPP);
}

static void test_legacy_push_replace(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	uint8_t data[8];

	build_mapper_path(&mib, true);
	data[0] = 1;
	put16(data + 1, 100);
	data[3] = 1;
	data[4] = 2;
	put16(data + 5, 0x0200);
	create(&mib, 78, 0x0400,
		MASK(1) | MASK(2) | MASK(3) | MASK(4) | MASK(5), data, 7);
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	assert(plan.rule_count == 3);
	assert(plan.rule[0].match.tag_count == XPON_V4_TAGS_UNTAGGED);
	assert(plan.rule[0].transform.remove_tags == 0);
	assert(plan.rule[0].transform.add_tags == 1);
	assert(plan.rule[1].match.tag_count == XPON_V4_TAGS_SINGLE);
	assert(plan.rule[1].transform.remove_tags == 1);
	assert(plan.rule[1].transform.add_tags == 1);
	assert(plan.rule[2].match.tag_count == XPON_V4_TAGS_DOUBLE);
	assert(plan.rule[2].transform.remove_tags == 1);
	assert(plan.rule[0].transform.inner.vid == 100);
	assert(plan.rule[0].pbit == 0);
}

static void test_extended_vlan_push(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	uint8_t data[32] = { 0 };
	uint8_t rows[32], deleted[16];
	uint32_t filter = (UINT32_C(15) << 28) |
		(UINT32_C(4096) << 15);
	size_t index;
	unsigned int specific_untagged = 0, specific_tagged = 0;

	build_mapper_path(&mib, true);
	data[0] = 2;			/* association: PPTP Ethernet UNI */
	put16(data + 1, 0x88a8);	/* input TPID */
	put16(data + 3, 0x8100);	/* output TPID */
	data[5] = 0;			/* downstream inverse */
	put16(data + 6, 0x0101);
	create(&mib, 171, 0x0700,
		MASK(1) | MASK(3) | MASK(4) | MASK(5) | MASK(7), data, 8);
	put32(rows, filter);
	put32(rows + 4, filter);
	put32(rows + 8, (UINT32_C(15) << 16) | 4);
	put32(rows + 12, (UINT32_C(0) << 16) |
		(UINT32_C(100) << 3) | 4);
	/* Tagged VID 200/P-bit 1 -> replace with VID 100/P-bit 0. */
	put32(rows + 16, filter);
	put32(rows + 20, (UINT32_C(1) << 28) |
		(UINT32_C(200) << 15));
	put32(rows + 24, (UINT32_C(1) << 30) |
		(UINT32_C(15) << 16) | 4);
	put32(rows + 28, (UINT32_C(0) << 16) |
		(UINT32_C(100) << 3) | 4);
	assert(omci_mib_set_table(&mib, omci_schema_find(171), 0x0700, 6,
		rows, sizeof(rows)) == 0);
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	/*
	 * Class 171 starts with three G.988 transparent fallback rows.  The
	 * explicit untagged row replaces its fallback by key; the tagged row is
	 * added alongside the single- and double-tagged fallbacks.
	 */
	assert(plan.rule_count == 18);
	for (index = 0; index < plan.rule_count; index++) {
		assert(plan.rule[index].transform.output_tpid == 0x8100);
		assert(plan.rule[index].vlan_profile_entity == 0x0700);
		if (plan.rule[index].transform.add_tags != 1 ||
		    plan.rule[index].transform.inner.vid != 100 ||
		    plan.rule[index].transform.inner.pbit != 0)
			continue;
		if (plan.rule[index].match.tag_count ==
		    XPON_V4_TAGS_UNTAGGED) {
			assert(plan.rule[index].transform.remove_tags == 0);
			specific_untagged++;
		} else if (plan.rule[index].match.tag_count ==
			   XPON_V4_TAGS_SINGLE &&
			   plan.rule[index].match.inner.vid == 200 &&
			   plan.rule[index].match.inner.pbit == 1) {
			assert(plan.rule[index].transform.remove_tags == 1);
			specific_tagged++;
		}
	}
	assert(specific_untagged == 1);
	assert(specific_tagged == 1);

	memcpy(deleted, rows + 16, 8);
	memset(deleted + 8, 0xff, 8);
	assert(omci_mib_set_table(&mib, omci_schema_find(171), 0x0700, 6,
		deleted, sizeof(deleted)) == 0);
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	assert(plan.rule_count == 17);
	for (index = 0; index < plan.rule_count; index++)
		assert(plan.rule[index].match.inner.vid != 200);
}

static void test_vlan_filter(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	uint8_t data[26] = { 0 };

	build_mapper_path(&mib, true);
	put16(data, 100);
	put16(data + 2, (1U << 13) | 200);
	data[24] = 0x10;	/* allow listed VID, discard untagged */
	data[25] = 2;
	create(&mib, 84, 0x0500, MASK(1) | MASK(2) | MASK(3), data,
		sizeof(data));
	assert(xpon_service_plan_compile(&mib, &plan) == 0);
	/*
	 * Operation 0x10 is VLAN-filter "H" on VID with untagged discard.  For an
	 * identity (no class-171/78 profile) mapper path the class-84 filter
	 * refines every ingress shape:
	 *   - single-tag, inner VID 100/200: 2 VIDs x 8 P-bit mapper branches = 16;
	 *   - double-tag, outer VID 100/200: 2 VIDs x 8 P-bit branches       = 16;
	 *   - untagged: one discard rule (operation 0x10 forbids untagged);
	 *   - one downstream default-drop so unmatched downstream frames on the
	 *     GEM are dropped as H semantics require.
	 * Matching both single- and double-tagged frames by outer VID and adding
	 * the downstream default-drop is intentional; do not shrink this back to
	 * the single-tag-only count.
	 */
	assert(plan.rule_count == 34);
	assert(plan.rule[0].match.inner.vid == 100);
	assert(plan.rule[0].match.tag_count == XPON_V4_TAGS_SINGLE);
	assert(plan.rule[8].match.inner.vid == 200);
	assert(plan.rule[8].match.tag_count == XPON_V4_TAGS_SINGLE);
	assert(plan.rule[16].match.tag_count == XPON_V4_TAGS_DOUBLE);
	assert(plan.rule[16].match.outer.vid == 100);
	assert(plan.rule[32].match.tag_count == XPON_V4_TAGS_UNTAGGED);
	assert(plan.rule[32].transform.flags & XPON_V4_RULE_DISCARD);
	assert(plan.rule[33].direction == AIROHA_XPON_SERVICE_DOWNSTREAM);
	assert((plan.rule[33].transform.flags &
		(XPON_V4_RULE_DEFAULT | XPON_V4_RULE_DISCARD)) ==
		(XPON_V4_RULE_DEFAULT | XPON_V4_RULE_DISCARD));
}

static void test_unsupported_filter_fails_closed(void)
{
	struct xpon_service_plan plan;
	struct omci_mib mib;
	uint8_t data[26] = { 0 };

	build_mapper_path(&mib, true);
	put16(data, 100);
	/*
	 * Forward operations 0x00..0x21 are the G.988 code points this compiler
	 * implements (bridge/discard plus filter actions G/H/J).  0x22 is beyond
	 * that table and undefined, so it must fail closed rather than silently
	 * forward.  (Action J at 0x16 is now supported and covered by the
	 * H-action expansion test above.)
	 */
	data[24] = 0x22;
	data[25] = 1;
	create(&mib, 84, 0x0500, MASK(1) | MASK(2) | MASK(3), data,
		sizeof(data));
	assert(xpon_service_plan_compile(&mib, &plan) == -EOPNOTSUPP);
	assert(plan.rule_count == 0);
}

int main(void)
{
	test_unowned_mapper_is_not_published();
	test_incomplete_bridge_is_not_published();
	test_direct_veip_identity();
	test_bridge_identity();
	test_endpoint_tuple_conflict();
	test_qos_closure_and_flexibility();
	test_legacy_push_replace();
	test_extended_vlan_push();
	test_vlan_filter();
	test_unsupported_filter_fails_closed();
	puts("OMCI service-plan vectors: OK");
	return 0;
}
