/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Contract service-graph v4 between xpond and the xPON datapath.
 *
 * This is intentionally independent from the legacy vendor ioctl ABI.  The
 * Kernel và xpond hiện cùng dùng Generic Netlink ABI v4.  Header này là model
 * nội bộ của compiler; airoha_xpon_uapi.h mới là layout wire có version.
 */
#ifndef XPOND_SERVICE_V4_H
#define XPOND_SERVICE_V4_H

#include <stdint.h>

#define XPON_V4_VID_ANY UINT16_C(4096)
#define XPON_V4_VID_COPY_INNER UINT16_C(4096)
#define XPON_V4_VID_COPY_OUTER UINT16_C(4097)
#define XPON_V4_PBIT_ANY UINT8_C(8)
#define XPON_V4_PBIT_COPY_INNER UINT8_C(8)
#define XPON_V4_PBIT_COPY_OUTER UINT8_C(9)
#define XPON_V4_PBIT_FROM_DSCP UINT8_C(10)
#define XPON_V4_PBIT_NO_TAG UINT8_C(15)
#define XPON_V4_DEI_ANY UINT8_C(2)
#define XPON_V4_DEI_COPY UINT8_C(2)

enum xpon_v4_endpoint_type {
	XPON_V4_ENDPOINT_PPTP_ETHERNET_UNI = 1,
	XPON_V4_ENDPOINT_VEIP = 11,
};

enum xpon_v4_tag_count {
	XPON_V4_TAGS_UNTAGGED = 0,
	XPON_V4_TAGS_SINGLE = 1,
	XPON_V4_TAGS_DOUBLE = 2,
	XPON_V4_TAGS_ANY = 0xff,
};

enum xpon_v4_tpid_mode {
	XPON_V4_TPID_DONT_CARE = 0,
	XPON_V4_TPID_8100 = 4,
	XPON_V4_TPID_INPUT = 5,
	XPON_V4_TPID_INPUT_DEI_0 = 6,
	XPON_V4_TPID_INPUT_DEI_1 = 7,
	XPON_V4_TPID_COPY_INNER = 8,
	XPON_V4_TPID_COPY_OUTER = 9,
	XPON_V4_TPID_OUTPUT_COPY_INNER_DEI = 10,
	XPON_V4_TPID_OUTPUT_COPY_OUTER_DEI = 11,
	XPON_V4_TPID_OUTPUT_DEI_0 = 14,
	XPON_V4_TPID_OUTPUT_DEI_1 = 15,
};

enum xpon_v4_rule_flags {
	XPON_V4_RULE_DISCARD = UINT16_C(1) << 0,
	XPON_V4_RULE_DEFAULT = UINT16_C(1) << 1,
	XPON_V4_RULE_REQUIRES_V4 = UINT16_C(1) << 2,
};

enum xpon_v4_downstream_mode {
	/* Internal canonical values.  Class-171 wire value 0 maps to INVERSE
	 * and wire value 1 maps to TRANSPARENT in the GW040-NS stock callback. */
	XPON_V4_DOWNSTREAM_TRANSPARENT = 0,
	XPON_V4_DOWNSTREAM_INVERSE = 1,
	XPON_V4_DOWNSTREAM_INVERSE_VID_PBIT_FORWARD = 2,
	XPON_V4_DOWNSTREAM_INVERSE_VID_FORWARD = 3,
	XPON_V4_DOWNSTREAM_INVERSE_PBIT_FORWARD = 4,
	XPON_V4_DOWNSTREAM_INVERSE_VID_PBIT_DISCARD = 5,
	XPON_V4_DOWNSTREAM_INVERSE_VID_DISCARD = 6,
	XPON_V4_DOWNSTREAM_INVERSE_PBIT_DISCARD = 7,
	XPON_V4_DOWNSTREAM_DISCARD = 8,
	XPON_V4_DOWNSTREAM_STRIP_OUTER = 9,
};

struct xpon_v4_tag {
	uint16_t vid;
	uint8_t pbit;
	uint8_t tpid_mode;
	uint8_t dei;
};

struct xpon_v4_match {
	struct xpon_v4_tag outer;
	struct xpon_v4_tag inner;
	/* Bit n selects IPv4/IPv6 DSCP n.  Zero means DSCP is not a key. */
	uint64_t dscp_mask;
	uint16_t ethertype;
	uint16_t precedence;
	uint8_t tag_count;
	uint8_t extended_criteria;
	/* Match only a frame without a valid IPv4/IPv6 DSCP field. */
	uint8_t dscp_non_ip;
};

struct xpon_v4_transform {
	struct xpon_v4_tag outer;
	struct xpon_v4_tag inner;
	uint16_t input_tpid;
	uint16_t output_tpid;
	uint16_t flags;
	uint8_t remove_tags;
	uint8_t add_tags;
	uint8_t downstream_mode;
};

/*
 * Atomic provider sequence:
 * BEGIN(generation) -> ENDPOINT/BRIDGE/TCONT/GEM/RULE stage -> COMMIT.
 * A failed stage or COMMIT requires ABORT plus verification that the active
 * generation is unchanged.  A rule is never valid without endpoint ownership.
 */
struct xpon_v4_endpoint {
	uint32_t service_id;
	uint16_t bridge_id;
	uint16_t ani_bridge_port;
	uint16_t uni_bridge_port;
	uint16_t entity_id;
	uint8_t type;
	uint8_t port_number;
	uint8_t administrative_state;
};

#endif
