// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "xpon_wan_client.h"

int main(void)
{
	const struct xpon_plan_handoff handoffs[] = {
		{ .service_id = 0xdeadbeef,
		  .endpoint_service_id = 0xdeadbeef,
		  .local_slot = 2,
		  .type = AIROHA_XPON_HANDOFF_PPTP_UNI },
		{ .service_id = 0,
		  .endpoint_service_id = 0,
		  .local_slot = 0,
		  .type = AIROHA_XPON_HANDOFF_VEIP },
	};
	char packet[1024];
	int length = xpon_wan_format(XPON_WAN_PREPARE, 9, 17,
		handoffs, 2, packet, sizeof(packet));

	assert(length > 0);
	assert(!strcmp(packet,
		"XPON-WAN/1 PREPARE 9 17 2\n"
		"SERVICE 00000000 VEIP 0\n"
		"SERVICE deadbeef PPTP 2\n"
		"END\n"));
	assert(xpon_wan_validate_reply("OK PREPARE 9 17 2\n",
		strlen("OK PREPARE 9 17 2\n"),
		XPON_WAN_PREPARE, 9, 17, 2) == 0);
	assert(xpon_wan_validate_reply("ERR 13 denied\n",
		strlen("ERR 13 denied\n"),
		XPON_WAN_PREPARE, 9, 17, 2) == -EACCES);
	assert(xpon_wan_validate_reply("OK PREPARE 09 17 2\n",
		strlen("OK PREPARE 09 17 2\n"),
		XPON_WAN_PREPARE, 9, 17, 2) == -EPROTO);
	assert(xpon_wan_validate_reply("OK PREPARE 9 17 2\nextra\n",
		strlen("OK PREPARE 9 17 2\nextra\n"),
		XPON_WAN_PREPARE, 9, 17, 2) == -EPROTO);
	assert(xpon_wan_validate_reply("ERR 013 denied\n",
		strlen("ERR 013 denied\n"),
		XPON_WAN_PREPARE, 9, 17, 2) == -EPROTO);
	assert(xpon_wan_validate_reply("ERR 13  denied\n",
		strlen("ERR 13  denied\n"),
		XPON_WAN_PREPARE, 9, 17, 2) == -EPROTO);
	assert(xpon_wan_format(XPON_WAN_FENCE, 9, 17, handoffs, 2,
		packet, sizeof(packet)) == -EINVAL);

	/* SUSPEND is a transient, exact-generation carrier fence: no services. */
	assert(xpon_wan_format(XPON_WAN_SUSPEND, 9, 17, handoffs, 2,
		packet, sizeof(packet)) == -EINVAL);
	length = xpon_wan_format(XPON_WAN_SUSPEND, 9, 17, NULL, 0,
		packet, sizeof(packet));
	assert(length > 0);
	assert(!strcmp(packet, "XPON-WAN/1 SUSPEND 9 17 0\nEND\n"));
	assert(xpon_wan_validate_reply("OK SUSPEND 9 17 0\n",
		strlen("OK SUSPEND 9 17 0\n"),
		XPON_WAN_SUSPEND, 9, 17, 0) == 0);

	/* RECOVER must replay the exact retained snapshot byte-for-byte. */
	length = xpon_wan_format(XPON_WAN_RECOVER, 9, 17, handoffs, 2,
		packet, sizeof(packet));
	assert(length > 0);
	assert(!strcmp(packet,
		"XPON-WAN/1 RECOVER 9 17 2\n"
		"SERVICE 00000000 VEIP 0\n"
		"SERVICE deadbeef PPTP 2\n"
		"END\n"));
	assert(xpon_wan_validate_reply("OK RECOVER 9 17 2\n",
		strlen("OK RECOVER 9 17 2\n"),
		XPON_WAN_RECOVER, 9, 17, 2) == 0);
	puts("xPON WAN client vectors: OK");
	return 0;
}
