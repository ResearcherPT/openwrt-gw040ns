// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
#include <stdint.h>

#include "omci_engine.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	uint8_t response[2048];
	size_t response_length;
	struct omci_engine *engine;

	if (size > sizeof(response))
		return 0;
	engine = omci_engine_create(NULL, NULL, NULL);
	if (!engine)
		return 0;
	(void)omci_engine_process(engine, data, size, response,
		sizeof(response), &response_length);
	omci_engine_destroy(engine);
	return 0;
}
