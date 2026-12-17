/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_XPON_PROVIDER_H
#define XPOND_XPON_PROVIDER_H

#include <stddef.h>
#include <stdint.h>

#include "omci_engine.h"
#include "xpon_netlink.h"
#include "xpon_wan_client.h"

struct xpon_provider;
struct xpon_plan_handoff;

struct xpon_provider_transport {
	void *context;
	int (*command)(void *context, uint8_t command,
		const struct xpon_nl_attribute *attributes, size_t count);
	int (*get_caps)(void *context, struct xpon_nl_status *status);
	int (*get_status)(void *context, struct xpon_nl_status *status);
	int (*wan_event)(void *context, uint8_t event, uint32_t generation,
		uint64_t activation_epoch,
		const struct xpon_plan_handoff *handoffs, size_t count);
	int (*wan_probe)(void *context, struct xpon_wan_identity *identity);
	void (*destroy)(void *context);
};

struct xpon_provider *xpon_provider_create(void);
struct xpon_provider *xpon_provider_create_with_transport(
	const struct xpon_provider_transport *transport);
void xpon_provider_destroy(struct xpon_provider *provider);
const struct omci_provider_ops *xpon_provider_operations(void);
uint32_t xpon_provider_generation(const struct xpon_provider *provider);
uint64_t xpon_provider_activation_epoch(const struct xpon_provider *provider);
int xpon_provider_bootstrap(struct xpon_provider *provider,
	const struct omci_mib *committed);
int xpon_provider_ready(struct xpon_provider *provider);
int xpon_provider_constrain_inventory(const struct xpon_provider *provider,
	struct omci_inventory *inventory);
int xpon_provider_health(struct xpon_provider *provider);
int xpon_provider_telemetry(struct xpon_provider *provider,
	struct omci_runtime_telemetry *telemetry);
int xpon_provider_fence(struct xpon_provider *provider);
bool xpon_provider_poisoned(const struct xpon_provider *provider);

#endif
