/* SPDX-License-Identifier: GPL-2.0-only */
#include "xpon_wan_openwrt.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <libubox/blobmsg.h>
#include <libubox/blobmsg_json.h>
#include <uci.h>

#define XW_MAX_POLICIES 32U
#define XW_NAME_LEN 32U
#define XW_SECRET_LEN 160U
#define XW_HOST_LEN 256U
#define XW_UBUS_TIMEOUT_MS 250
#define XW_REMOVE_UBUS_TIMEOUT_MS 250
#define XW_RTNL_TIMEOUT_MS 250
#define XW_REMOVE_TIMEOUT_MS 500
#define XW_REMOVE_POLL_MS 20
#define XW_MAX_DNS 4U
#define XW_IP_LEN (INET6_ADDRSTRLEN + 5U)
#define XW_NETIFD_TAG "xpon-wan"
#define XW_TAG_LEN 64U
#define XW_MAX_OWNED_DYNAMIC (XW_MAX_SERVICES * 3U)
#define XW_MAX_CLEANUP_PASSES 12U
#define XW_CLEANUP_POLL_MS 50U
/*
 * A plain ubus/rtnetlink request is bounded at 250 ms.  Dynamic removal is a
 * compound operation: ownership lookup, remove request and the bounded
 * disappearance poll.  Reserve for the operation which is actually about to
 * start instead of withholding the 500 ms remove budget from every cheap
 * status/read request in a multi-service graph.
 */
#define XW_SIMPLE_IO_BOUND_MS 300U
#define XW_REMOVE_MUTATION_BOUND_MS \
	(XW_REMOVE_UBUS_TIMEOUT_MS + XW_REMOVE_TIMEOUT_MS + \
	 XW_UBUS_TIMEOUT_MS + 50U)
#define XW_CLEANUP_REMOVE_BOUND_MS \
	(XW_REMOVE_UBUS_TIMEOUT_MS + XW_CLEANUP_POLL_MS + \
	 XW_UBUS_TIMEOUT_MS + 50U)

enum xw_mode {
	XW_MODE_BRIDGE = 1,
	XW_MODE_IPOE,
	XW_MODE_PPPOE,
	XW_MODE_STATIC,
};

struct xw_policy {
	enum xw_owner owner;
	enum xw_mode mode;
	uint32_t service_id;
	uint32_t bound_service_id;
	uint8_t port;
	bool auto_bind;
	bool bound;
	bool reserved;
	uint32_t reserved_service_id;
	uint32_t metric;
	uint32_t mtu;
	bool has_mtu;
	bool ipv6;
	bool peerdns;
	bool defaultroute;
	bool delegate;
	bool broadcast;
	bool persist;
	bool has_mac;
	uint8_t mac[ETH_ALEN];
	uint32_t maxfail;
	uint32_t holdoff;
	char lan[IFNAMSIZ];
	char bridge[IFNAMSIZ];
	char firewall_zone[XW_NAME_LEN];
	char username[XW_SECRET_LEN];
	char password[XW_SECRET_LEN];
	char pppoe_ac[XW_SECRET_LEN];
	char pppoe_service[XW_SECRET_LEN];
	char keepalive[24];
	char clientid[XW_SECRET_LEN];
	char vendorid[XW_SECRET_LEN];
	char hostname[XW_HOST_LEN];
	char reqaddress[8];
	char reqprefix[16];
	char ipaddr[INET_ADDRSTRLEN];
	char netmask[INET_ADDRSTRLEN];
	char gateway[INET_ADDRSTRLEN];
	char ip6addr[XW_IP_LEN];
	char ip6gw[INET6_ADDRSTRLEN];
	char dns[XW_MAX_DNS][INET6_ADDRSTRLEN];
	size_t dns_count;
};

struct xw_openwrt {
	struct ubus_context *ubus;
	uint32_t network_object_id;
	uint32_t interface_object_id;
	bool netifd_ids_valid;
	struct xw_policy policy[XW_MAX_POLICIES];
	size_t policy_count;
	bool reservation_active;
	bool request_active;
	int64_t request_deadline_ms;
};

static void xw_clear(void *pointer, size_t length)
{
	volatile unsigned char *bytes = pointer;

	while (length--)
		*bytes++ = 0;
}

static void xw_blob_buf_clear(struct blob_buf *buffer)
{
	if (buffer && buffer->buf && buffer->buflen)
		xw_clear(buffer->buf, (size_t)buffer->buflen);
}

static const char *xw_mode_name(enum xw_mode mode)
{
	switch (mode) {
	case XW_MODE_BRIDGE:
		return "bridge";
	case XW_MODE_IPOE:
		return "ipoe";
	case XW_MODE_PPPOE:
		return "pppoe";
	case XW_MODE_STATIC:
		return "static";
	default:
		return "unknown";
	}
}

static int xw_backend_deactivate(void *context,
				 const struct xw_service *service,
				 char error[XW_ERROR_LEN]);
struct xw_status_result;
static int xw_dynamic_exists(struct xw_openwrt *backend,
			     const char *interface, const char *device,
			     const char *proto, const char *zone,
			     const char *exact_tag,
			     struct xw_status_result *status_out);
static int xw_remove_dynamic_name(struct xw_openwrt *backend,
				  const char *interface,
				  const char *exact_tag);

static int xw_backend_error(char error[XW_ERROR_LEN], int code,
			    const char *message)
{
	if (error)
		snprintf(error, XW_ERROR_LEN, "%s", message);
	return code;
}

static int64_t xw_monotonic_milliseconds(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return -1;
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int xw_io_checkpoint_for(struct xw_openwrt *backend,
				uint32_t operation_bound_ms,
				char error[XW_ERROR_LEN])
{
	int64_t now;

	if (!backend)
		return -EINVAL;
	if (!backend->request_active)
		return 0;
	now = xw_monotonic_milliseconds();
	if (now < 0)
		return xw_backend_error(error, -errno,
					"cannot read request deadline clock");
	/* Do not begin an operation which could outlive the daemon-owned work
	 * budget.  The caller returns while the producer still has a separate
	 * response margin, so a timeout cannot create a split-brain COMMIT. */
	if (backend->request_deadline_ms - now <=
	    (int64_t)operation_bound_ms)
		return xw_backend_error(error, -ETIMEDOUT,
					"WAN transaction work budget exhausted");
	return 0;
}

static int xw_io_checkpoint(struct xw_openwrt *backend,
			    char error[XW_ERROR_LEN])
{
	return xw_io_checkpoint_for(backend, XW_SIMPLE_IO_BOUND_MS, error);
}

static int xw_lookup_id(struct xw_openwrt *backend, const char *path,
			uint32_t *object_id)
{
	int ret;

	ret = xw_io_checkpoint(backend, NULL);
	if (ret)
		return ret;
	/* libubus does not expose a timeout argument for LOOKUP.  Check both
	 * sides of it: even if ubusd responds late, no subsequent mutation may
	 * start after the daemon-owned request deadline. */
	ret = ubus_lookup_id(backend->ubus, path, object_id);
	if (ret)
		return ret;
	return xw_io_checkpoint(backend, NULL);
}

static int xw_refresh_netifd_ids(struct xw_openwrt *backend,
				 char error[XW_ERROR_LEN])
{
	uint32_t network_object_id;
	uint32_t interface_object_id;
	int ret;

	ret = xw_lookup_id(backend, "network", &network_object_id);
	if (ret)
		goto unavailable;
	ret = xw_lookup_id(backend, "network.interface",
			   &interface_object_id);
	if (ret)
		goto unavailable;
	backend->network_object_id = network_object_id;
	backend->interface_object_id = interface_object_id;
	backend->netifd_ids_valid = true;
	return 0;

unavailable:
	backend->network_object_id = 0;
	backend->interface_object_id = 0;
	backend->netifd_ids_valid = false;
	if (ret == -ETIMEDOUT)
		return xw_backend_error(error, ret,
					"netifd lookup exceeded request budget");
	return xw_backend_error(error, -ENODEV,
				"netifd ubus objects are unavailable");
}

static bool xw_safe_name(const char *name)
{
	size_t index;
	size_t length;

	if (!name)
		return false;
	length = strlen(name);
	if (!length || length >= IFNAMSIZ)
		return false;
	for (index = 0; index < length; index++) {
		char character = name[index];

		if ((character >= 'a' && character <= 'z') ||
		    (character >= 'A' && character <= 'Z') ||
		    (character >= '0' && character <= '9') ||
		    character == '_' || character == '-' || character == '.')
			continue;
		return false;
	}
	return true;
}

static bool xw_service_device_name(const char *name)
{
	size_t index;

	if (!name || strlen(name) != 11 || strncmp(name, "xps", 3))
		return false;
	for (index = 3; index < 11; index++)
		if (!((name[index] >= '0' && name[index] <= '9') ||
		      (name[index] >= 'a' && name[index] <= 'f')))
			return false;
	return true;
}

static void xw_exact_tag(char tag[XW_TAG_LEN], uint32_t service_id,
			 const char *role, const char *proto)
{
	snprintf(tag, XW_TAG_LEN, "%s:%08x:%s:%s", XW_NETIFD_TAG,
		 service_id, role, proto);
}

static void xw_clear_uci_secrets(struct uci_context *uci,
				  struct uci_package *package)
{
	static const char * const names[] = {
		"username", "password", "clientid", "vendorid", "hostname",
		"ac", "service",
	};
	struct uci_element *element;

	if (!uci || !package)
		return;
	uci_foreach_element(&package->sections, element) {
		struct uci_section *section = uci_to_section(element);
		size_t index;

		if (strcmp(section->type, "service"))
			continue;
		for (index = 0; index < sizeof(names) / sizeof(names[0]); index++) {
			struct uci_option *option =
				uci_lookup_option(uci, section, names[index]);

			if (option && option->type == UCI_TYPE_STRING &&
			    option->v.string)
				xw_clear(option->v.string,
					 strlen(option->v.string));
		}
	}
}

static const char *xw_uci_string(struct uci_context *uci,
				 struct uci_section *section,
				 const char *name)
{
	return uci_lookup_option_string(uci, section, name);
}

static int xw_uci_bool(struct uci_context *uci, struct uci_section *section,
		       const char *name, bool fallback, bool *result,
		       char error[XW_ERROR_LEN])
{
	const char *value = xw_uci_string(uci, section, name);

	if (!value) {
		*result = fallback;
		return 0;
	}
	if (!strcmp(value, "1") || !strcmp(value, "true") ||
	    !strcmp(value, "yes") || !strcmp(value, "on")) {
		*result = true;
		return 0;
	}
	if (!strcmp(value, "0") || !strcmp(value, "false") ||
	    !strcmp(value, "no") || !strcmp(value, "off")) {
		*result = false;
		return 0;
	}
	snprintf(error, XW_ERROR_LEN, "invalid boolean UCI option %s", name);
	return -EINVAL;
}

static int xw_parse_u32(const char *value, uint32_t maximum,
			uint32_t *result)
{
	char *end = NULL;
	unsigned long parsed;

	if (!value || !value[0] || value[0] == '-' || value[0] == '+')
		return -EINVAL;
	errno = 0;
	parsed = strtoul(value, &end, 10);
	if (errno || !end || *end || parsed > maximum)
		return -EINVAL;
	*result = (uint32_t)parsed;
	return 0;
}

static bool xw_valid_reqprefix(const char *value)
{
	uint32_t prefix;

	if (!value || !value[0])
		return true;
	if (!strcmp(value, "auto") || !strcmp(value, "no"))
		return true;
	return !xw_parse_u32(value, 128, &prefix);
}

static bool xw_valid_reqaddress(const char *value)
{
	return !value || !value[0] || !strcmp(value, "try") ||
	       !strcmp(value, "force") || !strcmp(value, "none");
}

static bool xw_valid_keepalive(const char *value)
{
	char copy[24];
	char *separator;
	uint32_t failure;
	uint32_t interval;

	if (!value || !value[0] || strlen(value) >= sizeof(copy))
		return false;
	snprintf(copy, sizeof(copy), "%s", value);
	separator = strpbrk(copy, " ,");
	if (!separator)
		return !xw_parse_u32(copy, 100, &failure) && failure;
	*separator++ = '\0';
	if (!separator[0] || strpbrk(separator, " ,") ||
	    xw_parse_u32(copy, 100, &failure) || !failure ||
	    xw_parse_u32(separator, 3600, &interval) || !interval)
		return false;
	return true;
}

static int xw_parse_service_id(const char *value, uint32_t *service_id)
{
	char *end = NULL;
	unsigned long parsed;
	size_t index;

	if (!value || !strcmp(value, "*"))
		return -EINVAL;
	if (strlen(value) != 8)
		return -EINVAL;
	for (index = 0; index < 8; index++) {
		if (!((value[index] >= '0' && value[index] <= '9') ||
		      (value[index] >= 'a' && value[index] <= 'f')))
			return -EINVAL;
	}
	errno = 0;
	parsed = strtoul(value, &end, 16);
	if (errno || !end || *end || parsed > UINT32_MAX)
		return -EINVAL;
	*service_id = (uint32_t)parsed;
	return 0;
}

static int xw_hex_nibble(char character)
{
	if (character >= '0' && character <= '9')
		return character - '0';
	if (character >= 'a' && character <= 'f')
		return character - 'a' + 10;
	if (character >= 'A' && character <= 'F')
		return character - 'A' + 10;
	return -1;
}

static int xw_parse_mac(const char *value, uint8_t address[ETH_ALEN])
{
	bool all_zero = true;
	bool all_ff = true;
	size_t index;

	if (!value || strlen(value) != 17)
		return -EINVAL;
	for (index = 0; index < ETH_ALEN; index++) {
		int high = xw_hex_nibble(value[index * 3]);
		int low = xw_hex_nibble(value[index * 3 + 1]);

		if (high < 0 || low < 0 ||
		    (index < ETH_ALEN - 1 && value[index * 3 + 2] != ':'))
			return -EINVAL;
		address[index] = (uint8_t)((high << 4) | low);
		all_zero = all_zero && address[index] == 0;
		all_ff = all_ff && address[index] == 0xff;
	}
	if ((address[0] & 1U) || all_zero || all_ff)
		return -EINVAL;
	return 0;
}

static int xw_copy_option(char *destination, size_t size, const char *value,
			  bool required, char error[XW_ERROR_LEN],
			  const char *option)
{
	if (!value || !value[0]) {
		if (!required) {
			destination[0] = '\0';
			return 0;
		}
		snprintf(error, XW_ERROR_LEN, "missing UCI option %s", option);
		return -EINVAL;
	}
	if (strlen(value) >= size) {
		snprintf(error, XW_ERROR_LEN, "UCI option %s is too long",
			 option);
		return -E2BIG;
	}
	snprintf(destination, size, "%s", value);
	return 0;
}

static bool xw_valid_ip(const char *value, int family, bool allow_prefix)
{
	unsigned char binary[sizeof(struct in6_addr)];
	char copy[XW_IP_LEN];
	char *slash;

	if (!value || !value[0] || strlen(value) >= sizeof(copy))
		return false;
	snprintf(copy, sizeof(copy), "%s", value);
	slash = strchr(copy, '/');
	if (slash) {
		uint32_t prefix;

		if (!allow_prefix || family != AF_INET6)
			return false;
		*slash++ = '\0';
		if (xw_parse_u32(slash, 128, &prefix))
			return false;
	}
	return inet_pton(family, copy, binary) == 1;
}

static bool xw_valid_hostname(const char *value)
{
	size_t label_length = 0;
	size_t length;
	size_t index;

	if (!value || !value[0])
		return true;
	length = strlen(value);
	if (length > 253 || value[0] == '.' || value[length - 1] == '.')
		return false;
	for (index = 0; index < length; index++) {
		char character = value[index];

		if (character == '.') {
			if (!label_length || label_length > 63 ||
			    value[index - 1] == '-')
				return false;
			label_length = 0;
			continue;
		}
		if (!((character >= 'a' && character <= 'z') ||
		      (character >= 'A' && character <= 'Z') ||
		      (character >= '0' && character <= '9') ||
		      character == '-'))
			return false;
		if (!label_length && character == '-')
			return false;
		label_length++;
	}
	return label_length && label_length <= 63 && value[length - 1] != '-';
}

static bool xw_valid_opaque_text(const char *value)
{
	const unsigned char *cursor = (const unsigned char *)value;

	if (!value)
		return false;
	while (*cursor) {
		if (*cursor < 0x20 || *cursor == 0x7f)
			return false;
		cursor++;
	}
	return true;
}

static int xw_copy_ip(char *destination, size_t size, const char *value,
		      int family, bool required, bool allow_prefix,
		      char error[XW_ERROR_LEN], const char *option)
{
	int ret = xw_copy_option(destination, size, value, required, error,
				 option);

	if (ret || !destination[0])
		return ret;
	if (!xw_valid_ip(destination, family, allow_prefix))
		return xw_backend_error(error, -EINVAL,
					"invalid IP address in UCI policy");
	return 0;
}

static bool xw_valid_ipv4_netmask(const char *value)
{
	struct in_addr address;
	uint32_t inverted;

	if (inet_pton(AF_INET, value, &address) != 1)
		return false;
	inverted = ~ntohl(address.s_addr);
	return !(inverted & (inverted + 1U));
}

static unsigned int xw_ipv4_prefix_length(const char *value)
{
	struct in_addr address;

	if (inet_pton(AF_INET, value, &address) != 1)
		return 0;
	return (unsigned int)__builtin_popcount(ntohl(address.s_addr));
}

static int xw_load_dns(struct xw_policy *policy, struct uci_context *uci,
		       struct uci_section *section, char error[XW_ERROR_LEN])
{
	struct uci_option *option = uci_lookup_option(uci, section, "dns");
	struct uci_element *element;

	if (!option)
		return 0;
	if (option->type == UCI_TYPE_STRING) {
		if (!xw_valid_ip(option->v.string, AF_INET, false) &&
		    !xw_valid_ip(option->v.string, AF_INET6, false))
			return xw_backend_error(error, -EINVAL,
						"invalid DNS address");
		snprintf(policy->dns[policy->dns_count++],
			 sizeof(policy->dns[0]), "%s", option->v.string);
		return 0;
	}
	if (option->type != UCI_TYPE_LIST)
		return xw_backend_error(error, -EINVAL, "invalid DNS option");
	uci_foreach_element(&option->v.list, element) {
		if (policy->dns_count == XW_MAX_DNS)
			return xw_backend_error(error, -E2BIG,
						"too many DNS addresses");
		if (!xw_valid_ip(element->name, AF_INET, false) &&
		    !xw_valid_ip(element->name, AF_INET6, false))
			return xw_backend_error(error, -EINVAL,
						"invalid DNS address");
		snprintf(policy->dns[policy->dns_count++],
			 sizeof(policy->dns[0]), "%s", element->name);
	}
	return 0;
}

static int xw_load_policy(struct xw_openwrt *backend,
			  struct uci_context *uci,
			  struct uci_section *section,
			  char error[XW_ERROR_LEN])
{
	struct xw_policy *policy;
	const char *owner;
	const char *mode;
	const char *value;
	uint32_t port = 0;
	bool enabled;
	int ret;

	ret = xw_uci_bool(uci, section, "enabled", false, &enabled, error);
	if (ret)
		return ret;
	if (!enabled)
		return 0;
	if (backend->policy_count == XW_MAX_POLICIES)
		return xw_backend_error(error, -E2BIG, "too many UCI policies");
	policy = &backend->policy[backend->policy_count];
	xw_clear(policy, sizeof(*policy));

	owner = xw_uci_string(uci, section, "owner");
	if (owner && !strcmp(owner, "veip"))
		policy->owner = XW_OWNER_VEIP;
	else if (owner && !strcmp(owner, "pptp"))
		policy->owner = XW_OWNER_PPTP;
	else
		return xw_backend_error(error, -EINVAL,
					"policy owner must be veip or pptp");

	mode = xw_uci_string(uci, section, "mode");
	if (mode && !strcmp(mode, "bridge"))
		policy->mode = XW_MODE_BRIDGE;
	else if (mode && !strcmp(mode, "ipoe"))
		policy->mode = XW_MODE_IPOE;
	else if (mode && !strcmp(mode, "pppoe"))
		policy->mode = XW_MODE_PPPOE;
	else if (mode && !strcmp(mode, "static"))
		policy->mode = XW_MODE_STATIC;
	else
		return xw_backend_error(error, -EINVAL,
					"policy mode must be bridge, ipoe, pppoe or static");
	if (policy->owner == XW_OWNER_PPTP &&
	    policy->mode != XW_MODE_BRIDGE)
		return xw_backend_error(error, -EINVAL,
					"PPTP policy must use bridge mode");
	if (policy->mode != XW_MODE_IPOE &&
	    xw_uci_string(uci, section, "macaddr"))
		return xw_backend_error(error, -EINVAL,
					"macaddr is only valid for VEIP IPoE");

	value = xw_uci_string(uci, section, "service_id");
	if (value && !strcmp(value, "auto")) {
		policy->auto_bind = true;
	} else {
		ret = xw_parse_service_id(value, &policy->service_id);
		if (ret)
			return xw_backend_error(
				error, ret,
				"service_id must be auto or exact eight-digit lowercase hex");
	}

	if (policy->owner == XW_OWNER_PPTP) {
		value = xw_uci_string(uci, section, "port");
		if (xw_parse_u32(value, 4, &port) || port < 1)
			return xw_backend_error(error, -EINVAL,
						"invalid PPTP policy port");
		policy->port = (uint8_t)port;
	}

	value = xw_uci_string(uci, section, "metric");
	if (value && xw_parse_u32(value, UINT32_MAX, &policy->metric))
		return xw_backend_error(error, -EINVAL,
					"invalid policy metric");
	ret = xw_uci_bool(uci, section, "ipv6", true, &policy->ipv6,
			  error);
	if (ret)
		return ret;
	ret = xw_uci_bool(uci, section, "peerdns", true,
			  &policy->peerdns, error);
	if (ret)
		return ret;
	ret = xw_uci_bool(uci, section, "defaultroute", true,
			  &policy->defaultroute, error);
	if (ret)
		return ret;
	ret = xw_uci_bool(uci, section, "delegate", true,
			  &policy->delegate, error);
	if (ret)
		return ret;
	value = xw_uci_string(uci, section, "mtu");
	if (value) {
		if (xw_parse_u32(value, 2000, &policy->mtu) ||
		    policy->mtu < 576)
			return xw_backend_error(error, -EINVAL,
						"invalid policy MTU");
		policy->has_mtu = true;
	}

	if (policy->mode == XW_MODE_BRIDGE) {
		ret = xw_copy_option(policy->bridge, sizeof(policy->bridge),
				     xw_uci_string(uci, section, "bridge"),
				     true, error, "bridge");
		if (ret || !xw_safe_name(policy->bridge))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "unsafe bridge name");
		if (policy->owner == XW_OWNER_PPTP) {
			ret = xw_copy_option(policy->lan, sizeof(policy->lan),
					     xw_uci_string(uci, section, "lan"),
					     true, error, "lan");
			if (ret || !xw_safe_name(policy->lan))
				return ret ? ret :
					xw_backend_error(error, -EINVAL,
							 "unsafe LAN name");
		}
	}

	if (policy->mode == XW_MODE_PPPOE) {
		ret = xw_copy_option(policy->username, sizeof(policy->username),
				     xw_uci_string(uci, section, "username"),
				     true, error, "username");
		if (ret || !xw_valid_opaque_text(policy->username))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "invalid PPP username");
		value = xw_uci_string(uci, section, "keepalive");
		if (!value || !value[0])
			value = "5 5";
		ret = xw_copy_option(policy->keepalive,
				     sizeof(policy->keepalive), value,
				     true, error, "keepalive");
		if (ret || !xw_valid_keepalive(policy->keepalive))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "invalid PPP keepalive");
		ret = xw_uci_bool(uci, section, "persist", true,
				  &policy->persist, error);
		if (ret)
			return ret;
		value = xw_uci_string(uci, section, "maxfail");
		if (value &&
		    xw_parse_u32(value, 100000, &policy->maxfail))
			return xw_backend_error(error, -EINVAL,
						"invalid PPP maxfail");
		policy->holdoff = 5;
		value = xw_uci_string(uci, section, "holdoff");
		if (value &&
		    xw_parse_u32(value, 3600, &policy->holdoff))
			return xw_backend_error(error, -EINVAL,
						"invalid PPP holdoff");
		value = xw_uci_string(uci, section, "password");
		if (!value)
			return xw_backend_error(error, -EINVAL,
						"missing UCI option password");
		ret = xw_copy_option(policy->password, sizeof(policy->password),
				     value, false, error, "password");
		if (ret || !xw_valid_opaque_text(policy->password))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "invalid PPP password");
		ret = xw_copy_option(policy->pppoe_ac,
				     sizeof(policy->pppoe_ac),
				     xw_uci_string(uci, section, "ac"),
				     false, error, "ac");
		if (ret)
			return ret;
		ret = xw_copy_option(policy->pppoe_service,
				     sizeof(policy->pppoe_service),
				     xw_uci_string(uci, section, "service"),
				     false, error, "service");
		if (ret ||
		    !xw_valid_opaque_text(policy->pppoe_ac) ||
		    !xw_valid_opaque_text(policy->pppoe_service))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "invalid PPPoE selector");
	}
	if (policy->mode == XW_MODE_IPOE) {
		value = xw_uci_string(uci, section, "macaddr");
		if (value) {
			if (policy->owner != XW_OWNER_VEIP ||
			    xw_parse_mac(value, policy->mac))
				return xw_backend_error(
					error, -EINVAL,
					"macaddr requires VEIP IPoE and a unicast MAC");
			policy->has_mac = true;
		}
		ret = xw_copy_option(policy->clientid,
				     sizeof(policy->clientid),
				     xw_uci_string(uci, section, "clientid"),
				     false, error, "clientid");
		if (ret)
			return ret;
		ret = xw_copy_option(policy->vendorid,
				     sizeof(policy->vendorid),
				     xw_uci_string(uci, section, "vendorid"),
				     false, error, "vendorid");
		if (ret ||
		    !xw_valid_opaque_text(policy->clientid) ||
		    !xw_valid_opaque_text(policy->vendorid))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "invalid DHCP identifier");
		ret = xw_copy_option(policy->hostname,
				     sizeof(policy->hostname),
				     xw_uci_string(uci, section, "hostname"),
				     false, error, "hostname");
		if (ret || !xw_valid_hostname(policy->hostname))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "invalid DHCP hostname");
		ret = xw_uci_bool(uci, section, "broadcast", false,
				  &policy->broadcast, error);
		if (ret)
			return ret;
	}
	if ((policy->mode == XW_MODE_IPOE ||
	     policy->mode == XW_MODE_PPPOE) && policy->ipv6) {
		ret = xw_copy_option(policy->reqprefix,
				     sizeof(policy->reqprefix),
				     xw_uci_string(uci, section, "reqprefix"),
				     false, error, "reqprefix");
		if (ret || !xw_valid_reqprefix(policy->reqprefix))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "invalid IPv6 prefix request");
		ret = xw_copy_option(
			policy->reqaddress,
			sizeof(policy->reqaddress),
			xw_uci_string(uci, section, "reqaddress"),
			false, error, "reqaddress");
		if (ret || !xw_valid_reqaddress(policy->reqaddress))
			return ret ? ret :
				xw_backend_error(
					error, -EINVAL,
					"invalid DHCPv6 address request");
	}
	if (policy->mode == XW_MODE_IPOE ||
	    policy->mode == XW_MODE_PPPOE ||
	    policy->mode == XW_MODE_STATIC) {
		value = xw_uci_string(uci, section, "firewall_zone");
		if (!value || !value[0])
			value = "wan";
		ret = xw_copy_option(policy->firewall_zone,
				     sizeof(policy->firewall_zone), value,
				     true, error, "firewall_zone");
		if (ret || !xw_safe_name(policy->firewall_zone))
			return ret ? ret :
				xw_backend_error(error, -EINVAL,
						 "unsafe firewall zone name");
	}
	if (policy->mode == XW_MODE_STATIC) {
		ret = xw_copy_ip(policy->ipaddr, sizeof(policy->ipaddr),
				 xw_uci_string(uci, section, "ipaddr"),
				 AF_INET, true, false, error, "ipaddr");
		if (ret)
			return ret;
		ret = xw_copy_ip(policy->netmask, sizeof(policy->netmask),
				 xw_uci_string(uci, section, "netmask"),
				 AF_INET, true, false, error, "netmask");
		if (ret)
			return ret;
		if (!xw_valid_ipv4_netmask(policy->netmask))
			return xw_backend_error(error, -EINVAL,
						"IPv4 netmask is not contiguous");
		ret = xw_copy_ip(policy->gateway, sizeof(policy->gateway),
				 xw_uci_string(uci, section, "gateway"),
				 AF_INET, false, false, error, "gateway");
		if (ret)
			return ret;
		ret = xw_copy_ip(policy->ip6addr, sizeof(policy->ip6addr),
				 xw_uci_string(uci, section, "ip6addr"),
				 AF_INET6, false, true, error, "ip6addr");
		if (ret)
			return ret;
		ret = xw_copy_ip(policy->ip6gw, sizeof(policy->ip6gw),
				 xw_uci_string(uci, section, "ip6gw"),
				 AF_INET6, false, false, error, "ip6gw");
		if (ret)
			return ret;
		if (!policy->ipv6 &&
		    (policy->ip6addr[0] || policy->ip6gw[0]))
			return xw_backend_error(
				error, -EINVAL,
				"static IPv6 values require ipv6=1");
	}
	if (policy->mode == XW_MODE_IPOE ||
	    policy->mode == XW_MODE_PPPOE ||
	    policy->mode == XW_MODE_STATIC) {
		ret = xw_load_dns(policy, uci, section, error);
		if (ret)
			return ret;
	}

	backend->policy_count++;
	return 0;
}

static int xw_validate_policy_set(struct xw_openwrt *backend,
				  char error[XW_ERROR_LEN])
{
	size_t left;
	size_t right;

	for (left = 0; left < backend->policy_count; left++) {
		const struct xw_policy *a = &backend->policy[left];

		for (right = left + 1; right < backend->policy_count; right++) {
			const struct xw_policy *b = &backend->policy[right];

			if (!a->auto_bind && !b->auto_bind &&
			    a->service_id == b->service_id)
				return xw_backend_error(
					error, -EEXIST,
					"duplicate or colliding exact service id");
			if (a->auto_bind && b->auto_bind &&
			    a->owner == b->owner && a->port == b->port)
				return xw_backend_error(
					error, -EEXIST,
					"ambiguous auto policy for owner and port");
		}
	}
	return 0;
}

static int xw_validate_firewall_zones(struct xw_openwrt *backend,
				       struct uci_context *uci,
				       char error[XW_ERROR_LEN])
{
	struct uci_package *firewall = NULL;
	size_t index;
	int ret = 0;

	if (uci_load(uci, "firewall", &firewall) != UCI_OK)
		return xw_backend_error(error, -ENOENT,
					"cannot load /etc/config/firewall");
	for (index = 0; index < backend->policy_count; index++) {
		const struct xw_policy *policy = &backend->policy[index];
		struct uci_element *element;
		bool found = false;

		if (policy->mode == XW_MODE_BRIDGE)
			continue;
		uci_foreach_element(&firewall->sections, element) {
			struct uci_section *section = uci_to_section(element);
			const char *name;

			if (strcmp(section->type, "zone"))
				continue;
			name = xw_uci_string(uci, section, "name");
			if (name && !strcmp(name, policy->firewall_zone)) {
				found = true;
				break;
			}
		}
		if (!found) {
			ret = xw_backend_error(error, -ENOENT,
					       "configured firewall zone is absent");
			break;
		}
	}
	uci_unload(uci, firewall);
	return ret;
}

static int xw_load_config(struct xw_openwrt *backend,
			  struct xw_openwrt_config *config,
			  char error[XW_ERROR_LEN])
{
	const char config_path[] = "/etc/config/xpon-wan";
	struct uci_context *uci;
	struct uci_package *package = NULL;
	struct uci_element *element;
	struct stat status;
	bool saw_globals = false;
	int ret = 0;

	memset(config, 0, sizeof(*config));
	snprintf(config->socket_path, sizeof(config->socket_path),
		 "/var/run/xpon-wan/control.sock");
	snprintf(config->snapshot_path, sizeof(config->snapshot_path),
		 "/var/run/xpon-wan/desired.snapshot");
	if (lstat(config_path, &status) || !S_ISREG(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & 07777) != 0600)
		return xw_backend_error(
			error, -EPERM,
			"/etc/config/xpon-wan must be root-owned mode 0600");

	uci = uci_alloc_context();
	if (!uci)
		return xw_backend_error(error, -ENOMEM,
					"cannot allocate UCI context");
	if (uci_load(uci, "xpon-wan", &package) != UCI_OK) {
		ret = xw_backend_error(error, -ENOENT,
				       "cannot load /etc/config/xpon-wan");
		goto out;
	}

	uci_foreach_element(&package->sections, element) {
		struct uci_section *section = uci_to_section(element);

		if (!strcmp(section->type, "globals")) {
			const char *value;

			if (saw_globals) {
				ret = xw_backend_error(error, -EINVAL,
						       "duplicate globals section");
				goto out;
			}
			saw_globals = true;
			ret = xw_uci_bool(uci, section, "enabled", false,
					  &config->enabled, error);
			if (ret)
				goto out;
			value = xw_uci_string(uci, section, "socket");
			if (value && xw_copy_option(config->socket_path,
						    sizeof(config->socket_path),
						    value, true, error,
						    "socket")) {
				ret = -EINVAL;
				goto out;
			}
			value = xw_uci_string(uci, section, "snapshot");
			if (value && xw_copy_option(config->snapshot_path,
						    sizeof(config->snapshot_path),
						    value, true, error,
						    "snapshot")) {
				ret = -EINVAL;
				goto out;
			}
		} else if (!strcmp(section->type, "service")) {
			ret = xw_load_policy(backend, uci, section, error);
			if (ret)
				goto out;
		}
	}
	if (!saw_globals)
		ret = xw_backend_error(error, -EINVAL,
				       "missing globals section");
	if (!ret)
		ret = xw_validate_policy_set(backend, error);
	if (!ret && config->enabled)
		ret = xw_validate_firewall_zones(backend, uci, error);
out:
	if (package)
		xw_clear_uci_secrets(uci, package);
	if (package)
		uci_unload(uci, package);
	uci_free_context(uci);
	return ret;
}

static struct xw_policy *
xw_find_policy(struct xw_openwrt *backend,
	       const struct xw_service *service,
	       char error[XW_ERROR_LEN])
{
	struct xw_policy *selected = NULL;
	size_t index;

	/* An explicit allow-list entry always wins over an auto selector. */
	for (index = 0; index < backend->policy_count; index++) {
		struct xw_policy *policy = &backend->policy[index];

		if (policy->auto_bind || policy->owner != service->owner ||
		    (policy->owner == XW_OWNER_PPTP &&
		     policy->port != service->port) ||
		    policy->service_id != service->service_id)
			continue;
		if (selected) {
			snprintf(error, XW_ERROR_LEN,
				 "ambiguous local policy for %08x",
				 service->service_id);
			return NULL;
		}
		selected = policy;
	}
	if (selected)
		return selected;

	for (index = 0; index < backend->policy_count; index++) {
		struct xw_policy *policy = &backend->policy[index];

		if (!policy->auto_bind || policy->owner != service->owner ||
		    policy->port != service->port ||
		    ((policy->bound || policy->reserved) &&
		     policy->bound_service_id != service->service_id &&
		     policy->reserved_service_id != service->service_id))
			continue;
		if (selected) {
			snprintf(error, XW_ERROR_LEN,
				 "ambiguous auto policy for %08x",
				 service->service_id);
			return NULL;
		}
		selected = policy;
	}
	if (!selected) {
		snprintf(error, XW_ERROR_LEN,
			 "service %08x is not locally allow-listed",
			 service->service_id);
		return NULL;
	}
	if ((!selected->bound ||
	     selected->bound_service_id != service->service_id) &&
	    (!selected->reserved ||
	     selected->reserved_service_id != service->service_id)) {
		snprintf(error, XW_ERROR_LEN,
			 "auto policy is not bound to service %08x",
			 service->service_id);
		return NULL;
	}
	return selected;
}

static int xw_backend_reserve(void *context,
			      const struct xw_snapshot *snapshot,
			      char error[XW_ERROR_LEN])
{
	struct xw_openwrt *backend = context;
	bool reserve[XW_MAX_POLICIES] = {};
	uint32_t service_id[XW_MAX_POLICIES] = {};
	size_t service_index;
	size_t policy_index;

	if (!backend || !snapshot)
		return -EINVAL;
	if (backend->reservation_active)
		return xw_backend_error(error, -EBUSY,
					"local policy reservation is already active");

	for (service_index = 0; service_index < snapshot->service_count;
	     service_index++) {
		const struct xw_service *service =
			&snapshot->service[service_index];
		struct xw_policy *selected = NULL;
		size_t selected_index = 0;

		/* Exact service allow-list entries take precedence over auto. */
		for (policy_index = 0; policy_index < backend->policy_count;
		     policy_index++) {
			struct xw_policy *policy = &backend->policy[policy_index];

			if (policy->auto_bind ||
			    policy->owner != service->owner ||
			    (policy->owner == XW_OWNER_PPTP &&
			     policy->port != service->port) ||
			    policy->service_id != service->service_id)
				continue;
			if (selected)
				return xw_backend_error(
					error, -EEXIST,
					"ambiguous exact local policy");
			selected = policy;
		}
		if (selected)
			continue;

		for (policy_index = 0; policy_index < backend->policy_count;
		     policy_index++) {
			struct xw_policy *policy = &backend->policy[policy_index];

			if (!policy->auto_bind ||
			    policy->owner != service->owner ||
			    policy->port != service->port)
				continue;
			if (selected)
				return xw_backend_error(
					error, -EEXIST,
					"ambiguous auto local policy");
			selected = policy;
			selected_index = policy_index;
		}
		if (!selected)
			return xw_backend_error(
				error, -EACCES,
				"service is not locally allow-listed");
		if (selected->bound) {
			if (selected->bound_service_id != service->service_id)
				return xw_backend_error(
					error, -EACCES,
					"auto policy is bound to another service");
			continue;
		}
		if (reserve[selected_index] &&
		    service_id[selected_index] != service->service_id)
			return xw_backend_error(
				error, -EEXIST,
				"multiple services require one auto policy");
		reserve[selected_index] = true;
		service_id[selected_index] = service->service_id;
	}

	for (policy_index = 0; policy_index < backend->policy_count;
	     policy_index++) {
		backend->policy[policy_index].reserved = reserve[policy_index];
		backend->policy[policy_index].reserved_service_id =
			service_id[policy_index];
	}
	backend->reservation_active = true;
	return 0;
}

static void xw_backend_finish_reservation(void *context, bool publish)
{
	struct xw_openwrt *backend = context;
	size_t index;

	if (!backend || !backend->reservation_active)
		return;
	for (index = 0; index < backend->policy_count; index++) {
		struct xw_policy *policy = &backend->policy[index];

		if (publish && policy->reserved) {
			policy->bound = true;
			policy->bound_service_id = policy->reserved_service_id;
		}
		policy->reserved = false;
		policy->reserved_service_id = 0;
	}
	backend->reservation_active = false;
}

static int xw_rtnl_open(void)
{
	struct sockaddr_nl local = {
		.nl_family = AF_NETLINK,
	};
	struct sockaddr_nl kernel = {
		.nl_family = AF_NETLINK,
		.nl_pid = 0,
	};
	struct timeval timeout = {
		.tv_sec = XW_RTNL_TIMEOUT_MS / 1000,
		.tv_usec = (XW_RTNL_TIMEOUT_MS % 1000) * 1000,
	};
	int file_descriptor;

	file_descriptor = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC,
				 NETLINK_ROUTE);
	if (file_descriptor < 0)
		return -errno;
	if (setsockopt(file_descriptor, SOL_SOCKET, SO_RCVTIMEO,
		       &timeout, sizeof(timeout)) ||
	    setsockopt(file_descriptor, SOL_SOCKET, SO_SNDTIMEO,
		       &timeout, sizeof(timeout))) {
		int ret = -errno;

		close(file_descriptor);
		return ret;
	}
	if (bind(file_descriptor, (struct sockaddr *)&local,
		 sizeof(local)) < 0) {
		int ret = -errno;

		close(file_descriptor);
		return ret;
	}
	/* send(2) needs a connected peer; rtnetlink's kernel peer is pid 0. */
	if (connect(file_descriptor, (struct sockaddr *)&kernel,
		    sizeof(kernel)) < 0) {
		int ret = -errno;

		close(file_descriptor);
		return ret;
	}
	return file_descriptor;
}

static int xw_get_link_details(struct xw_openwrt *backend,
			       unsigned int interface_index,
			       unsigned int *master_index,
			       unsigned int *flags,
			       uint8_t address[ETH_ALEN])
{
	struct {
		struct nlmsghdr header;
		struct ifinfomsg info;
	} request = {
		.header = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
			.nlmsg_type = RTM_GETLINK,
			.nlmsg_flags = NLM_F_REQUEST,
			.nlmsg_seq = 1,
		},
		.info = {
			.ifi_family = AF_UNSPEC,
			.ifi_index = (int)interface_index,
		},
	};
	char buffer[4096];
	struct nlmsghdr *header;
	ssize_t length;
	int file_descriptor;
	int ret = -EIO;
	bool found_address = !address;

	if (master_index)
		*master_index = 0;
	if (flags)
		*flags = 0;
	ret = xw_io_checkpoint(backend, NULL);
	if (ret)
		return ret;
	file_descriptor = xw_rtnl_open();
	if (file_descriptor < 0)
		return file_descriptor;
	if (send(file_descriptor, &request, request.header.nlmsg_len, 0) < 0) {
		ret = -errno;
		goto out;
	}
	length = recv(file_descriptor, buffer, sizeof(buffer), 0);
	if (length < 0) {
		ret = -errno;
		goto out;
	}
	for (header = (struct nlmsghdr *)buffer; NLMSG_OK(header, length);
	     header = NLMSG_NEXT(header, length)) {
		struct ifinfomsg *info;
		struct rtattr *attribute;
		int attribute_length;

		if (header->nlmsg_type == NLMSG_ERROR) {
			const struct nlmsgerr *message = NLMSG_DATA(header);

			ret = message->error ? message->error : 0;
			break;
		}
		if (header->nlmsg_type != RTM_NEWLINK)
			continue;
		info = NLMSG_DATA(header);
		if (info->ifi_index != (int)interface_index)
			continue;
		if (flags)
			*flags = info->ifi_flags;
		attribute = IFLA_RTA(info);
		attribute_length = IFLA_PAYLOAD(header);
		for (; RTA_OK(attribute, attribute_length);
		     attribute = RTA_NEXT(attribute, attribute_length)) {
			if (attribute->rta_type == IFLA_MASTER) {
				if (master_index)
					memcpy(master_index,
					       RTA_DATA(attribute),
					       sizeof(*master_index));
			} else if (attribute->rta_type == IFLA_ADDRESS && address &&
				   RTA_PAYLOAD(attribute) == ETH_ALEN) {
				memcpy(address, RTA_DATA(attribute), ETH_ALEN);
				found_address = true;
			}
		}
		ret = found_address ? 0 : -ENODATA;
		break;
	}
out:
	close(file_descriptor);
	return ret;
}

static int xw_get_link(struct xw_openwrt *backend,
		       unsigned int interface_index,
		       unsigned int *master_index, unsigned int *flags)
{
	return xw_get_link_details(backend, interface_index, master_index,
				   flags, NULL);
}

static int xw_get_mac(struct xw_openwrt *backend,
		      unsigned int interface_index,
		      uint8_t address[ETH_ALEN])
{
	return xw_get_link_details(backend, interface_index, NULL, NULL, address);
}

static int xw_get_master(struct xw_openwrt *backend,
			 unsigned int interface_index,
			 unsigned int *master_index)
{
	return xw_get_link(backend, interface_index, master_index, NULL);
}

static int xw_set_master(struct xw_openwrt *backend,
			 unsigned int interface_index,
			 unsigned int master_index)
{
	struct {
		struct nlmsghdr header;
		struct ifinfomsg info;
		char attributes[RTA_SPACE(sizeof(uint32_t))];
	} request = {
		.header = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
			.nlmsg_type = RTM_SETLINK,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
			.nlmsg_seq = 1,
		},
		.info = {
			.ifi_family = AF_UNSPEC,
			.ifi_index = (int)interface_index,
		},
	};
	struct rtattr *attribute;
	char buffer[4096];
	struct nlmsghdr *header;
	ssize_t length;
	int file_descriptor;
	int ret = -EIO;

	attribute = (struct rtattr *)((char *)&request +
				     NLMSG_ALIGN(request.header.nlmsg_len));
	attribute->rta_type = IFLA_MASTER;
	attribute->rta_len = RTA_LENGTH(sizeof(master_index));
	memcpy(RTA_DATA(attribute), &master_index, sizeof(master_index));
	request.header.nlmsg_len = NLMSG_ALIGN(request.header.nlmsg_len) +
				   RTA_LENGTH(sizeof(master_index));

	ret = xw_io_checkpoint(backend, NULL);
	if (ret)
		return ret;
	file_descriptor = xw_rtnl_open();
	if (file_descriptor < 0)
		return file_descriptor;
	if (send(file_descriptor, &request, request.header.nlmsg_len, 0) < 0) {
		ret = -errno;
		goto out;
	}
	length = recv(file_descriptor, buffer, sizeof(buffer), 0);
	if (length < 0) {
		ret = -errno;
		goto out;
	}
	for (header = (struct nlmsghdr *)buffer; NLMSG_OK(header, length);
	     header = NLMSG_NEXT(header, length)) {
		if (header->nlmsg_type == NLMSG_ERROR) {
			const struct nlmsgerr *message = NLMSG_DATA(header);

			ret = message->error;
			break;
		}
	}
out:
	close(file_descriptor);
	return ret;
}

static int xw_set_admin_state(struct xw_openwrt *backend,
			      unsigned int interface_index, bool up)
{
	struct {
		struct nlmsghdr header;
		struct ifinfomsg info;
	} request = {
		.header = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
			.nlmsg_type = RTM_SETLINK,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
			.nlmsg_seq = 1,
		},
		.info = {
			.ifi_family = AF_UNSPEC,
			.ifi_index = (int)interface_index,
			.ifi_change = IFF_UP,
		},
	};
	char buffer[4096];
	struct nlmsghdr *header;
	ssize_t length;
	int file_descriptor;
	int ret = -EIO;

	if (up)
		request.info.ifi_flags = IFF_UP;
	ret = xw_io_checkpoint(backend, NULL);
	if (ret)
		return ret;
	file_descriptor = xw_rtnl_open();
	if (file_descriptor < 0)
		return file_descriptor;
	if (send(file_descriptor, &request, request.header.nlmsg_len, 0) < 0) {
		ret = -errno;
		goto out;
	}
	length = recv(file_descriptor, buffer, sizeof(buffer), 0);
	if (length < 0) {
		ret = -errno;
		goto out;
	}
	for (header = (struct nlmsghdr *)buffer; NLMSG_OK(header, length);
	     header = NLMSG_NEXT(header, length)) {
		if (header->nlmsg_type == NLMSG_ERROR) {
			const struct nlmsgerr *message = NLMSG_DATA(header);

			ret = message->error;
			break;
		}
	}
out:
	close(file_descriptor);
	return ret;
}

static int xw_set_mac(struct xw_openwrt *backend,
		      unsigned int interface_index,
		      const uint8_t address[ETH_ALEN])
{
	struct {
		struct nlmsghdr header;
		struct ifinfomsg info;
		char attributes[RTA_SPACE(ETH_ALEN)];
	} request = {
		.header = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
			.nlmsg_type = RTM_SETLINK,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
			.nlmsg_seq = 1,
		},
		.info = {
			.ifi_family = AF_UNSPEC,
			.ifi_index = (int)interface_index,
		},
	};
	struct rtattr *attribute;
	char buffer[4096];
	struct nlmsghdr *header;
	ssize_t length;
	int file_descriptor;
	int ret = -EIO;

	attribute = (struct rtattr *)((char *)&request +
				     NLMSG_ALIGN(request.header.nlmsg_len));
	attribute->rta_type = IFLA_ADDRESS;
	attribute->rta_len = RTA_LENGTH(ETH_ALEN);
	memcpy(RTA_DATA(attribute), address, ETH_ALEN);
	request.header.nlmsg_len = NLMSG_ALIGN(request.header.nlmsg_len) +
				   RTA_LENGTH(ETH_ALEN);

	ret = xw_io_checkpoint(backend, NULL);
	if (ret)
		return ret;
	file_descriptor = xw_rtnl_open();
	if (file_descriptor < 0)
		return file_descriptor;
	if (send(file_descriptor, &request, request.header.nlmsg_len, 0) < 0) {
		ret = -errno;
		goto out;
	}
	length = recv(file_descriptor, buffer, sizeof(buffer), 0);
	if (length < 0) {
		ret = -errno;
		goto out;
	}
	for (header = (struct nlmsghdr *)buffer; NLMSG_OK(header, length);
	     header = NLMSG_NEXT(header, length)) {
		if (header->nlmsg_type == NLMSG_ERROR) {
			const struct nlmsgerr *message = NLMSG_DATA(header);

			ret = message->error;
			break;
		}
	}
out:
	close(file_descriptor);
	return ret;
}

static int xw_base_mac(struct xw_openwrt *backend,
		       uint8_t address[ETH_ALEN])
{
	unsigned int interface_index = if_nametoindex("pon");

	if (!interface_index)
		return -ENODEV;
	return xw_get_mac(backend, interface_index, address);
}

static int xw_apply_policy_mac(struct xw_openwrt *backend,
			       const struct xw_service *service,
			       const struct xw_policy *policy,
			       char error[XW_ERROR_LEN])
{
	uint8_t current[ETH_ALEN];
	unsigned int interface_index;
	int ret;

	if (!policy->has_mac)
		return 0;
	interface_index = if_nametoindex(service->device);
	if (!interface_index)
		return xw_backend_error(error, -ENODEV,
					"service netdev is absent");
	ret = xw_get_mac(backend, interface_index, current);
	if (!ret && !memcmp(current, policy->mac, ETH_ALEN))
		return 0;
	if (ret)
		return xw_backend_error(error, ret,
					"cannot inspect service MAC");
	ret = xw_set_mac(backend, interface_index, policy->mac);
	if (!ret)
		ret = xw_get_mac(backend, interface_index, current);
	if (ret || memcmp(current, policy->mac, ETH_ALEN))
		return xw_backend_error(error, ret ? ret : -EIO,
					"cannot apply local IPoE MAC");
	return 0;
}

static int xw_restore_base_mac(struct xw_openwrt *backend,
			       unsigned int interface_index)
{
	uint8_t base[ETH_ALEN];
	uint8_t current[ETH_ALEN];
	int ret;

	ret = xw_base_mac(backend, base);
	if (ret)
		return ret;
	ret = xw_get_mac(backend, interface_index, current);
	if (ret)
		return ret;
	if (memcmp(current, base, ETH_ALEN)) {
		ret = xw_set_mac(backend, interface_index, base);
		if (ret)
			return ret;
		ret = xw_get_mac(backend, interface_index, current);
		if (ret)
			return ret;
	}
	return memcmp(current, base, ETH_ALEN) ? -EIO : 0;
}

static int xw_validate_bridge(struct xw_openwrt *backend,
			      const struct xw_policy *policy,
			      char error[XW_ERROR_LEN])
{
	unsigned int bridge_index = if_nametoindex(policy->bridge);
	char path[sizeof("/sys/class/net//bridge") + IFNAMSIZ];
	struct stat status;

	if (!bridge_index)
		return xw_backend_error(error, -ENODEV,
					"configured bridge does not exist");
	snprintf(path, sizeof(path), "/sys/class/net/%s/bridge",
		 policy->bridge);
	if (stat(path, &status) || !S_ISDIR(status.st_mode))
		return xw_backend_error(error, -ENODEV,
					"configured bridge is not a Linux bridge");
	if (policy->owner == XW_OWNER_PPTP) {
		unsigned int lan_index = if_nametoindex(policy->lan);
		unsigned int master_index;
		int ret;

		if (!lan_index)
			return xw_backend_error(error, -ENODEV,
						"allow-listed LAN does not exist");
		ret = xw_get_master(backend, lan_index, &master_index);
		if (ret)
			return xw_backend_error(error, ret,
						"cannot inspect LAN bridge");
		if (master_index != bridge_index)
			return xw_backend_error(error, -EPERM,
						"LAN is not in configured bridge");
	}
	return 0;
}

static int xw_backend_validate(void *context,
			       const struct xw_service *service,
			       char error[XW_ERROR_LEN])
{
	struct xw_openwrt *backend = context;
	const struct xw_policy *policy =
		xw_find_policy(backend, service, error);
	const char *proto;
	char interface[XW_NAME_LEN];
	char exact_tag[XW_TAG_LEN];
	unsigned int interface_index;
	int ret;

	if (!policy)
		return -EACCES;
	if (policy->mode == XW_MODE_BRIDGE) {
		unsigned int bridge_index;
		unsigned int master_index = 0;

		ret = xw_validate_bridge(backend, policy, error);
		if (ret)
			return ret;
		interface_index = if_nametoindex(service->device);
		if (!interface_index)
			return 0;
		bridge_index = if_nametoindex(policy->bridge);
		ret = xw_get_master(backend, interface_index, &master_index);
		if (ret)
			return xw_backend_error(error, ret,
						"cannot inspect bridged service netdev");
		if (master_index && master_index != bridge_index)
			return xw_backend_error(
				error, -EBUSY,
				"service netdev belongs to another bridge");
		return 0;
	}
	interface_index = if_nametoindex(service->device);
	if (interface_index) {
		unsigned int master_index = 0;

		ret = xw_get_master(backend, interface_index, &master_index);
		if (ret)
			return xw_backend_error(error, ret,
						"cannot inspect routed service netdev");
		if (master_index)
			return xw_backend_error(
				error, -EBUSY,
				"routed service netdev is attached to a bridge");
	}
	if (!backend->netifd_ids_valid)
		return xw_backend_error(error, -ENODEV,
					"netifd ubus object is unavailable");
	proto = policy->mode == XW_MODE_IPOE ? "dhcp" :
		policy->mode == XW_MODE_STATIC ? "static" : "pppoe";
	snprintf(interface, sizeof(interface), "xw%08x",
		 service->service_id);
	xw_exact_tag(exact_tag, service->service_id, "main", proto);
	ret = xw_dynamic_exists(backend, interface, service->device, proto,
				policy->firewall_zone, exact_tag, NULL);
	if (ret < 0)
		return xw_backend_error(error, ret,
					"dynamic interface name collision");
	if ((policy->mode == XW_MODE_IPOE ||
	     policy->mode == XW_MODE_PPPOE) && policy->ipv6) {
		snprintf(interface, sizeof(interface), "xw%08x6",
			 service->service_id);
		xw_exact_tag(exact_tag, service->service_id, "v6", "dhcpv6");
		/*
		 * The child is bound to @xwXXXXXXXX.  Before the parent reaches UP,
		 * netifd intentionally omits the resolved runtime device from status;
		 * ownership, protocol, zone and the exact child tag are the stable
		 * identity at PREPARE time.
		 */
		ret = xw_dynamic_exists(backend, interface, NULL, "dhcpv6",
					policy->firewall_zone, exact_tag, NULL);
		if (ret < 0)
			return xw_backend_error(
				error, ret, "DHCPv6 interface name collision");
	}
	return 0;
}

enum {
	XW_STATUS_DEVICE,
	XW_STATUS_L3_DEVICE,
	XW_STATUS_PROTO,
	XW_STATUS_DYNAMIC,
	XW_STATUS_UP,
	XW_STATUS_PENDING,
	XW_STATUS_AVAILABLE,
	XW_STATUS_AUTOSTART,
	XW_STATUS_ZONE,
	XW_STATUS_TAGS,
	__XW_STATUS_MAX,
};

static const struct blobmsg_policy xw_status_policy[__XW_STATUS_MAX] = {
	[XW_STATUS_DEVICE] = { .name = "device", .type = BLOBMSG_TYPE_STRING },
	[XW_STATUS_L3_DEVICE] = {
		.name = "l3_device", .type = BLOBMSG_TYPE_STRING,
	},
	[XW_STATUS_PROTO] = { .name = "proto", .type = BLOBMSG_TYPE_STRING },
	[XW_STATUS_DYNAMIC] = { .name = "dynamic", .type = BLOBMSG_TYPE_BOOL },
	[XW_STATUS_UP] = { .name = "up", .type = BLOBMSG_TYPE_BOOL },
	[XW_STATUS_PENDING] = { .name = "pending", .type = BLOBMSG_TYPE_BOOL },
	[XW_STATUS_AVAILABLE] = {
		.name = "available", .type = BLOBMSG_TYPE_BOOL,
	},
	[XW_STATUS_AUTOSTART] = {
		.name = "autostart", .type = BLOBMSG_TYPE_BOOL,
	},
	[XW_STATUS_ZONE] = { .name = "zone", .type = BLOBMSG_TYPE_STRING },
	[XW_STATUS_TAGS] = { .name = "tags", .type = BLOBMSG_TYPE_ARRAY },
};

struct xw_status_result {
	char device[IFNAMSIZ];
	char l3_device[IFNAMSIZ];
	char proto[XW_NAME_LEN];
	char zone[XW_NAME_LEN];
	const char *expected_tag;
	bool dynamic;
	bool owned;
	bool exact_owned;
	bool up;
	bool pending;
	bool available;
	bool autostart;
	bool valid_reply;
};

enum {
	XW_DUMP_INTERFACES,
	__XW_DUMP_MAX,
};

static const struct blobmsg_policy xw_dump_policy[__XW_DUMP_MAX] = {
	[XW_DUMP_INTERFACES] = {
		.name = "interface",
		.type = BLOBMSG_TYPE_ARRAY,
	},
};

enum {
	XW_DUMP_NAME,
	XW_DUMP_DYNAMIC,
	XW_DUMP_TAGS,
	__XW_DUMP_ENTRY_MAX,
};

static const struct blobmsg_policy
xw_dump_entry_policy[__XW_DUMP_ENTRY_MAX] = {
	[XW_DUMP_NAME] = {
		.name = "interface",
		.type = BLOBMSG_TYPE_STRING,
	},
	[XW_DUMP_DYNAMIC] = {
		.name = "dynamic",
		.type = BLOBMSG_TYPE_BOOL,
	},
	[XW_DUMP_TAGS] = {
		.name = "tags",
		.type = BLOBMSG_TYPE_ARRAY,
	},
};

struct xw_owned_result {
	char name[XW_MAX_OWNED_DYNAMIC][XW_NAME_LEN];
	size_t count;
	bool overflow;
	bool valid_reply;
};

static void xw_status_callback(struct ubus_request *request, int type,
			       struct blob_attr *message)
{
	struct xw_status_result *result = request->priv;
	struct blob_attr *table[__XW_STATUS_MAX] = {};
	struct blob_attr *tag;
	int remaining;

	(void)type;
	if (blobmsg_parse(xw_status_policy, __XW_STATUS_MAX, table,
			  blob_data(message), blob_len(message)))
		return;
	result->valid_reply = true;
	if (table[XW_STATUS_DEVICE])
		snprintf(result->device, sizeof(result->device), "%s",
			 blobmsg_get_string(table[XW_STATUS_DEVICE]));
	if (table[XW_STATUS_L3_DEVICE])
		snprintf(result->l3_device, sizeof(result->l3_device), "%s",
			 blobmsg_get_string(table[XW_STATUS_L3_DEVICE]));
	if (table[XW_STATUS_PROTO])
		snprintf(result->proto, sizeof(result->proto), "%s",
			 blobmsg_get_string(table[XW_STATUS_PROTO]));
	if (table[XW_STATUS_DYNAMIC])
		result->dynamic = blobmsg_get_bool(table[XW_STATUS_DYNAMIC]);
	if (table[XW_STATUS_UP])
		result->up = blobmsg_get_bool(table[XW_STATUS_UP]);
	if (table[XW_STATUS_PENDING])
		result->pending = blobmsg_get_bool(table[XW_STATUS_PENDING]);
	if (table[XW_STATUS_AVAILABLE])
		result->available = blobmsg_get_bool(table[XW_STATUS_AVAILABLE]);
	if (table[XW_STATUS_AUTOSTART])
		result->autostart = blobmsg_get_bool(table[XW_STATUS_AUTOSTART]);
	if (table[XW_STATUS_ZONE])
		snprintf(result->zone, sizeof(result->zone), "%s",
			 blobmsg_get_string(table[XW_STATUS_ZONE]));
	if (!table[XW_STATUS_TAGS])
		return;
	blobmsg_for_each_attr(tag, table[XW_STATUS_TAGS], remaining) {
		const char *value;

		if (blobmsg_type(tag) != BLOBMSG_TYPE_STRING)
			continue;
		value = blobmsg_get_string(tag);
		if (!strcmp(value, XW_NETIFD_TAG))
			result->owned = true;
		if (result->expected_tag && !strcmp(value, result->expected_tag))
			result->exact_owned = true;
	}
}

static bool xw_tags_owned(struct blob_attr *tags)
{
	struct blob_attr *tag;
	int remaining;

	if (!tags)
		return false;
	blobmsg_for_each_attr(tag, tags, remaining) {
		if (blobmsg_type(tag) == BLOBMSG_TYPE_STRING &&
		    !strcmp(blobmsg_get_string(tag), XW_NETIFD_TAG))
			return true;
	}
	return false;
}

static void xw_dump_callback(struct ubus_request *request, int type,
			     struct blob_attr *message)
{
	struct xw_owned_result *result = request->priv;
	struct blob_attr *top[__XW_DUMP_MAX] = {};
	struct blob_attr *entry;
	int remaining;

	(void)type;
	if (blobmsg_parse(xw_dump_policy, __XW_DUMP_MAX, top,
			  blob_data(message), blob_len(message)))
		return;
	if (!top[XW_DUMP_INTERFACES])
		return;
	result->valid_reply = true;
	blobmsg_for_each_attr(entry, top[XW_DUMP_INTERFACES], remaining) {
		struct blob_attr *field[__XW_DUMP_ENTRY_MAX] = {};
		const char *name;

		if (blobmsg_type(entry) != BLOBMSG_TYPE_TABLE)
			continue;
		blobmsg_parse(xw_dump_entry_policy, __XW_DUMP_ENTRY_MAX,
			      field, blobmsg_data(entry), blobmsg_len(entry));
		if (!field[XW_DUMP_NAME] || !field[XW_DUMP_DYNAMIC] ||
		    !blobmsg_get_bool(field[XW_DUMP_DYNAMIC]) ||
		    !xw_tags_owned(field[XW_DUMP_TAGS]))
			continue;
		name = blobmsg_get_string(field[XW_DUMP_NAME]);
		if (!xw_safe_name(name))
			continue;
		if (result->count == XW_MAX_OWNED_DYNAMIC) {
			result->overflow = true;
			continue;
		}
		snprintf(result->name[result->count],
			 sizeof(result->name[result->count]), "%s", name);
		result->count++;
	}
}

static int xw_interface_status(struct xw_openwrt *backend,
			       const char *interface,
			       struct xw_status_result *result)
{
	struct blob_buf selector = {};
	int ret;

	if (!backend->netifd_ids_valid)
		return -ENODEV;
	blob_buf_init(&selector, 0);
	blobmsg_add_string(&selector, "interface", interface);
	ret = xw_io_checkpoint(backend, NULL);
	if (!ret)
		ret = ubus_invoke(backend->ubus, backend->interface_object_id,
				  "status", selector.head, xw_status_callback,
				  result, XW_UBUS_TIMEOUT_MS);
	blob_buf_free(&selector);
	if (ret == UBUS_STATUS_INVALID_ARGUMENT ||
	    ret == UBUS_STATUS_NOT_FOUND)
		return 0;
	if (ret)
		return ret < 0 ? ret : -EIO;
	return result->valid_reply ? 1 : -EPROTO;
}

static int xw_dynamic_exists(struct xw_openwrt *backend,
			     const char *interface,
			     const char *device,
			     const char *proto,
			     const char *zone,
			     const char *exact_tag,
			     struct xw_status_result *status_out)
{
	struct xw_status_result result = {
		.expected_tag = exact_tag,
	};
	int ret;

	ret = xw_interface_status(backend, interface, &result);
	if (ret != 1)
		return ret;
	ret = result.valid_reply && result.dynamic && result.owned &&
	      (!exact_tag || result.exact_owned) &&
	      result.proto[0] && !strcmp(result.proto, proto) &&
	      (!device || (result.device[0] && !strcmp(result.device, device))) &&
	      (!zone || (result.zone[0] && !strcmp(result.zone, zone))) ?
	      1 : -EEXIST;
	if (status_out) {
		result.expected_tag = NULL;
		*status_out = result;
	}
	return ret;
}

static int xw_add_dhcpv6(struct xw_openwrt *backend,
			  const struct xw_service *service,
			  const struct xw_policy *policy, uint32_t object_id,
			  char error[XW_ERROR_LEN])
{
	struct blob_buf message = {};
	char interface[XW_NAME_LEN];
	char parent[XW_NAME_LEN];
	char exact_tag[XW_TAG_LEN];
	void *tags;
	int ret;

	snprintf(interface, sizeof(interface), "xw%08x6",
		 service->service_id);
	snprintf(parent, sizeof(parent), "@xw%08x", service->service_id);
	xw_exact_tag(exact_tag, service->service_id, "v6", "dhcpv6");
	ret = xw_dynamic_exists(backend, interface, NULL, "dhcpv6",
				policy->firewall_zone, exact_tag, NULL);
	if (ret == 1)
		return 0;
	if (ret < 0)
		return xw_backend_error(error, ret,
					"DHCPv6 interface name collision");

	blob_buf_init(&message, 0);
	blobmsg_add_string(&message, "name", interface);
	blobmsg_add_string(&message, "proto", "dhcpv6");
	blobmsg_add_string(&message, "device", parent);
	blobmsg_add_u8(&message, "auto", false);
	tags = blobmsg_open_array(&message, "tags");
	blobmsg_add_string(&message, NULL, XW_NETIFD_TAG);
	blobmsg_add_string(&message, NULL, exact_tag);
	blobmsg_close_array(&message, tags);
	blobmsg_add_u32(&message, "carrier_loss_delay", 0);
	blobmsg_add_string(&message, "zone", policy->firewall_zone);
	blobmsg_add_u32(&message, "metric", policy->metric);
	blobmsg_add_u8(&message, "peerdns", policy->peerdns);
	blobmsg_add_u8(&message, "defaultroute", policy->defaultroute);
	blobmsg_add_u8(&message, "delegate", policy->delegate);
	if (policy->reqaddress[0])
		blobmsg_add_string(&message, "reqaddress",
				   policy->reqaddress);
	if (policy->reqprefix[0])
		blobmsg_add_string(&message, "reqprefix",
				   policy->reqprefix);
	ret = xw_io_checkpoint(backend, error);
	if (!ret)
		ret = ubus_invoke(backend->ubus, object_id, "add_dynamic",
			  message.head, NULL, NULL, XW_UBUS_TIMEOUT_MS);
	xw_blob_buf_clear(&message);
	blob_buf_free(&message);
	if (ret == -ETIMEDOUT)
		return ret;
	return ret ? xw_backend_error(error, -EIO,
				      "netifd DHCPv6 add_dynamic failed") : 0;
}

static int xw_dynamic_up(struct xw_openwrt *backend, const char *interface,
			 char error[XW_ERROR_LEN])
{
	struct blob_buf selector = {};
	int ret;

	if (!backend->netifd_ids_valid)
		return xw_backend_error(error, -ENODEV,
					"netifd interface object is unavailable");
	blob_buf_init(&selector, 0);
	blobmsg_add_string(&selector, "interface", interface);
	ret = xw_io_checkpoint(backend, error);
	if (!ret)
		ret = ubus_invoke(backend->ubus, backend->interface_object_id,
				  "up", selector.head, NULL, NULL,
				  XW_UBUS_TIMEOUT_MS);
	blob_buf_free(&selector);
	if (ret == UBUS_STATUS_INVALID_ARGUMENT ||
	    ret == UBUS_STATUS_NOT_FOUND)
		return xw_backend_error(error, -ENOENT,
					"dynamic interface disappeared before publish");
	if (ret == -ETIMEDOUT)
		return ret;
	return ret ? xw_backend_error(error, -EIO,
				      "netifd interface publish failed") : 0;
}

static int xw_dynamic_arm(struct xw_openwrt *backend,
			  const char *interface, const char *device,
			  const char *proto, const char *zone,
			  const char *exact_tag, bool allow_parent_wait,
			  char error[XW_ERROR_LEN])
{
	struct xw_status_result status = {};
	int ret;

	ret = xw_dynamic_up(backend, interface, error);
	if (ret)
		return ret;
	/*
	 * netifd deliberately returns success for `up` on an unavailable @parent
	 * alias.  Its durable result is autostart=true; the child is started by
	 * the parent's IFEV_UP later.  Re-read status so COMMIT cannot acknowledge
	 * a lost object or an `up` request which did not arm that dependency.
	 */
	ret = xw_dynamic_exists(backend, interface, device, proto, zone,
				exact_tag, &status);
	if (ret != 1 || !status.autostart ||
	    (!allow_parent_wait && !status.up && !status.pending))
		return xw_backend_error(error, ret < 0 ? ret : -EIO,
					"netifd interface was not armed");
	return 0;
}

static int xw_add_dynamic(struct xw_openwrt *backend,
			  const struct xw_service *service,
			  const struct xw_policy *policy,
			  char error[XW_ERROR_LEN])
{
	struct blob_buf message = {};
	const char *proto = policy->mode == XW_MODE_IPOE ? "dhcp" :
			    policy->mode == XW_MODE_STATIC ? "static" : "pppoe";
	char interface[XW_NAME_LEN];
	char exact_tag[XW_TAG_LEN];
	bool main_exists;
	void *tags;
	int ret;

	snprintf(interface, sizeof(interface), "xw%08x",
		 service->service_id);
	xw_exact_tag(exact_tag, service->service_id, "main", proto);
	ret = xw_dynamic_exists(backend, interface, service->device, proto,
				policy->firewall_zone, exact_tag, NULL);
	if (ret < 0)
		return xw_backend_error(error, ret,
					"dynamic interface name collision");
	main_exists = ret == 1;
	if (!backend->netifd_ids_valid)
		return xw_backend_error(error, -ENODEV,
					"netifd ubus object is unavailable");

	if (!main_exists) {
		blob_buf_init(&message, 0);
		blobmsg_add_string(&message, "name", interface);
		blobmsg_add_string(&message, "proto", proto);
		blobmsg_add_string(&message, "device", service->device);
		blobmsg_add_u8(&message, "auto", false);
		tags = blobmsg_open_array(&message, "tags");
		blobmsg_add_string(&message, NULL, XW_NETIFD_TAG);
		blobmsg_add_string(&message, NULL, exact_tag);
		blobmsg_close_array(&message, tags);
		blobmsg_add_u32(&message, "carrier_loss_delay", 0);
		blobmsg_add_u32(&message, "metric", policy->metric);
		blobmsg_add_u8(&message, "peerdns", policy->peerdns);
		blobmsg_add_u8(&message, "defaultroute",
			       policy->defaultroute);
		if (policy->has_mtu)
			blobmsg_add_u32(&message, "mtu", policy->mtu);
		blobmsg_add_string(&message, "zone", policy->firewall_zone);
		if (policy->mode == XW_MODE_PPPOE) {
			blobmsg_add_string(&message, "username",
					   policy->username);
			blobmsg_add_string(&message, "password",
					   policy->password);
			blobmsg_add_string(&message, "ipv6",
					   policy->ipv6 ? "1" : "0");
			blobmsg_add_string(&message, "keepalive",
					   policy->keepalive);
			blobmsg_add_u8(&message, "persist",
				       policy->persist);
			blobmsg_add_u32(&message, "maxfail",
					policy->maxfail);
			blobmsg_add_u32(&message, "holdoff",
					policy->holdoff);
			if (policy->pppoe_ac[0])
				blobmsg_add_string(&message, "ac",
						   policy->pppoe_ac);
			if (policy->pppoe_service[0])
				blobmsg_add_string(&message, "service",
						   policy->pppoe_service);
		} else if (policy->mode == XW_MODE_IPOE) {
			blobmsg_add_u8(&message, "broadcast",
				       policy->broadcast);
			if (policy->clientid[0])
				blobmsg_add_string(&message, "clientid",
						   policy->clientid);
			if (policy->vendorid[0])
				blobmsg_add_string(&message, "vendorid",
						   policy->vendorid);
			if (policy->hostname[0])
				blobmsg_add_string(&message, "hostname",
						   policy->hostname);
		} else if (policy->mode == XW_MODE_STATIC) {
			void *dns;
			void *addresses;
			char ip4cidr[INET_ADDRSTRLEN + 4U];
			size_t index;

			snprintf(ip4cidr, sizeof(ip4cidr), "%s/%u",
				 policy->ipaddr,
				 xw_ipv4_prefix_length(policy->netmask));
			addresses = blobmsg_open_array(&message, "ipaddr");
			blobmsg_add_string(&message, NULL, ip4cidr);
			blobmsg_close_array(&message, addresses);
			if (policy->gateway[0])
				blobmsg_add_string(&message, "gateway",
						   policy->gateway);
			if (policy->ip6addr[0]) {
				addresses = blobmsg_open_array(&message,
							       "ip6addr");
				blobmsg_add_string(&message, NULL,
						   policy->ip6addr);
				blobmsg_close_array(&message, addresses);
			}
			if (policy->ip6gw[0])
				blobmsg_add_string(&message, "ip6gw",
						   policy->ip6gw);
			dns = blobmsg_open_array(&message, "dns");
			for (index = 0; index < policy->dns_count; index++)
				blobmsg_add_string(&message, NULL,
						   policy->dns[index]);
			blobmsg_close_array(&message, dns);
		}
		if (policy->mode != XW_MODE_STATIC && policy->dns_count) {
			void *dns = blobmsg_open_array(&message, "dns");
			size_t index;

			for (index = 0; index < policy->dns_count; index++)
				blobmsg_add_string(&message, NULL,
						   policy->dns[index]);
			blobmsg_close_array(&message, dns);
		}
		ret = xw_io_checkpoint(backend, error);
		if (!ret)
			ret = ubus_invoke(backend->ubus,
					  backend->network_object_id, "add_dynamic",
				  message.head, NULL, NULL,
				  XW_UBUS_TIMEOUT_MS);
		xw_blob_buf_clear(&message);
		blob_buf_free(&message);
		if (ret == -ETIMEDOUT)
			return ret;
		if (ret)
			return xw_backend_error(error, -EIO,
						"netifd add_dynamic failed");
	}

	if ((policy->mode == XW_MODE_IPOE ||
	     policy->mode == XW_MODE_PPPOE) && policy->ipv6) {
		ret = xw_add_dhcpv6(backend, service, policy,
					 backend->network_object_id, error);
		if (ret)
			return ret;
		/* Arm the alias child first; it waits for the parent l3 device. */
		snprintf(interface, sizeof(interface), "xw%08x6",
			 service->service_id);
		xw_exact_tag(exact_tag, service->service_id, "v6", "dhcpv6");
		ret = xw_dynamic_arm(backend, interface, NULL, "dhcpv6",
				     policy->firewall_zone, exact_tag, true,
				     error);
		if (ret)
			return ret;
	}
	snprintf(interface, sizeof(interface), "xw%08x",
		 service->service_id);
	xw_exact_tag(exact_tag, service->service_id, "main", proto);
	return xw_dynamic_arm(backend, interface, service->device, proto,
			      policy->firewall_zone, exact_tag, false, error);
}

static int xw_remove_dynamic_name(struct xw_openwrt *backend,
				  const char *interface,
				  const char *exact_tag)
{
	struct blob_buf selector = {};
	struct xw_status_result result = {
		.expected_tag = exact_tag,
	};
	int ret;

	ret = xw_interface_status(backend, interface, &result);
	if (!ret)
		return 0;
	if (ret < 0)
		return ret;
	if (!result.valid_reply || !result.dynamic || !result.owned ||
	    (exact_tag && !result.exact_owned)) {
		ret = -EPERM;
		goto done;
	}
	/* From this point a remove request may be accepted by netifd.  Reserve
	 * enough time to prove that the object disappeared before mutating it. */
	ret = xw_io_checkpoint_for(backend, XW_REMOVE_MUTATION_BOUND_MS, NULL);
	if (ret)
		goto done;
	blob_buf_init(&selector, 0);
	blobmsg_add_string(&selector, "interface", interface);
	ret = xw_io_checkpoint(backend, NULL);
	if (!ret)
		ret = ubus_invoke(backend->ubus,
				  backend->interface_object_id, "remove",
				  selector.head, NULL, NULL,
				  XW_REMOVE_UBUS_TIMEOUT_MS);
	blob_buf_free(&selector);
	if (ret == -ETIMEDOUT)
		goto done;
	if (!ret || ret == UBUS_STATUS_INVALID_ARGUMENT ||
	    ret == UBUS_STATUS_NOT_FOUND) {
		struct timespec delay = {
			.tv_sec = 0,
			.tv_nsec = XW_REMOVE_POLL_MS * 1000000L,
		};
		struct timespec now;
		int64_t deadline;

		if (clock_gettime(CLOCK_MONOTONIC, &now)) {
			ret = -errno;
			goto done;
		}
		deadline = (int64_t)now.tv_sec * 1000 +
			   now.tv_nsec / 1000000 + XW_REMOVE_TIMEOUT_MS;
		for (;;) {
			ret = xw_io_checkpoint(backend, NULL);
			if (ret)
				break;
			memset(&result, 0, sizeof(result));
			result.expected_tag = exact_tag;
			ret = xw_interface_status(backend, interface, &result);
			if (!ret) {
				ret = 0;
				break;
			}
			if (ret < 0)
				break;
			if (!result.dynamic || !result.owned ||
			    (exact_tag && !result.exact_owned)) {
				ret = -EPERM;
				break;
			}
			if (clock_gettime(CLOCK_MONOTONIC, &now)) {
				ret = -errno;
				break;
			}
			if ((int64_t)now.tv_sec * 1000 +
			    now.tv_nsec / 1000000 >= deadline) {
				ret = -ETIMEDOUT;
				break;
			}
			while (nanosleep(&delay, &delay) && errno == EINTR)
				;
			delay.tv_sec = 0;
			delay.tv_nsec = XW_REMOVE_POLL_MS * 1000000L;
		}
	} else {
		ret = -EIO;
	}
done:
	return ret;
}

static int xw_request_remove_owned_name(struct xw_openwrt *backend,
					const char *interface)
{
	struct xw_status_result result = {};
	struct blob_buf selector = {};
	int ret;

	/* The preceding dump is only a candidate list.  Recheck ownership by
	 * name immediately before removal so an ifname reuse cannot delete a
	 * foreign dynamic interface.  Disappearance is verified by the next
	 * namespace-wide dump, allowing all removals in a pass to drain in
	 * parallel inside netifd. */
	ret = xw_interface_status(backend, interface, &result);
	if (!ret)
		return 0;
	if (ret < 0)
		return ret;
	if (!result.valid_reply || !result.dynamic || !result.owned)
		return -EPERM;
	ret = xw_io_checkpoint_for(backend, XW_CLEANUP_REMOVE_BOUND_MS, NULL);
	if (ret)
		return ret;
	blob_buf_init(&selector, 0);
	blobmsg_add_string(&selector, "interface", interface);
	ret = xw_io_checkpoint(backend, NULL);
	if (!ret)
		ret = ubus_invoke(backend->ubus,
				  backend->interface_object_id, "remove",
				  selector.head, NULL, NULL,
				  XW_REMOVE_UBUS_TIMEOUT_MS);
	blob_buf_free(&selector);
	if (!ret || ret == UBUS_STATUS_INVALID_ARGUMENT ||
	    ret == UBUS_STATUS_NOT_FOUND)
		return 0;
	return ret == -ETIMEDOUT ? ret : -EIO;
}

static int xw_owned_name_compare(const void *left, const void *right)
{
	const char *a = left;
	const char *b = right;
	bool a_child = strlen(a) > 10;
	bool b_child = strlen(b) > 10;

	if (a_child != b_child)
		return a_child ? -1 : 1;
	return strcmp(a, b);
}

static bool xw_owned_name_recorded(
	const char names[XW_MAX_OWNED_DYNAMIC][XW_NAME_LEN], size_t count,
	const char *name)
{
	size_t index;

	for (index = 0; index < count; index++)
		if (!strcmp(names[index], name))
			return true;
	return false;
}

int xw_openwrt_cleanup_owned(struct xw_openwrt *backend,
				     char error[XW_ERROR_LEN])
{
	char requested[XW_MAX_OWNED_DYNAMIC][XW_NAME_LEN] = {};
	struct if_nameindex *interfaces;
	struct if_nameindex *entry;
	size_t requested_count = 0;
	unsigned int pass;
	bool cleanup_drained = false;
	size_t index;
	int first_error = 0;
	int ret;

	if (!backend)
		return -EINVAL;
	if (!backend->netifd_ids_valid)
		return xw_backend_error(error, -ENODEV,
					"netifd interface dump is unavailable");
	for (pass = 0; pass < XW_MAX_CLEANUP_PASSES; pass++) {
		struct xw_owned_result owned = {};

		ret = xw_io_checkpoint(backend, error);
		if (!ret)
			ret = ubus_invoke(backend->ubus,
					  backend->interface_object_id, "dump", NULL,
				  xw_dump_callback, &owned, XW_UBUS_TIMEOUT_MS);
		if (ret == -ETIMEDOUT)
			return ret;
		if (ret)
			return xw_backend_error(
				error, -EIO,
				"cannot enumerate dynamic interfaces");
		if (!owned.valid_reply)
			return xw_backend_error(
				error, -EPROTO,
				"invalid netifd interface dump");
		if (!owned.count) {
			cleanup_drained = true;
			break;
		}
		qsort(owned.name, owned.count, sizeof(owned.name[0]),
		      xw_owned_name_compare);
		for (index = 0; index < owned.count; index++) {
			if (xw_owned_name_recorded(requested, requested_count,
						   owned.name[index]))
				continue;
			ret = xw_request_remove_owned_name(backend,
						       owned.name[index]);
			if (ret) {
				if (!first_error)
					first_error = ret;
				continue;
			}
			if (requested_count == XW_MAX_OWNED_DYNAMIC) {
				first_error = -E2BIG;
				continue;
			}
			snprintf(requested[requested_count],
				 sizeof(requested[requested_count]), "%s",
				 owned.name[index]);
			requested_count++;
		}
		if (first_error)
			break;
		{
			struct timespec delay = {
				.tv_nsec = XW_CLEANUP_POLL_MS * 1000000L,
			};

			while (nanosleep(&delay, &delay) && errno == EINTR)
				;
		}
	}
	if (!first_error && !cleanup_drained)
		first_error = -E2BIG;
	/*
	 * Bridge handoffs do not have a netifd object to tag.  Their kernel
	 * netdev name is nevertheless a closed producer contract.  On every
	 * daemon start, detach and administratively close all such devices;
	 * xpond must replay a verified epoch/generation before reopening one.
	 */
	interfaces = if_nameindex();
	if (!interfaces && !first_error)
		first_error = -(errno ? errno : ENOMEM);
	for (entry = interfaces; entry && entry->if_index; entry++) {
		unsigned int interface_index;
		unsigned int master = 0;

		if (!xw_service_device_name(entry->if_name))
			continue;
		/* Re-resolve the snapshot name before mutating; ifindex can be reused. */
		interface_index = if_nametoindex(entry->if_name);
		if (!interface_index)
			continue;
		ret = xw_get_master(backend, interface_index, &master);
		if (!ret && master)
			ret = xw_set_master(backend, interface_index, 0);
		if (!ret)
			ret = xw_set_admin_state(backend, interface_index, false);
		if (!ret)
			ret = xw_restore_base_mac(backend, interface_index);
		if (!ret) {
			unsigned int flags = 0;

			/* The namespace sweep is authoritative only after reading the
			 * final state back.  Re-resolve the name because every rtnetlink
			 * call above may race producer teardown/recreate. */
			interface_index = if_nametoindex(entry->if_name);
			if (interface_index)
				ret = xw_get_link(backend, interface_index, &master,
						  &flags);
			if (!ret && interface_index &&
			    (master || (flags & IFF_UP)))
				ret = -EIO;
		}
		if (ret && !first_error)
			first_error = ret;
	}
	if (interfaces)
		if_freenameindex(interfaces);
	if (!first_error) {
		struct xw_owned_result owned = {};

		/* Close the race where netifd reports an object gone and publishes a
		 * dependent child while the kernel handoff is being closed. */
		ret = xw_io_checkpoint(backend, error);
		if (!ret)
			ret = ubus_invoke(backend->ubus,
					  backend->interface_object_id, "dump", NULL,
					  xw_dump_callback, &owned,
					  XW_UBUS_TIMEOUT_MS);
		if (ret)
			first_error = ret == -ETIMEDOUT ? ret : -EIO;
		else if (!owned.valid_reply || owned.count || owned.overflow)
			first_error = -EAGAIN;
	}
	if (first_error)
		return xw_backend_error(error, first_error,
					"owned WAN/service cleanup incomplete");
	return 0;
}

static int xw_remove_dynamic(struct xw_openwrt *backend,
			     const struct xw_service *service)
{
	char ignored[XW_ERROR_LEN] = "";
	const struct xw_policy *policy;
	const char *proto = NULL;
	char interface[XW_NAME_LEN];
	char child_tag[XW_TAG_LEN];
	char main_tag[XW_TAG_LEN];
	uint32_t service_id = service->service_id;
	int first_error = 0;
	int ret;

	policy = xw_find_policy(backend, service, ignored);
	if (policy) {
		proto = policy->mode == XW_MODE_IPOE ? "dhcp" :
			policy->mode == XW_MODE_STATIC ? "static" :
			policy->mode == XW_MODE_PPPOE ? "pppoe" : NULL;
		/* A bridge handoff never owns a netifd dynamic interface.  Policy is
		 * immutable for the daemon lifetime and startup/FENCE already sweeps
		 * tagged crash residue, so three absent-object round trips here only
		 * consume the rollback budget of multi-UNI transactions. */
		if (policy->mode == XW_MODE_BRIDGE)
			return 0;
	}
	if (!policy || ((policy->mode == XW_MODE_IPOE ||
			policy->mode == XW_MODE_PPPOE) && policy->ipv6))
		xw_exact_tag(child_tag, service_id, "v6", "dhcpv6");
	if (proto)
		xw_exact_tag(main_tag, service_id, "main", proto);

	/* Remove the explicit DHCPv6 child before its parent. */
	if (!policy || ((policy->mode == XW_MODE_IPOE ||
			policy->mode == XW_MODE_PPPOE) && policy->ipv6)) {
		snprintf(interface, sizeof(interface), "xw%08x6", service_id);
		ret = xw_remove_dynamic_name(backend, interface, child_tag);
		if (ret)
			first_error = ret;
	}
	/*
	 * Older revisions could leave netifd's implicit PPP child.  It has only
	 * the package ownership tag, so treat a same-name foreign object as an
	 * uncertain collision rather than deleting it.
	 */
	if (!policy || policy->mode == XW_MODE_PPPOE) {
		snprintf(interface, sizeof(interface), "xw%08x_6", service_id);
		ret = xw_remove_dynamic_name(backend, interface, NULL);
		if (ret && !first_error)
			first_error = ret;
	}
	snprintf(interface, sizeof(interface), "xw%08x", service_id);
	ret = xw_remove_dynamic_name(backend, interface,
				     proto ? main_tag : NULL);
	if (ret && !first_error)
		first_error = ret;
	return first_error;
}

static int xw_dynamic_name_exists(struct xw_openwrt *backend,
				  const char *interface)
{
	struct xw_status_result result = {};

	return xw_interface_status(backend, interface, &result);
}

static int xw_dynamic_object_exists(struct xw_openwrt *backend,
				    uint32_t service_id,
				    const struct xw_policy *policy)
{
	char interface[XW_NAME_LEN];
	int ret;

	if (policy && policy->mode == XW_MODE_BRIDGE)
		return 0;
	snprintf(interface, sizeof(interface), "xw%08x", service_id);
	ret = xw_dynamic_name_exists(backend, interface);
	if (ret)
		return ret;
	if (!policy || ((policy->mode == XW_MODE_IPOE ||
			policy->mode == XW_MODE_PPPOE) && policy->ipv6)) {
		snprintf(interface, sizeof(interface), "xw%08x6", service_id);
		ret = xw_dynamic_name_exists(backend, interface);
		if (ret)
			return ret;
	}
	if (!policy || policy->mode == XW_MODE_PPPOE) {
		snprintf(interface, sizeof(interface), "xw%08x_6", service_id);
		return xw_dynamic_name_exists(backend, interface);
	}
	return 0;
}

static int xw_attach_bridge(struct xw_openwrt *backend,
			    const struct xw_service *service,
			    const struct xw_policy *policy,
			    char error[XW_ERROR_LEN])
{
	unsigned int interface_index = if_nametoindex(service->device);
	unsigned int bridge_index = if_nametoindex(policy->bridge);
	unsigned int master_index;
	int ret;

	if (!interface_index || !bridge_index)
		return xw_backend_error(error, -ENODEV,
					"service netdev or bridge is absent");
	ret = xw_get_master(backend, interface_index, &master_index);
	if (ret)
		return xw_backend_error(error, ret,
					"cannot inspect service netdev");
	if (master_index == bridge_index)
		return 0;
	if (master_index)
		return xw_backend_error(error, -EEXIST,
					"service netdev belongs to another bridge");
	ret = xw_set_master(backend, interface_index, bridge_index);
	return ret ? xw_backend_error(error, ret,
				      "cannot attach service netdev to bridge") : 0;
}

static int xw_backend_activate(void *context,
			       const struct xw_service *service,
			       char error[XW_ERROR_LEN])
{
	struct xw_openwrt *backend = context;
	const struct xw_policy *policy =
		xw_find_policy(backend, service, error);
	unsigned int interface_index;
	int ret;

	if (!policy)
		return -EACCES;
	ret = xw_backend_validate(context, service, error);
	if (ret)
		return ret;
	interface_index = if_nametoindex(service->device);
	if (!interface_index)
		return xw_backend_error(error, -ENODEV,
					"service netdev is absent");
	ret = xw_apply_policy_mac(backend, service, policy, error);
	if (ret)
		return ret;
	if (policy->mode == XW_MODE_BRIDGE) {
		/* Attach while closed, then publish the bridge handoff with IFF_UP. */
		ret = xw_attach_bridge(backend, service, policy, error);
		if (!ret) {
			interface_index = if_nametoindex(service->device);
			ret = interface_index ?
				xw_set_admin_state(backend, interface_index, true) :
				-ENODEV;
			if (ret)
				ret = xw_backend_error(
					error, ret,
					"cannot bring bridged service netdev up");
		}
	} else {
		/* netifd owns device claim/admin-up for routed handoffs. */
		ret = xw_add_dynamic(backend, service, policy, error);
	}
	if (ret) {
		char ignored[XW_ERROR_LEN] = "";

		(void)xw_backend_deactivate(context, service, ignored);
	}
	return ret;
}

static int xw_backend_cleanup(void *context, char error[XW_ERROR_LEN])
{
	return xw_openwrt_cleanup_owned(context, error);
}

static void xw_backend_forget(void *context)
{
	struct xw_openwrt *backend = context;
	size_t index;

	for (index = 0; backend && index < backend->policy_count; index++) {
		if (!backend->policy[index].auto_bind)
			continue;
		backend->policy[index].bound = false;
		backend->policy[index].bound_service_id = 0;
	}
	xw_backend_finish_reservation(backend, false);
}

static int xw_backend_deactivate(void *context,
				 const struct xw_service *service,
				 char error[XW_ERROR_LEN])
{
	struct xw_openwrt *backend = context;
	char ignored[XW_ERROR_LEN] = "";
	const struct xw_policy *policy =
		xw_find_policy(backend, service, ignored);
	unsigned int interface_index;
	unsigned int master_index = 0;
	bool may_close = true;
	int first_error = 0;
	int ret;

	ret = xw_remove_dynamic(backend, service);
	if (ret)
		first_error = ret;
	/* Removal may yield while netifd tears down; never reuse a stale ifindex. */
	interface_index = if_nametoindex(service->device);
	if (interface_index) {
		ret = xw_get_master(backend, interface_index, &master_index);
		if (ret) {
			may_close = false;
			if (!first_error)
				first_error = ret;
		} else if (master_index) {
			unsigned int expected_master =
				policy && policy->mode == XW_MODE_BRIDGE ?
				if_nametoindex(policy->bridge) : 0;

			if (!expected_master || master_index != expected_master) {
				may_close = false;
				if (!first_error)
					first_error = -EPERM;
			} else {
				ret = xw_set_master(backend, interface_index, 0);
				if (ret) {
					may_close = false;
					if (!first_error)
						first_error = ret;
				}
			}
		}
		if (may_close) {
			ret = xw_set_admin_state(backend, interface_index, false);
			if (ret && !first_error)
				first_error = ret;
			if (!ret && policy && policy->has_mac) {
				ret = xw_restore_base_mac(backend, interface_index);
				if (ret && !first_error)
					first_error = ret;
			}
		}
	}
	if (first_error)
		return xw_backend_error(error, first_error,
					"service teardown incomplete");
	return 0;
}

static int xw_backend_verify(void *context,
			     const struct xw_service *service,
			     bool expected_active,
			     char error[XW_ERROR_LEN])
{
	struct xw_openwrt *backend = context;
	const struct xw_policy *policy;
	unsigned int interface_index = if_nametoindex(service->device);
	unsigned int master_index = 0;
	unsigned int flags = 0;
	int dynamic_state;
	int ret;
	char ignored[XW_ERROR_LEN] = "";

	policy = xw_find_policy(backend, service, ignored);

	if (!interface_index) {
		if (expected_active)
			return xw_backend_error(error, -ENODEV,
						"service netdev is absent");
		dynamic_state = xw_dynamic_object_exists(backend,
							 service->service_id,
							 policy);
		if (dynamic_state < 0)
			return xw_backend_error(error, dynamic_state,
						"cannot inspect dynamic netifd ownership");
		if (!dynamic_state)
			return 0;
		return xw_backend_error(error, -EIO,
					"dynamic netifd interface survives absent service netdev");
	}
	ret = xw_get_link(backend, interface_index, &master_index, &flags);
	if (ret)
		return xw_backend_error(error, ret,
					"cannot verify service netdev");
	if (!expected_active) {
		dynamic_state = xw_dynamic_object_exists(backend,
							 service->service_id,
							 policy);
		if (dynamic_state < 0)
			return xw_backend_error(error, dynamic_state,
						"cannot inspect dynamic netifd ownership");
		if (!(flags & IFF_UP) && !master_index && !dynamic_state) {
			if (policy && policy->has_mac) {
				uint8_t base[ETH_ALEN];
				uint8_t current[ETH_ALEN];

				ret = xw_base_mac(backend, base);
				if (!ret)
					ret = xw_get_mac(backend, interface_index,
							  current);
				if (ret || memcmp(base, current, ETH_ALEN))
					return xw_backend_error(
						error, ret ? ret : -EIO,
						"local IPoE MAC was not restored");
			}
			return 0;
		}
		return xw_backend_error(error, -EIO,
					"service netdev is still active");
	}

	if (!policy)
		return xw_backend_error(error, -EACCES,
					"service has no bound local policy");
	if (policy->has_mac) {
		uint8_t current[ETH_ALEN];

		ret = xw_get_mac(backend, interface_index, current);
		if (ret || memcmp(current, policy->mac, ETH_ALEN))
			return xw_backend_error(error, ret ? ret : -EIO,
						"local IPoE MAC is not active");
	}
	if (!(flags & IFF_UP))
		return xw_backend_error(error, -EIO,
					"service netdev is down");
	if (!(flags & IFF_RUNNING))
		return xw_backend_error(error, -ENOLINK,
					"service netdev has no PON carrier");
	if (policy->mode == XW_MODE_BRIDGE) {
		unsigned int bridge_index = if_nametoindex(policy->bridge);

		if (bridge_index && master_index == bridge_index)
			return 0;
		return xw_backend_error(error, -EIO,
					"bridge attachment is not active");
	}
	if (master_index)
		return xw_backend_error(
			error, -EIO,
			"routed service netdev is unexpectedly bridged");
	{
		struct xw_status_result main_status = {};
		struct xw_status_result child_status = {};
		char interface[XW_NAME_LEN];
		char exact_tag[XW_TAG_LEN];
		const char *proto =
			policy->mode == XW_MODE_IPOE ? "dhcp" :
			policy->mode == XW_MODE_STATIC ? "static" : "pppoe";

		snprintf(interface, sizeof(interface), "xw%08x",
			 service->service_id);
		xw_exact_tag(exact_tag, service->service_id, "main", proto);
		dynamic_state = xw_dynamic_exists(backend, interface,
						  service->device, proto,
						  policy->firewall_zone,
						  exact_tag, &main_status);
		if (dynamic_state == 1 &&
		    (!main_status.autostart ||
		     (!main_status.up && !main_status.pending)))
			dynamic_state = -EIO;
		if (dynamic_state == 1 &&
		    (policy->mode == XW_MODE_IPOE ||
		     policy->mode == XW_MODE_PPPOE) && policy->ipv6) {
			snprintf(interface, sizeof(interface), "xw%08x6",
				 service->service_id);
			xw_exact_tag(exact_tag, service->service_id, "v6",
				     "dhcpv6");
			dynamic_state = xw_dynamic_exists(
				backend, interface, NULL, "dhcpv6",
				policy->firewall_zone, exact_tag,
				&child_status);
			if (dynamic_state == 1 && !child_status.autostart)
				dynamic_state = -EIO;
		}
		if (dynamic_state == 1)
			return 0;
	}
	return xw_backend_error(error, -EIO,
				"dynamic netifd interface is not active");
}

static const struct xw_backend_ops xw_openwrt_backend_ops = {
	.reserve = xw_backend_reserve,
	.finish_reservation = xw_backend_finish_reservation,
	.validate = xw_backend_validate,
	.activate = xw_backend_activate,
	.deactivate = xw_backend_deactivate,
	.verify = xw_backend_verify,
	.cleanup_authoritative = true,
	.cleanup = xw_backend_cleanup,
	.forget = xw_backend_forget,
};

int xw_openwrt_create(struct xw_openwrt **backend_out,
		      struct xw_openwrt_config *config,
		      char error[XW_ERROR_LEN])
{
	struct xw_openwrt *backend;
	int ret;

	if (!backend_out || !config)
		return -EINVAL;
	backend = calloc(1, sizeof(*backend));
	if (!backend)
		return -ENOMEM;
	ret = xw_load_config(backend, config, error);
	if (ret)
		goto fail;
	backend->ubus = ubus_connect(NULL);
	if (!backend->ubus) {
		ret = xw_backend_error(error, -ENOTCONN,
				       "cannot connect to ubus");
		goto fail;
	}
	ret = xw_refresh_netifd_ids(backend, error);
	if (ret)
		goto fail;
	*backend_out = backend;
	return 0;
fail:
	xw_openwrt_destroy(backend);
	return ret;
}

void xw_openwrt_destroy(struct xw_openwrt *backend)
{
	if (!backend)
		return;
	if (backend->ubus)
		ubus_free(backend->ubus);
	xw_clear(backend, sizeof(*backend));
	free(backend);
}

const struct xw_backend_ops *xw_openwrt_ops(void)
{
	return &xw_openwrt_backend_ops;
}

struct ubus_context *xw_openwrt_ubus(struct xw_openwrt *backend)
{
	return backend ? backend->ubus : NULL;
}

int xw_openwrt_begin_request(struct xw_openwrt *backend,
			     enum xw_event event,
			     char error[XW_ERROR_LEN])
{
	uint32_t budget;
	int64_t now;
	int ret;

	if (!backend)
		return -EINVAL;
	if (backend->request_active)
		return xw_backend_error(error, -EBUSY,
					"another WAN request is active");
	switch (event) {
	case XW_EVENT_PREPARE:
		budget = XW_PREPARE_WORK_BUDGET_MS;
		break;
	case XW_EVENT_COMMIT:
		budget = XW_COMMIT_WORK_BUDGET_MS;
		break;
	case XW_EVENT_ABORT:
		budget = XW_ABORT_WORK_BUDGET_MS;
		break;
	case XW_EVENT_FENCE:
		budget = XW_FENCE_WORK_BUDGET_MS;
		break;
	case XW_EVENT_SUSPEND:
		budget = XW_SUSPEND_WORK_BUDGET_MS;
		break;
	case XW_EVENT_RECOVER:
		budget = XW_RECOVER_WORK_BUDGET_MS;
		break;
	default:
		return -EINVAL;
	}
	now = xw_monotonic_milliseconds();
	if (now < 0)
		return xw_backend_error(error, -errno,
					"cannot read request deadline clock");
	backend->request_deadline_ms = now + budget;
	backend->request_active = true;
	/* ABORT only releases an unpublished local-policy reservation.  Requiring
	 * netifd to be healthy here can strand PREPARE state precisely while the
	 * producer is trying to roll a failed kernel transaction back. */
	if (event == XW_EVENT_ABORT)
		return 0;
	ret = xw_refresh_netifd_ids(backend, error);
	if (ret) {
		xw_openwrt_end_request(backend);
		return ret;
	}
	return 0;
}

void xw_openwrt_end_request(struct xw_openwrt *backend)
{
	if (!backend)
		return;
	backend->request_active = false;
	backend->request_deadline_ms = 0;
}

int xw_openwrt_service_status(struct xw_openwrt *backend,
			      const struct xw_service *service,
			      struct xw_openwrt_service_status *status)
{
	char error[XW_ERROR_LEN] = "";
	const struct xw_policy *policy;
	unsigned int interface_index;
	unsigned int master_index = 0;
	unsigned int flags = 0;
	int ret;

	if (!backend || !service || !status)
		return -EINVAL;
	memset(status, 0, sizeof(*status));
	policy = xw_find_policy(backend, service, error);
	if (!policy)
		return -EACCES;
	interface_index = if_nametoindex(service->device);
	if (!interface_index)
		return 0;
	status->netdev_present = true;
	ret = xw_get_link(backend, interface_index, &master_index, &flags);
	if (ret)
		return ret;
	if (policy->has_mac) {
		uint8_t current[ETH_ALEN];

		ret = xw_get_mac(backend, interface_index, current);
		if (ret || memcmp(current, policy->mac, ETH_ALEN))
			return ret ? ret : -EIO;
	}
	status->admin_up = !!(flags & IFF_UP);
	status->carrier = !!(flags & IFF_RUNNING);
	if (policy->mode == XW_MODE_BRIDGE) {
		unsigned int bridge_index = if_nametoindex(policy->bridge);

		status->bridge_attached = bridge_index &&
			master_index == bridge_index;
		status->applied = status->admin_up && status->bridge_attached;
		return 0;
	}
	{
		struct xw_status_result netifd = {};
		struct xw_status_result child = {};
		char interface[XW_NAME_LEN];
		char exact_tag[XW_TAG_LEN];
		const char *proto = policy->mode == XW_MODE_IPOE ? "dhcp" :
			policy->mode == XW_MODE_STATIC ? "static" : "pppoe";

		snprintf(interface, sizeof(interface), "xw%08x",
			 service->service_id);
		xw_exact_tag(exact_tag, service->service_id, "main", proto);
		ret = xw_dynamic_exists(backend, interface, service->device,
					proto, policy->firewall_zone, exact_tag,
					&netifd);
		if (ret < 0)
			return ret;
		status->main_dynamic = ret == 1;
		status->main_armed = status->main_dynamic && netifd.autostart;
		status->main_available = netifd.available;
		status->netifd_up = netifd.up;
		status->netifd_pending = netifd.pending;
		if ((policy->mode == XW_MODE_IPOE ||
		     policy->mode == XW_MODE_PPPOE) && policy->ipv6) {
			snprintf(interface, sizeof(interface), "xw%08x6",
				 service->service_id);
			xw_exact_tag(exact_tag, service->service_id, "v6",
				     "dhcpv6");
			ret = xw_dynamic_exists(
				backend, interface, NULL, "dhcpv6",
				policy->firewall_zone, exact_tag, &child);
			if (ret < 0)
				return ret;
			status->ipv6_dynamic = ret == 1;
			status->ipv6_armed = status->ipv6_dynamic &&
				child.autostart;
			status->ipv6_up = child.up;
			status->ipv6_pending = child.pending;
			status->ipv6_available = child.available;
		}
		status->applied = status->admin_up && status->main_dynamic &&
			status->main_armed &&
			(status->netifd_up || status->netifd_pending) &&
			(!((policy->mode == XW_MODE_IPOE ||
			    policy->mode == XW_MODE_PPPOE) && policy->ipv6) ||
			 (status->ipv6_dynamic && status->ipv6_armed));
	}
	return 0;
}

const char *xw_openwrt_service_mode(struct xw_openwrt *backend,
				    const struct xw_service *service)
{
	char error[XW_ERROR_LEN] = "";
	const struct xw_policy *policy;

	if (!backend || !service)
		return "unknown";
	policy = xw_find_policy(backend, service, error);
	return policy ? xw_mode_name(policy->mode) : "unconfigured";
}
