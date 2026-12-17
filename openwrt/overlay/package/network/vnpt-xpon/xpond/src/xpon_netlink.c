// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

#include "airoha_xpon_uapi.h"
#include "xpon_netlink.h"

#define XPON_NL_BUFFER_SIZE 16384

struct xpon_nl_client {
	int fd;
	uint16_t family;
	uint32_t sequence;
};

struct xpon_nl_request {
	struct nlmsghdr netlink;
	struct genlmsghdr generic;
	uint8_t attributes[XPON_NL_BUFFER_SIZE - NLMSG_HDRLEN - GENL_HDRLEN];
};

static bool attribute_valid(const struct nlattr *attribute, int remaining)
{
	return remaining >= NLA_HDRLEN && attribute->nla_len >= NLA_HDRLEN &&
		NLA_ALIGN(attribute->nla_len) <= remaining;
}

static struct nlattr *next_attribute(const struct nlattr *attribute,
	int *remaining)
{
	int aligned = NLA_ALIGN(attribute->nla_len);

	*remaining -= aligned;
	return (struct nlattr *)((uint8_t *)attribute + aligned);
}

static int add_attribute(struct xpon_nl_request *request, size_t *offset,
	const struct xpon_nl_attribute *source)
{
	struct nlattr *attribute;
	size_t start = *offset;
	size_t total;
	size_t aligned;
	size_t index;

	if ((source->children && source->data) ||
	    (!source->children && !source->data) ||
	    (source->children && !source->child_count) ||
	    source->length > UINT16_MAX - NLA_HDRLEN ||
	    *offset > sizeof(request->attributes) ||
	    NLA_HDRLEN > sizeof(request->attributes) - *offset)
		return -EMSGSIZE;
	attribute = (struct nlattr *)(request->attributes + *offset);
	attribute->nla_type = source->type |
		(source->children ? NLA_F_NESTED : 0);
	attribute->nla_len = NLA_HDRLEN;
	*offset += NLA_HDRLEN;
	if (source->children) {
		for (index = 0; index < source->child_count; index++) {
			int ret = add_attribute(request, offset,
				&source->children[index]);

			if (ret) {
				*offset = start;
				return ret;
			}
		}
	} else {
		if (source->length > sizeof(request->attributes) - *offset) {
			*offset = start;
			return -EMSGSIZE;
		}
		memcpy(request->attributes + *offset, source->data,
			source->length);
		*offset += source->length;
	}
	total = *offset - start;
	if (total > UINT16_MAX) {
		*offset = start;
		return -EMSGSIZE;
	}
	attribute = (struct nlattr *)(request->attributes + start);
	attribute->nla_len = total;
	aligned = NLA_ALIGN(total);
	if (aligned > sizeof(request->attributes) - start) {
		*offset = start;
		return -EMSGSIZE;
	}
	memset((uint8_t *)attribute + total, 0, aligned - total);
	*offset = start + aligned;
	return 0;
}

static int send_request(struct xpon_nl_client *client,
	struct xpon_nl_request *request, size_t attributes)
{
	struct sockaddr_nl destination = { .nl_family = AF_NETLINK };
	struct iovec vector = {
		.iov_base = request,
		.iov_len = NLMSG_HDRLEN + GENL_HDRLEN + attributes,
	};
	struct msghdr message = {
		.msg_name = &destination,
		.msg_namelen = sizeof(destination),
		.msg_iov = &vector,
		.msg_iovlen = 1,
	};

	request->netlink.nlmsg_len = vector.iov_len;
	return sendmsg(client->fd, &message, 0) < 0 ? -errno : 0;
}

static int parse_u32_attribute(const struct nlmsghdr *header,
	uint16_t wanted, uint32_t *value)
{
	const struct genlmsghdr *generic = NLMSG_DATA(header);
	struct nlattr *attribute;
	int remaining = header->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;

	for (attribute = (struct nlattr *)((uint8_t *)generic + GENL_HDRLEN);
	     attribute_valid(attribute, remaining);
	     attribute = next_attribute(attribute, &remaining)) {
		if ((attribute->nla_type & NLA_TYPE_MASK) != wanted)
			continue;
		if (attribute->nla_len != NLA_HDRLEN + sizeof(*value))
			return -EPROTO;
		memcpy(value, (uint8_t *)attribute + NLA_HDRLEN, sizeof(*value));
		return 0;
	}
	return -ENOENT;
}

static int receive_transaction(struct xpon_nl_client *client,
	uint32_t sequence, bool want_value, uint16_t wanted, uint32_t *value)
{
	uint8_t buffer[XPON_NL_BUFFER_SIZE];
	bool reply_seen = false;

	for (;;) {
		struct nlmsghdr *header;
		ssize_t received = recv(client->fd, buffer, sizeof(buffer), 0);
		int remaining;

		if (received < 0)
			return -errno;
		if (!received || received > INT32_MAX)
			return -EPROTO;
		remaining = received;
		for (header = (struct nlmsghdr *)buffer;
		     NLMSG_OK(header, remaining);
		     header = NLMSG_NEXT(header, remaining)) {
			if (header->nlmsg_seq != sequence)
				continue;
			if (header->nlmsg_type == NLMSG_ERROR) {
				const struct nlmsgerr *error = NLMSG_DATA(header);

				if (header->nlmsg_len < NLMSG_LENGTH(sizeof(*error)))
					return -EPROTO;
				if (error->error)
					return error->error;
				if (!want_value || reply_seen)
					return 0;
				continue;
			}
			if (header->nlmsg_type != client->family || !want_value)
				continue;
			if (parse_u32_attribute(header, wanted, value))
				return -EPROTO;
			reply_seen = true;
		}
		if (reply_seen)
			return 0;
	}
}

static int parse_scalar(const struct nlmsghdr *header, uint16_t wanted,
	void *value, size_t length)
{
	const struct genlmsghdr *generic = NLMSG_DATA(header);
	struct nlattr *attribute;
	int remaining = header->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;

	for (attribute = (struct nlattr *)((uint8_t *)generic + GENL_HDRLEN);
	     attribute_valid(attribute, remaining);
	     attribute = next_attribute(attribute, &remaining)) {
		if ((attribute->nla_type & NLA_TYPE_MASK) != wanted)
			continue;
		if (attribute->nla_len != NLA_HDRLEN + length)
			return -EPROTO;
		memcpy(value, (uint8_t *)attribute + NLA_HDRLEN, length);
		return 0;
	}
	return -ENOENT;
}

static int receive_status(struct xpon_nl_client *client, uint32_t sequence,
	struct xpon_nl_status *status, bool capabilities)
{
	uint8_t buffer[XPON_NL_BUFFER_SIZE];

	for (;;) {
		struct nlmsghdr *header;
		ssize_t received = recv(client->fd, buffer, sizeof(buffer), 0);
		int remaining;

		if (received < 0)
			return -errno;
		if (!received || received > INT32_MAX)
			return -EPROTO;
		remaining = received;
		for (header = (struct nlmsghdr *)buffer;
		     NLMSG_OK(header, remaining);
		     header = NLMSG_NEXT(header, remaining)) {
			const struct nlmsgerr *error;
			int ret;

			if (header->nlmsg_seq != sequence)
				continue;
			if (header->nlmsg_type == NLMSG_ERROR) {
				error = NLMSG_DATA(header);
				if (header->nlmsg_len <
				    NLMSG_LENGTH(sizeof(*error)))
					return -EPROTO;
				if (error->error)
					return error->error;
				continue;
			}
			if (header->nlmsg_type != client->family)
				continue;
			ret = parse_scalar(header, AIROHA_XPON_ATTR_ABI_VERSION,
				&status->abi_version, sizeof(status->abi_version));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
					&status->activation_epoch,
					sizeof(status->activation_epoch));
			if (!ret && capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_CAPABILITIES,
					&status->capabilities,
					sizeof(status->capabilities));
			if (!ret && capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_MAX_TCONTS,
					&status->max_tconts,
					sizeof(status->max_tconts));
			if (!ret && capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_MAX_GEMS,
					&status->max_gems,
					sizeof(status->max_gems));
			if (!ret && capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_MAX_QUEUES,
					&status->max_queues,
					sizeof(status->max_queues));
			if (!ret && capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_MAX_SCHEDULERS,
					&status->max_schedulers,
					sizeof(status->max_schedulers));
			if (!ret && capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_MAX_TRAFFIC_DESCRIPTORS,
					&status->max_traffic_descriptors,
					sizeof(status->max_traffic_descriptors));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_GENERATION,
					&status->generation,
					sizeof(status->generation));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_STATUS_FLAGS,
					&status->flags, sizeof(status->flags));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_STATE,
					&status->state, sizeof(status->state));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_ONU_ID,
					&status->onu_id,
					sizeof(status->onu_id));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_OMCC_VALID,
					&status->omcc_valid,
					sizeof(status->omcc_valid));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_OMCC_PORT_ID,
					&status->omcc_port_id,
					sizeof(status->omcc_port_id));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_LOS_VALID,
					&status->los_valid,
					sizeof(status->los_valid));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_LOS_ASSERTED,
					&status->los, sizeof(status->los));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_LOF_ASSERTED,
					&status->lof, sizeof(status->lof));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_ROGUE_ASSERTED,
					&status->rogue, sizeof(status->rogue));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_CARRIER,
					&status->carrier,
					sizeof(status->carrier));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_CALIBRATION_VALID,
					&status->calibration_valid,
					sizeof(status->calibration_valid));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_OPTICAL_FAULT,
					&status->optical_fault,
					sizeof(status->optical_fault));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_DDMI_VALID,
					&status->ddmi_valid,
					sizeof(status->ddmi_valid));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_DDMI_TEMPERATURE,
					&status->ddmi_temperature,
					sizeof(status->ddmi_temperature));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_DDMI_VOLTAGE,
					&status->ddmi_voltage,
					sizeof(status->ddmi_voltage));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_DDMI_BIAS_CURRENT,
					&status->ddmi_bias_current,
					sizeof(status->ddmi_bias_current));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_DDMI_TX_POWER,
					&status->ddmi_tx_power,
					sizeof(status->ddmi_tx_power));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_DDMI_RX_POWER,
					&status->ddmi_rx_power,
					sizeof(status->ddmi_rx_power));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_DDMI_ALARM,
					&status->ddmi_alarm,
					sizeof(status->ddmi_alarm));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_PLOAMD_RX,
					&status->ploamd_rx,
					sizeof(status->ploamd_rx));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_PLOAMU_TX,
					&status->ploamu_tx,
					sizeof(status->ploamu_tx));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_RX_DROPS,
					&status->rx_drops,
					sizeof(status->rx_drops));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_TX_DROPS,
					&status->tx_drops,
					sizeof(status->tx_drops));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_TCONT_COUNT,
					&status->tcont_count,
					sizeof(status->tcont_count));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_GEM_COUNT,
					&status->gem_count,
					sizeof(status->gem_count));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_ENDPOINT_COUNT,
					&status->endpoint_count,
					sizeof(status->endpoint_count));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_GRAPH_COMMITS,
					&status->graph_commits,
					sizeof(status->graph_commits));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_ROLLBACKS,
					&status->graph_rollbacks,
					sizeof(status->graph_rollbacks));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_RECONCILES,
					&status->reconcile_events,
					sizeof(status->reconcile_events));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_QDMA_RESETS,
					&status->qdma_resets,
					sizeof(status->qdma_resets));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_GRANT_DONE,
					&status->grant_done,
					sizeof(status->grant_done));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_BWMAP_ERRORS,
					&status->bwmap_errors,
					sizeof(status->bwmap_errors));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_FIFO_ERRORS,
					&status->fifo_errors,
					sizeof(status->fifo_errors));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_GEM_INTERLEAVE_ERRORS,
					&status->gem_interleave_errors,
					sizeof(status->gem_interleave_errors));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_TX_LATE,
					&status->tx_late,
					sizeof(status->tx_late));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_ALIGNMENT_UNDERRUN,
					&status->alignment_underrun,
					sizeof(status->alignment_underrun));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_POP_UP_IRQS,
					&status->pop_up_irqs,
					sizeof(status->pop_up_irqs));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_FEC_STOP_EVENTS,
					&status->fec_stop_events,
					sizeof(status->fec_stop_events));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_OPTICAL_WATCHDOG_RESETS,
					&status->optical_watchdog_resets,
					sizeof(status->optical_watchdog_resets));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_BER_INTERVALS,
					&status->ber_intervals,
					sizeof(status->ber_intervals));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_BIP_ERRORS,
					&status->bip_errors,
					sizeof(status->bip_errors));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_REI_TX,
					&status->rei_tx,
					sizeof(status->rei_tx));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_FEC_CORRECTED_BYTES,
					&status->fec_corrected_bytes,
					sizeof(status->fec_corrected_bytes));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_FEC_CORRECTED_CODEWORDS,
					&status->fec_corrected_codewords,
					sizeof(status->fec_corrected_codewords));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_FEC_UNCORRECTABLE_CODEWORDS,
					&status->fec_uncorrectable_codewords,
					sizeof(status->fec_uncorrectable_codewords));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_FEC_TOTAL_CODEWORDS,
					&status->fec_total_codewords,
					sizeof(status->fec_total_codewords));
			if (!ret && !capabilities)
				ret = parse_scalar(header,
					AIROHA_XPON_ATTR_FEC_SECONDS,
					&status->fec_seconds,
					sizeof(status->fec_seconds));
			return ret;
		}
	}
}

static int transact(struct xpon_nl_client *client, uint16_t family,
	uint8_t version, uint8_t command,
	const struct xpon_nl_attribute *attributes, size_t count,
	bool want_value, uint16_t wanted, uint32_t *value)
{
	struct xpon_nl_request request = { 0 };
	size_t offset = 0;
	size_t index;
	int ret;

	if (!client || (!attributes && count) || (want_value && !value))
		return -EINVAL;
	for (index = 0; index < count; index++) {
		ret = add_attribute(&request, &offset, &attributes[index]);
		if (ret)
			return ret;
	}
	client->sequence++;
	if (!client->sequence)
		client->sequence++;
	request.netlink.nlmsg_type = family;
	request.netlink.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	request.netlink.nlmsg_seq = client->sequence;
	request.generic.cmd = command;
	request.generic.version = version;
	ret = send_request(client, &request, offset);
	if (ret)
		return ret;
	return receive_transaction(client, client->sequence, want_value,
		wanted, value);
}

static int resolve_family(struct xpon_nl_client *client)
{
	struct xpon_nl_request request = { 0 };
	struct xpon_nl_attribute name = {
		.type = CTRL_ATTR_FAMILY_NAME,
		.data = AIROHA_XPON_GENL_NAME,
		.length = sizeof(AIROHA_XPON_GENL_NAME),
	};
	uint8_t buffer[XPON_NL_BUFFER_SIZE];
	size_t offset = 0;
	int ret;

	ret = add_attribute(&request, &offset, &name);
	if (ret)
		return ret;
	client->sequence++;
	request.netlink.nlmsg_type = GENL_ID_CTRL;
	request.netlink.nlmsg_flags = NLM_F_REQUEST;
	request.netlink.nlmsg_seq = client->sequence;
	request.generic.cmd = CTRL_CMD_GETFAMILY;
	request.generic.version = 1;
	ret = send_request(client, &request, offset);
	if (ret)
		return ret;
	for (;;) {
		struct nlmsghdr *header;
		ssize_t received = recv(client->fd, buffer, sizeof(buffer), 0);
		int remaining;

		if (received < 0)
			return -errno;
		if (!received || received > INT32_MAX)
			return -EPROTO;
		remaining = received;
		for (header = (struct nlmsghdr *)buffer;
		     NLMSG_OK(header, remaining);
		     header = NLMSG_NEXT(header, remaining)) {
			const struct genlmsghdr *generic;
			struct nlattr *attribute;
			int attributes_left;

			if (header->nlmsg_seq != client->sequence)
				continue;
			if (header->nlmsg_type == NLMSG_ERROR) {
				const struct nlmsgerr *error = NLMSG_DATA(header);

				return error->error ? error->error : -ENOENT;
			}
			generic = NLMSG_DATA(header);
			attributes_left = header->nlmsg_len - NLMSG_HDRLEN -
				GENL_HDRLEN;
			for (attribute = (struct nlattr *)
				((uint8_t *)generic + GENL_HDRLEN);
			     attribute_valid(attribute, attributes_left);
			     attribute = next_attribute(attribute,
				&attributes_left)) {
				uint16_t family;

				if (attribute->nla_type != CTRL_ATTR_FAMILY_ID ||
				    attribute->nla_len != NLA_HDRLEN + sizeof(family))
					continue;
				memcpy(&family, (uint8_t *)attribute + NLA_HDRLEN,
				       sizeof(family));
				client->family = family;
				return 0;
			}
		}
	}
}

struct xpon_nl_client *xpon_nl_open(void)
{
	struct sockaddr_nl address = { .nl_family = AF_NETLINK };
	struct timeval timeout = { .tv_sec = 3 };
	struct xpon_nl_client *client = calloc(1, sizeof(*client));

	if (!client)
		return NULL;
	client->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC,
		NETLINK_GENERIC);
	if (client->fd < 0)
		goto fail;
	if (setsockopt(client->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
		       sizeof(timeout)) ||
	    bind(client->fd, (struct sockaddr *)&address, sizeof(address)) ||
	    resolve_family(client))
		goto fail;
	return client;

fail:
	xpon_nl_close(client);
	return NULL;
}

void xpon_nl_close(struct xpon_nl_client *client)
{
	if (!client)
		return;
	if (client->fd >= 0)
		close(client->fd);
	free(client);
}

int xpon_nl_command(struct xpon_nl_client *client, uint8_t command,
	const struct xpon_nl_attribute *attributes, size_t count)
{
	return transact(client, client ? client->family : 0,
		AIROHA_XPON_GENL_VERSION, command, attributes, count,
		false, 0, NULL);
}

static int query_status(struct xpon_nl_client *client, uint8_t command,
	struct xpon_nl_status *status, bool capabilities)
{
	struct xpon_nl_request request = { 0 };
	const uint16_t abi = AIROHA_XPON_GENL_VERSION;
	const uint32_t generation = 0;
	const uint64_t epoch = 0;
	const struct xpon_nl_attribute attributes[] = {
		{
			.type = AIROHA_XPON_ATTR_ABI_VERSION,
			.data = &abi,
			.length = sizeof(abi),
		},
		{
			.type = AIROHA_XPON_ATTR_GENERATION,
			.data = &generation,
			.length = sizeof(generation),
		},
		{
			.type = AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			.data = &epoch,
			.length = sizeof(epoch),
		},
	};
	size_t offset = 0;
	size_t index;
	int ret;

	if (!client || !status)
		return -EINVAL;
	memset(status, 0, sizeof(*status));
	for (index = 0; index < sizeof(attributes) / sizeof(attributes[0]);
	     index++) {
		ret = add_attribute(&request, &offset, &attributes[index]);
		if (ret)
			return ret;
	}
	client->sequence++;
	if (!client->sequence)
		client->sequence++;
	request.netlink.nlmsg_type = client->family;
	request.netlink.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	request.netlink.nlmsg_seq = client->sequence;
	request.generic.cmd = command;
	request.generic.version = AIROHA_XPON_GENL_VERSION;
	ret = send_request(client, &request, offset);
	if (ret)
		return ret;
	return receive_status(client, client->sequence, status, capabilities);
}

int xpon_nl_get_caps(struct xpon_nl_client *client,
	struct xpon_nl_status *status)
{
	return query_status(client, AIROHA_XPON_CMD_CAPS_GET, status, true);
}

int xpon_nl_get_status(struct xpon_nl_client *client,
	struct xpon_nl_status *status)
{
	return query_status(client, AIROHA_XPON_CMD_STATUS_GET, status, false);
}
