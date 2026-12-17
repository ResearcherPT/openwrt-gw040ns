// SPDX-License-Identifier: GPL-2.0-only
/* Minimal dependency-free client for the versioned airoha_xpon Generic Netlink API. */
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#include "airoha_xpon_uapi.h"

#define BUFFER_SIZE 4096

struct nl_request {
	struct nlmsghdr nlh;
	struct genlmsghdr genl;
	unsigned char attributes[BUFFER_SIZE - NLMSG_HDRLEN - GENL_HDRLEN];
};

static void clear_bytes(void *pointer, size_t length)
{
	volatile unsigned char *bytes = pointer;

	while (length--)
		*bytes++ = 0;
}

static bool attribute_valid(const struct nlattr *attribute, int remaining)
{
	return remaining >= NLA_HDRLEN && attribute->nla_len >= NLA_HDRLEN &&
		NLA_ALIGN(attribute->nla_len) <= remaining;
}

static struct nlattr *next_attribute(const struct nlattr *attribute,
	int *remaining)
{
	size_t aligned = NLA_ALIGN(attribute->nla_len);

	*remaining -= aligned;
	return (struct nlattr *)((unsigned char *)attribute + aligned);
}

static int add_attribute(struct nl_request *request, size_t *offset,
			 uint16_t type, const void *value, size_t length)
{
	struct nlattr *attribute;
	size_t total = NLA_HDRLEN + length;
	size_t aligned = NLA_ALIGN(total);

	if (*offset + aligned > sizeof(request->attributes))
		return -EMSGSIZE;
	attribute = (struct nlattr *)(request->attributes + *offset);
	attribute->nla_type = type;
	attribute->nla_len = total;
	memcpy((unsigned char *)attribute + NLA_HDRLEN, value, length);
	memset((unsigned char *)attribute + total, 0, aligned - total);
	*offset += aligned;
	return 0;
}

static int open_netlink(void)
{
	struct sockaddr_nl address = { .nl_family = AF_NETLINK };
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);

	if (fd < 0)
		return -errno;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address))) {
		int error = -errno;
		close(fd);
		return error;
	}
	return fd;
}

static int send_request(int fd, struct nl_request *request, size_t attrs)
{
	struct sockaddr_nl destination = { .nl_family = AF_NETLINK };
	struct iovec iov = {
		.iov_base = request,
		.iov_len = NLMSG_HDRLEN + GENL_HDRLEN + attrs,
	};
	struct msghdr message = {
		.msg_name = &destination,
		.msg_namelen = sizeof(destination),
		.msg_iov = &iov,
		.msg_iovlen = 1,
	};

	request->nlh.nlmsg_len = iov.iov_len;
	if (sendmsg(fd, &message, 0) < 0)
		return -errno;
	return 0;
}

static int receive_reply(int fd, void *buffer, size_t size)
{
	ssize_t received = recv(fd, buffer, size, 0);

	if (received < 0)
		return -errno;
	return received;
}

static int resolve_family(int fd)
{
	struct nl_request request = { 0 };
	unsigned char response[BUFFER_SIZE];
	struct nlmsghdr *header;
	int length;
	size_t offset = 0;
	int ret;

	request.nlh.nlmsg_type = GENL_ID_CTRL;
	request.nlh.nlmsg_flags = NLM_F_REQUEST;
	request.nlh.nlmsg_seq = 1;
	request.genl.cmd = CTRL_CMD_GETFAMILY;
	request.genl.version = 1;
	ret = add_attribute(&request, &offset, CTRL_ATTR_FAMILY_NAME,
			    AIROHA_XPON_GENL_NAME, sizeof(AIROHA_XPON_GENL_NAME));
	if (ret)
		return ret;
	ret = send_request(fd, &request, offset);
	if (ret)
		return ret;
	length = receive_reply(fd, response, sizeof(response));
	if (length < 0)
		return length;

	for (header = (struct nlmsghdr *)response; NLMSG_OK(header, length);
	     header = NLMSG_NEXT(header, length)) {
		struct genlmsghdr *genl;
		struct nlattr *attribute;
		int attrs;

		if (header->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *error = NLMSG_DATA(header);
			return error->error ? error->error : -EIO;
		}
		genl = NLMSG_DATA(header);
		attrs = header->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
		for (attribute = (struct nlattr *)((unsigned char *)genl + GENL_HDRLEN);
		     attribute_valid(attribute, attrs);
		     attribute = next_attribute(attribute, &attrs)) {
			if (attribute->nla_type == CTRL_ATTR_FAMILY_ID &&
			    attribute->nla_len == NLA_HDRLEN + sizeof(uint16_t)) {
				uint16_t family;

				memcpy(&family, (unsigned char *)attribute + NLA_HDRLEN,
				       sizeof(family));
				return family;
			}
		}
	}
	return -ENOENT;
}

static int call_kernel(uint8_t command, const struct nlattr *attributes,
		       size_t length, bool want_reply, unsigned char *response,
		       size_t response_size)
{
	struct nl_request request = { 0 };
	unsigned char received[BUFFER_SIZE];
	const uint16_t abi = AIROHA_XPON_GENL_VERSION;
	const uint32_t generation = 0;
	const uint64_t epoch = 0;
	size_t offset = 0;
	int family;
	int fd;
	int ret;

	fd = open_netlink();
	if (fd < 0)
		return fd;
	family = resolve_family(fd);
	if (family < 0) {
		ret = family;
		goto out_close;
	}
	request.nlh.nlmsg_type = family;
	request.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	request.nlh.nlmsg_seq = 2;
	request.genl.cmd = command;
	request.genl.version = AIROHA_XPON_GENL_VERSION;
	ret = add_attribute(&request, &offset, AIROHA_XPON_ATTR_ABI_VERSION,
		&abi, sizeof(abi));
	if (!ret)
		ret = add_attribute(&request, &offset,
			AIROHA_XPON_ATTR_GENERATION, &generation,
			sizeof(generation));
	if (!ret)
		ret = add_attribute(&request, &offset,
			AIROHA_XPON_ATTR_ACTIVATION_EPOCH, &epoch,
			sizeof(epoch));
	if (ret)
		goto out_close;
	if (length > sizeof(request.attributes) - offset) {
		ret = -EMSGSIZE;
		goto out_close;
	}
	memcpy(request.attributes + offset, attributes, length);
	offset += length;
	ret = send_request(fd, &request, offset);
	if (ret)
		goto out_close;
	for (;;) {
		struct nlmsghdr *header;
		int received_length;

		received_length = receive_reply(fd, received, sizeof(received));
		if (received_length < 0) {
			ret = received_length;
			break;
		}
		for (header = (struct nlmsghdr *)received;
		     NLMSG_OK(header, received_length);
		     header = NLMSG_NEXT(header, received_length)) {
			if (header->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *error = NLMSG_DATA(header);

				if (error->error) {
					ret = error->error;
					goto out_close;
				}
				if (!want_reply) {
					ret = 0;
					goto out_close;
				}
				continue;
			}
			if (want_reply && header->nlmsg_type == family) {
				if (header->nlmsg_len > response_size) {
					ret = -EMSGSIZE;
					goto out_close;
				}
				memcpy(response, header, header->nlmsg_len);
				ret = header->nlmsg_len;
				goto out_close;
			}
		}
	}
out_close:
	close(fd);
	return ret;
}

static char *trim_text(char *text)
{
	char *end;

	while (isspace((unsigned char)*text))
		text++;
	end = text + strlen(text);
	while (end > text && isspace((unsigned char)end[-1]))
		*--end = '\0';
	return text;
}

static int hex_nibble(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	if (value >= 'A' && value <= 'F')
		return value - 'A' + 10;
	return -1;
}

static int parse_hex_exact(const char *text, unsigned char *out, size_t length)
{
	size_t index;

	if (strlen(text) != length * 2)
		return -EINVAL;
	for (index = 0; index < length; index++) {
		int high = hex_nibble(text[index * 2]);
		int low = hex_nibble(text[index * 2 + 1]);

		if (high < 0 || low < 0)
			return -EINVAL;
		out[index] = (unsigned char)(high << 4 | low);
	}
	return 0;
}

static int read_identity(const char *path, unsigned char *serial,
	unsigned char *password)
{
	int fd;
	char line[256] = { 0 };
	unsigned char scratch[24] = { 0 };
	FILE *input;
	struct stat status;
	bool serial_seen = false, password_seen = false;
	bool enable_seen = false, ctc_enabled = false;
	bool operator_seen = false, loid_seen = false, ctc_password_seen = false;
	int ret = 0;

	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &status) || !S_ISREG(status.st_mode) || status.st_uid != 0 ||
	    (status.st_mode & 0077)) {
		close(fd);
		return -EPERM;
	}
	input = fdopen(fd, "r");
	if (!input) {
		int error = -errno;

		close(fd);
		return error;
	}
	while (fgets(line, sizeof(line), input)) {
		bool complete = strchr(line, '\n') || feof(input);
		char *key;
		char *value;

		if (!complete) {
			ret = -E2BIG;
			goto out;
		}
		key = trim_text(line);
		if (!*key || *key == '#')
			continue;
		value = strchr(key, '=');
		if (!value) {
			ret = -EINVAL;
			goto out;
		}
		*value++ = '\0';
		key = trim_text(key);
		value = trim_text(value);
		if (!strcmp(key, "serial_hex")) {
			if (serial_seen) {
				ret = -EEXIST;
				goto out;
			}
			serial_seen = true;
			ret = parse_hex_exact(value, serial,
				AIROHA_XPON_SERIAL_LEN);
		} else if (!strcmp(key, "password_hex")) {
			if (password_seen) {
				ret = -EEXIST;
				goto out;
			}
			password_seen = true;
			ret = parse_hex_exact(value, password,
				AIROHA_XPON_PASSWORD_LEN);
		} else if (!strcmp(key, "ctc_loid_enable")) {
			if (enable_seen) {
				ret = -EEXIST;
				goto out;
			}
			enable_seen = true;
			if (!strcmp(value, "1"))
				ctc_enabled = true;
			else if (strcmp(value, "0"))
				ret = -EINVAL;
		} else if (!strcmp(key, "ctc_operator_hex")) {
			if (operator_seen) {
				ret = -EEXIST;
				goto out;
			}
			operator_seen = true;
			ret = parse_hex_exact(value, scratch, 4);
		} else if (!strcmp(key, "ctc_loid_hex")) {
			if (loid_seen) {
				ret = -EEXIST;
				goto out;
			}
			loid_seen = true;
			ret = parse_hex_exact(value, scratch, 24);
		} else if (!strcmp(key, "ctc_password_hex")) {
			if (ctc_password_seen) {
				ret = -EEXIST;
				goto out;
			}
			ctc_password_seen = true;
			ret = parse_hex_exact(value, scratch, 12);
		} else {
			ret = -EINVAL;
		}
		clear_bytes(scratch, sizeof(scratch));
		if (ret)
			goto out;
	}
	if (ferror(input))
		ret = errno ? -errno : -EIO;
	if (!ret && (!serial_seen || !password_seen))
		ret = -ENOENT;
	if (!ret && ctc_enabled &&
	    (!enable_seen || !operator_seen || !loid_seen ||
	     !ctc_password_seen))
		ret = -EINVAL;
	if (!ret && !ctc_enabled &&
	    (operator_seen || loid_seen || ctc_password_seen))
		ret = -EINVAL;
out:
	clear_bytes(scratch, sizeof(scratch));
	clear_bytes(line, sizeof(line));
	if (fclose(input) && !ret)
		ret = -errno;
	return ret;
}

static int send_identity(const char *path)
{
	struct nl_request attributes = { 0 };
	unsigned char serial[AIROHA_XPON_SERIAL_LEN];
	unsigned char password[AIROHA_XPON_PASSWORD_LEN];
	unsigned char response[BUFFER_SIZE];
	size_t offset = 0;
	int ret;

	ret = read_identity(path, serial, password);
	if (ret)
		goto out_clear;
	ret = add_attribute(&attributes, &offset, AIROHA_XPON_ATTR_SERIAL,
			    serial, sizeof(serial));
	if (!ret)
		ret = add_attribute(&attributes, &offset, AIROHA_XPON_ATTR_PASSWORD,
				    password, sizeof(password));
	if (!ret)
		ret = call_kernel(AIROHA_XPON_CMD_SET_IDENTITY,
				  (struct nlattr *)attributes.attributes, offset, false,
				  response, sizeof(response));
out_clear:
	clear_bytes(&attributes, sizeof(attributes));
	clear_bytes(response, sizeof(response));
	clear_bytes(password, sizeof(password));
	clear_bytes(serial, sizeof(serial));
	return ret < 0 ? ret : 0;
}

static const char *state_name(uint8_t state)
{
	static const char *const names[] = {
		"off", "phy-ready", "O1", "O2", "O3", "O4", "O5", "O6", "O7", "fault",
	};

	return state < sizeof(names) / sizeof(names[0]) ? names[state] : "unknown";
}

static int print_status(void)
{
	unsigned char response[BUFFER_SIZE];
	struct nlmsghdr *header;
	uint8_t state = 0xff, onu = 0xff, calibration = 0, omci_valid = 0;
	uint8_t los_valid = 0, los = 0, lof = 0, rogue = 0, carrier = 0;
	uint8_t optical_fault = 0, ddmi_valid = 0, ddmi_alarm = 0;
	int16_t ddmi_temperature = 0;
	uint16_t omci_port = 0, ddmi_voltage = 0, ddmi_bias = 0;
	uint16_t ddmi_tx_power = 0, ddmi_rx_power = 0;
	uint32_t generation = 0, flags = 0, tcont_count = 0, gem_count = 0;
	uint32_t endpoint_count = 0;
	uint64_t epoch = 0, ploamd_rx = 0, ploamu_tx = 0;
	uint64_t commits = 0, rollbacks = 0, reconciles = 0, qdma_resets = 0;
	uint64_t grant_done = 0, bwmap_errors = 0, fifo_errors = 0;
	uint64_t gem_interleave_errors = 0, tx_late = 0;
	uint64_t alignment_underrun = 0, pop_up_irqs = 0;
	uint64_t fec_stop_events = 0, optical_watchdog_resets = 0;
	uint64_t ber_intervals = 0, bip_errors = 0, rei_tx = 0;
	uint64_t fec_corrected_bytes = 0, fec_corrected_codewords = 0;
	uint64_t fec_uncorrectable_codewords = 0, fec_total_codewords = 0;
	uint64_t fec_seconds = 0;
	int length;
	int ret = call_kernel(AIROHA_XPON_CMD_STATUS_GET, NULL, 0, true,
			      response, sizeof(response));

	if (ret < 0)
		return ret;
	length = ret;
	for (header = (struct nlmsghdr *)response; NLMSG_OK(header, length);
	     header = NLMSG_NEXT(header, length)) {
		struct genlmsghdr *genl;
		struct nlattr *attribute;
		int attrs;

		if (header->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *error = NLMSG_DATA(header);
			return error->error;
		}
		genl = NLMSG_DATA(header);
		attrs = header->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
		for (attribute = (struct nlattr *)((unsigned char *)genl + GENL_HDRLEN);
		     attribute_valid(attribute, attrs);
		     attribute = next_attribute(attribute, &attrs)) {
			void *value = (unsigned char *)attribute + NLA_HDRLEN;

			switch (attribute->nla_type & NLA_TYPE_MASK) {
			case AIROHA_XPON_ATTR_STATE: state = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_ONU_ID: onu = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_CALIBRATION_VALID: calibration = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_OMCC_VALID: omci_valid = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_OMCC_PORT_ID: omci_port = *(uint16_t *)value; break;
			case AIROHA_XPON_ATTR_PLOAMD_RX: memcpy(&ploamd_rx, value, sizeof(ploamd_rx)); break;
			case AIROHA_XPON_ATTR_PLOAMU_TX: memcpy(&ploamu_tx, value, sizeof(ploamu_tx)); break;
			case AIROHA_XPON_ATTR_TCONT_COUNT: tcont_count = *(uint32_t *)value; break;
			case AIROHA_XPON_ATTR_GEM_COUNT: gem_count = *(uint32_t *)value; break;
			case AIROHA_XPON_ATTR_ENDPOINT_COUNT: endpoint_count = *(uint32_t *)value; break;
			case AIROHA_XPON_ATTR_LOS_VALID: los_valid = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_LOS_ASSERTED: los = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_LOF_ASSERTED: lof = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_ROGUE_ASSERTED: rogue = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_CARRIER: carrier = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_OPTICAL_FAULT: optical_fault = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_DDMI_VALID: ddmi_valid = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_DDMI_TEMPERATURE: memcpy(&ddmi_temperature, value, sizeof(ddmi_temperature)); break;
			case AIROHA_XPON_ATTR_DDMI_VOLTAGE: memcpy(&ddmi_voltage, value, sizeof(ddmi_voltage)); break;
			case AIROHA_XPON_ATTR_DDMI_BIAS_CURRENT: memcpy(&ddmi_bias, value, sizeof(ddmi_bias)); break;
			case AIROHA_XPON_ATTR_DDMI_TX_POWER: memcpy(&ddmi_tx_power, value, sizeof(ddmi_tx_power)); break;
			case AIROHA_XPON_ATTR_DDMI_RX_POWER: memcpy(&ddmi_rx_power, value, sizeof(ddmi_rx_power)); break;
			case AIROHA_XPON_ATTR_DDMI_ALARM: ddmi_alarm = *(uint8_t *)value; break;
			case AIROHA_XPON_ATTR_GENERATION: generation = *(uint32_t *)value; break;
			case AIROHA_XPON_ATTR_ACTIVATION_EPOCH: memcpy(&epoch, value, sizeof(epoch)); break;
			case AIROHA_XPON_ATTR_STATUS_FLAGS: flags = *(uint32_t *)value; break;
			case AIROHA_XPON_ATTR_GRAPH_COMMITS: memcpy(&commits, value, sizeof(commits)); break;
			case AIROHA_XPON_ATTR_ROLLBACKS: memcpy(&rollbacks, value, sizeof(rollbacks)); break;
			case AIROHA_XPON_ATTR_RECONCILES: memcpy(&reconciles, value, sizeof(reconciles)); break;
			case AIROHA_XPON_ATTR_QDMA_RESETS: memcpy(&qdma_resets, value, sizeof(qdma_resets)); break;
			case AIROHA_XPON_ATTR_GRANT_DONE: memcpy(&grant_done, value, sizeof(grant_done)); break;
			case AIROHA_XPON_ATTR_BWMAP_ERRORS: memcpy(&bwmap_errors, value, sizeof(bwmap_errors)); break;
			case AIROHA_XPON_ATTR_FIFO_ERRORS: memcpy(&fifo_errors, value, sizeof(fifo_errors)); break;
			case AIROHA_XPON_ATTR_GEM_INTERLEAVE_ERRORS: memcpy(&gem_interleave_errors, value, sizeof(gem_interleave_errors)); break;
			case AIROHA_XPON_ATTR_TX_LATE: memcpy(&tx_late, value, sizeof(tx_late)); break;
			case AIROHA_XPON_ATTR_ALIGNMENT_UNDERRUN: memcpy(&alignment_underrun, value, sizeof(alignment_underrun)); break;
			case AIROHA_XPON_ATTR_POP_UP_IRQS: memcpy(&pop_up_irqs, value, sizeof(pop_up_irqs)); break;
			case AIROHA_XPON_ATTR_FEC_STOP_EVENTS: memcpy(&fec_stop_events, value, sizeof(fec_stop_events)); break;
			case AIROHA_XPON_ATTR_OPTICAL_WATCHDOG_RESETS: memcpy(&optical_watchdog_resets, value, sizeof(optical_watchdog_resets)); break;
			case AIROHA_XPON_ATTR_BER_INTERVALS: memcpy(&ber_intervals, value, sizeof(ber_intervals)); break;
			case AIROHA_XPON_ATTR_BIP_ERRORS: memcpy(&bip_errors, value, sizeof(bip_errors)); break;
			case AIROHA_XPON_ATTR_REI_TX: memcpy(&rei_tx, value, sizeof(rei_tx)); break;
			case AIROHA_XPON_ATTR_FEC_CORRECTED_BYTES: memcpy(&fec_corrected_bytes, value, sizeof(fec_corrected_bytes)); break;
			case AIROHA_XPON_ATTR_FEC_CORRECTED_CODEWORDS: memcpy(&fec_corrected_codewords, value, sizeof(fec_corrected_codewords)); break;
			case AIROHA_XPON_ATTR_FEC_UNCORRECTABLE_CODEWORDS: memcpy(&fec_uncorrectable_codewords, value, sizeof(fec_uncorrectable_codewords)); break;
			case AIROHA_XPON_ATTR_FEC_TOTAL_CODEWORDS: memcpy(&fec_total_codewords, value, sizeof(fec_total_codewords)); break;
			case AIROHA_XPON_ATTR_FEC_SECONDS: memcpy(&fec_seconds, value, sizeof(fec_seconds)); break;
			default: break;
			}
		}
	}
	printf("state=%s onu_id=%u calibration=%u omcc=",
	       state_name(state), onu, calibration);
	if (omci_valid)
		printf("%u", omci_port);
	else
		printf("none");
	printf(" epoch=%llu generation=%u flags=0x%x carrier=%u los=",
	       (unsigned long long)epoch, generation, flags, carrier);
	if (los_valid)
		printf("%u", los);
	else
		printf("unknown");
	printf(" lof=%u rogue=%u ploamd_rx=%llu ploamu_tx=%llu"
	       " optical_fault=%u ddmi_valid=0x%x ddmi_temp=%d"
	       " ddmi_voltage=%u ddmi_bias=%u tx_power=%u rx_power=%u"
	       " ddmi_alarm=0x%x watchdog_resets=%llu"
	       " tconts=%u gems=%u endpoints=%u commits=%llu rollbacks=%llu"
	       " reconciles=%llu qdma_resets=%llu grant_done=%llu"
	       " bwmap_errors=%llu fifo_errors=%llu gem_interleave_errors=%llu"
	       " tx_late=%llu alignment_underrun=%llu pop_up_irqs=%llu"
	       " fec_stop_events=%llu ber_intervals=%llu bip_errors=%llu"
	       " rei_tx=%llu fec_corrected_bytes=%llu"
	       " fec_corrected_codewords=%llu fec_uncorrectable_codewords=%llu"
	       " fec_total_codewords=%llu fec_seconds=%llu\n",
	       lof, rogue, (unsigned long long)ploamd_rx,
	       (unsigned long long)ploamu_tx, optical_fault, ddmi_valid,
	       ddmi_temperature, ddmi_voltage, ddmi_bias, ddmi_tx_power,
	       ddmi_rx_power, ddmi_alarm,
	       (unsigned long long)optical_watchdog_resets,
	       tcont_count, gem_count,
	       endpoint_count, (unsigned long long)commits,
	       (unsigned long long)rollbacks,
	       (unsigned long long)reconciles,
	       (unsigned long long)qdma_resets,
	       (unsigned long long)grant_done,
	       (unsigned long long)bwmap_errors,
	       (unsigned long long)fifo_errors,
	       (unsigned long long)gem_interleave_errors,
	       (unsigned long long)tx_late,
	       (unsigned long long)alignment_underrun,
	       (unsigned long long)pop_up_irqs,
	       (unsigned long long)fec_stop_events,
	       (unsigned long long)ber_intervals,
	       (unsigned long long)bip_errors,
	       (unsigned long long)rei_tx,
	       (unsigned long long)fec_corrected_bytes,
	       (unsigned long long)fec_corrected_codewords,
	       (unsigned long long)fec_uncorrectable_codewords,
	       (unsigned long long)fec_total_codewords,
	       (unsigned long long)fec_seconds);
	return 0;
}

static void usage(const char *program)
{
	fprintf(stderr,
		"Usage: %s status | identity FILE | start | stop\n",
		program);
}

int main(int argc, char **argv)
{
	unsigned char response[BUFFER_SIZE];
	int ret;

	if (argc < 2) {
		usage(argv[0]);
		return 2;
	}
	if (!strcmp(argv[1], "status"))
		ret = print_status();
	else if (!strcmp(argv[1], "identity") && argc == 3)
		ret = send_identity(argv[2]);
	else if (!strcmp(argv[1], "start"))
		ret = call_kernel(AIROHA_XPON_CMD_START, NULL, 0, false,
				  response, sizeof(response));
	else if (!strcmp(argv[1], "stop"))
		ret = call_kernel(AIROHA_XPON_CMD_STOP, NULL, 0, false,
				  response, sizeof(response));
	else {
		usage(argv[0]);
		return 2;
	}
	if (ret < 0) {
		fprintf(stderr, "xponctl: %s\n", strerror(-ret));
		return 1;
	}
	return 0;
}
