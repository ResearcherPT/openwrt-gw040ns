/* SPDX-License-Identifier: GPL-2.0-only */
#include "xpon_wan_contract.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int xw_error(char error[XW_ERROR_LEN], const char *format, ...)
{
	va_list arguments;

	if (error) {
		va_start(arguments, format);
		vsnprintf(error, XW_ERROR_LEN, format, arguments);
		va_end(arguments);
	}
	return -EINVAL;
}

const char *xw_event_name(enum xw_event event)
{
	switch (event) {
	case XW_EVENT_PREPARE:
		return "PREPARE";
	case XW_EVENT_COMMIT:
		return "COMMIT";
	case XW_EVENT_ABORT:
		return "ABORT";
	case XW_EVENT_FENCE:
		return "FENCE";
	case XW_EVENT_SUSPEND:
		return "SUSPEND";
	case XW_EVENT_RECOVER:
		return "RECOVER";
	default:
		return NULL;
	}
}

const char *xw_owner_name(enum xw_owner owner)
{
	switch (owner) {
	case XW_OWNER_VEIP:
		return "VEIP";
	case XW_OWNER_PPTP:
		return "PPTP";
	default:
		return NULL;
	}
}

static int xw_parse_event(const char *word, enum xw_event *event)
{
	if (!strcmp(word, "PREPARE"))
		*event = XW_EVENT_PREPARE;
	else if (!strcmp(word, "COMMIT"))
		*event = XW_EVENT_COMMIT;
	else if (!strcmp(word, "ABORT"))
		*event = XW_EVENT_ABORT;
	else if (!strcmp(word, "FENCE"))
		*event = XW_EVENT_FENCE;
	else if (!strcmp(word, "SUSPEND"))
		*event = XW_EVENT_SUSPEND;
	else if (!strcmp(word, "RECOVER"))
		*event = XW_EVENT_RECOVER;
	else
		return -EINVAL;
	return 0;
}

static int xw_parse_owner(const char *word, enum xw_owner *owner)
{
	if (!strcmp(word, "VEIP"))
		*owner = XW_OWNER_VEIP;
	else if (!strcmp(word, "PPTP"))
		*owner = XW_OWNER_PPTP;
	else
		return -EINVAL;
	return 0;
}

static int xw_parse_u64(const char *word, uint64_t *value)
{
	char *end = NULL;
	unsigned long long parsed;

	if (!word[0] || word[0] == '-' || word[0] == '+')
		return -EINVAL;
	errno = 0;
	parsed = strtoull(word, &end, 10);
	if (errno || !end || *end)
		return -EINVAL;
	*value = (uint64_t)parsed;
	return 0;
}

static int xw_parse_count(const char *word, size_t *value)
{
	uint64_t parsed;

	if (xw_parse_u64(word, &parsed) || parsed > XW_MAX_SERVICES)
		return -EINVAL;
	*value = (size_t)parsed;
	return 0;
}

static int xw_parse_id(const char *word, uint32_t *value)
{
	char *end = NULL;
	unsigned long parsed;
	size_t index;

	if (strlen(word) != 8)
		return -EINVAL;
	for (index = 0; index < 8; index++) {
		if (!((word[index] >= '0' && word[index] <= '9') ||
		      (word[index] >= 'a' && word[index] <= 'f')))
			return -EINVAL;
	}
	errno = 0;
	parsed = strtoul(word, &end, 16);
	if (errno || !end || *end || parsed > UINT32_MAX)
		return -EINVAL;
	*value = (uint32_t)parsed;
	return 0;
}

static int xw_split_line(char *line, char **words, size_t max_words)
{
	char *save = NULL;
	char *word;
	size_t count = 0;

	for (word = strtok_r(line, " ", &save); word;
	     word = strtok_r(NULL, " ", &save)) {
		if (count == max_words)
			return -E2BIG;
		words[count++] = word;
	}
	return (int)count;
}

static int xw_validate_snapshot(struct xw_snapshot *snapshot,
				char error[XW_ERROR_LEN])
{
	size_t index;

	if (!snapshot->activation_epoch)
		return xw_error(error, "activation epoch must be non-zero");
	if ((snapshot->event == XW_EVENT_ABORT ||
	     snapshot->event == XW_EVENT_FENCE ||
	     snapshot->event == XW_EVENT_SUSPEND) &&
	    snapshot->service_count)
		return xw_error(error, "%s must have zero services",
				xw_event_name(snapshot->event));

	for (index = 0; index < snapshot->service_count; index++) {
		struct xw_service *service = &snapshot->service[index];

		if (index &&
		    snapshot->service[index - 1].service_id >= service->service_id)
			return xw_error(error,
					"service ids must be unique and sorted");
		if (service->owner == XW_OWNER_VEIP && service->port)
			return xw_error(error, "VEIP port must be zero");
		if (service->owner == XW_OWNER_PPTP &&
		    (service->port < 1 || service->port > 4))
			return xw_error(error, "PPTP port must be 1..4");
		snprintf(service->device, sizeof(service->device), "xps%08x",
			 service->service_id);
	}
	return 0;
}

int xw_snapshot_parse(const char *packet, size_t packet_len,
		      struct xw_snapshot *snapshot,
		      char error[XW_ERROR_LEN])
{
	char copy[XW_MAX_PACKET + 1];
	char *lines[XW_MAX_SERVICES + 3];
	char *words[6];
	char *save = NULL;
	char *line;
	size_t line_count = 0;
	size_t expected_count;
	size_t index;
	int word_count;

	if (!packet || !snapshot || !packet_len || packet_len > XW_MAX_PACKET)
		return xw_error(error, "invalid packet length");
	if (memchr(packet, '\0', packet_len))
		return xw_error(error, "embedded NUL");
	for (index = 0; index < packet_len; index++) {
		if (packet[index] == '\r' || packet[index] == '\t' ||
		    (packet[index] == ' ' && index &&
		     packet[index - 1] == ' ') ||
		    (packet[index] == '\n' && index &&
		     packet[index - 1] == '\n'))
			return xw_error(error, "non-canonical whitespace");
	}
	memcpy(copy, packet, packet_len);
	copy[packet_len] = '\0';
	if (copy[packet_len - 1] == '\n') {
		copy[--packet_len] = '\0';
		if (packet_len && copy[packet_len - 1] == '\n')
			return xw_error(error, "multiple trailing newlines");
	}
	if (!packet_len)
		return xw_error(error, "empty packet");

	for (line = strtok_r(copy, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		if (line_count == sizeof(lines) / sizeof(lines[0]))
			return xw_error(error, "too many lines");
		if (!line[0] || line[0] == ' ' ||
		    line[strlen(line) - 1] == ' ')
			return xw_error(error, "non-canonical whitespace");
		lines[line_count++] = line;
	}
	if (line_count < 2)
		return xw_error(error, "truncated snapshot");

	memset(snapshot, 0, sizeof(*snapshot));
	word_count = xw_split_line(lines[0], words,
				   sizeof(words) / sizeof(words[0]));
	if (word_count != 5 || strcmp(words[0], "XPON-WAN/1"))
		return xw_error(error, "invalid header");
	if (xw_parse_event(words[1], &snapshot->event) ||
	    xw_parse_u64(words[2], &snapshot->generation) ||
	    xw_parse_u64(words[3], &snapshot->activation_epoch) ||
	    xw_parse_count(words[4], &expected_count))
		return xw_error(error, "invalid header value");
	if (snapshot->generation > UINT32_MAX)
		return xw_error(error, "generation exceeds kernel ABI");
	if (line_count != expected_count + 2 ||
	    strcmp(lines[line_count - 1], "END"))
		return xw_error(error, "line count or END mismatch");

	snapshot->service_count = expected_count;
	for (index = 0; index < expected_count; index++) {
		struct xw_service *service = &snapshot->service[index];
		uint64_t port;

		word_count = xw_split_line(lines[index + 1], words,
					   sizeof(words) / sizeof(words[0]));
		if (word_count != 4 || strcmp(words[0], "SERVICE") ||
		    xw_parse_id(words[1], &service->service_id) ||
		    xw_parse_owner(words[2], &service->owner) ||
		    xw_parse_u64(words[3], &port) || port > UINT8_MAX)
			return xw_error(error, "invalid SERVICE at index %zu",
					index);
		service->port = (uint8_t)port;
	}
	return xw_validate_snapshot(snapshot, error);
}

int xw_snapshot_format(const struct xw_snapshot *snapshot,
		       char *packet, size_t packet_size)
{
	const char *event;
	size_t offset = 0;
	size_t index;
	int written;

	if (!snapshot || !packet || !packet_size)
		return -EINVAL;
	event = xw_event_name(snapshot->event);
	if (!event || snapshot->service_count > XW_MAX_SERVICES)
		return -EINVAL;
	written = snprintf(packet, packet_size,
			   "XPON-WAN/1 %s %" PRIu64 " %" PRIu64 " %zu\n",
			   event, snapshot->generation,
			   snapshot->activation_epoch, snapshot->service_count);
	if (written < 0 || (size_t)written >= packet_size)
		return -ENOSPC;
	offset = (size_t)written;
	for (index = 0; index < snapshot->service_count; index++) {
		const struct xw_service *service = &snapshot->service[index];
		const char *owner = xw_owner_name(service->owner);

		if (!owner)
			return -EINVAL;
		written = snprintf(packet + offset, packet_size - offset,
				   "SERVICE %08x %s %u\n",
				   service->service_id, owner, service->port);
		if (written < 0 || (size_t)written >= packet_size - offset)
			return -ENOSPC;
		offset += (size_t)written;
	}
	written = snprintf(packet + offset, packet_size - offset, "END\n");
	if (written < 0 || (size_t)written >= packet_size - offset)
		return -ENOSPC;
	offset += (size_t)written;
	return (int)offset;
}

bool xw_snapshot_equal(const struct xw_snapshot *left,
		       const struct xw_snapshot *right,
		       bool compare_event)
{
	size_t index;

	if (!left || !right ||
	    (compare_event && left->event != right->event) ||
	    left->generation != right->generation ||
	    left->activation_epoch != right->activation_epoch ||
	    left->service_count != right->service_count)
		return false;
	for (index = 0; index < left->service_count; index++) {
		const struct xw_service *a = &left->service[index];
		const struct xw_service *b = &right->service[index];

		if (a->service_id != b->service_id ||
		    a->owner != b->owner || a->port != b->port)
			return false;
	}
	return true;
}
