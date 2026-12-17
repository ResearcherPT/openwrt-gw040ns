// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "xpon_wan_client.h"

#define XPON_WAN_CONNECT_DEADLINE_MS 2000
#define XPON_WAN_SEND_DEADLINE_MS 1000
#define XPON_WAN_PREPARE_DEADLINE_MS 2000
#define XPON_WAN_COMMIT_DEADLINE_MS 4000
#define XPON_WAN_ABORT_DEADLINE_MS 1500
#define XPON_WAN_FENCE_DEADLINE_MS 10000
#define XPON_WAN_SUSPEND_DEADLINE_MS 4000
#define XPON_WAN_RECOVER_DEADLINE_MS 5000

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static const char *event_name(uint8_t event)
{
	switch (event) {
	case XPON_WAN_PREPARE:
		return "PREPARE";
	case XPON_WAN_COMMIT:
		return "COMMIT";
	case XPON_WAN_ABORT:
		return "ABORT";
	case XPON_WAN_FENCE:
		return "FENCE";
	case XPON_WAN_SUSPEND:
		return "SUSPEND";
	case XPON_WAN_RECOVER:
		return "RECOVER";
	default:
		return NULL;
	}
}

static int compare_handoff(const void *left, const void *right)
{
	const struct xpon_plan_handoff *a = left;
	const struct xpon_plan_handoff *b = right;

	return (a->service_id > b->service_id) -
		(a->service_id < b->service_id);
}

int xpon_wan_format(uint8_t event, uint32_t generation,
	uint64_t activation_epoch, const struct xpon_plan_handoff *handoffs,
	size_t count, char *packet, size_t capacity)
{
	struct xpon_plan_handoff sorted[XPON_PLAN_MAX_HANDOFFS];
	const char *name = event_name(event);
	size_t offset = 0;
	size_t index;
	int length;

	if (!name || !packet || count > XPON_PLAN_MAX_HANDOFFS ||
	    (count && !handoffs) ||
	    ((event == XPON_WAN_ABORT || event == XPON_WAN_FENCE ||
	      event == XPON_WAN_SUSPEND) && count))
		return -EINVAL;
	if (count) {
		memcpy(sorted, handoffs, count * sizeof(sorted[0]));
		qsort(sorted, count, sizeof(sorted[0]), compare_handoff);
	}
	length = snprintf(packet, capacity,
		"XPON-WAN/1 %s %" PRIu32 " %" PRIu64 " %zu\n",
		name, generation, activation_epoch, count);
	if (length < 0 || (size_t)length >= capacity)
		return -EMSGSIZE;
	offset = length;
	for (index = 0; index < count; index++) {
		const struct xpon_plan_handoff *handoff = &sorted[index];
		const char *owner;

		if (index && sorted[index - 1].service_id >=
		    handoff->service_id)
			return -EEXIST;
		if (handoff->type == AIROHA_XPON_HANDOFF_VEIP) {
			if (handoff->local_slot)
				return -EINVAL;
			owner = "VEIP";
		} else if (handoff->type ==
			   AIROHA_XPON_HANDOFF_PPTP_UNI) {
			if (!handoff->local_slot || handoff->local_slot > 4)
				return -EINVAL;
			owner = "PPTP";
		} else {
			return -EINVAL;
		}
		length = snprintf(packet + offset, capacity - offset,
			"SERVICE %08" PRIx32 " %s %u\n",
			handoff->service_id, owner, handoff->local_slot);
		if (length < 0 || (size_t)length >= capacity - offset)
			return -EMSGSIZE;
		offset += length;
	}
	length = snprintf(packet + offset, capacity - offset, "END\n");
	if (length < 0 || (size_t)length >= capacity - offset)
		return -EMSGSIZE;
	offset += length;
	return (int)offset;
}

int xpon_wan_validate_reply(const char *reply, size_t reply_length,
	uint8_t event, uint32_t generation, uint64_t activation_epoch,
	size_t count)
{
	char expected[128];
	size_t cursor;
	unsigned int error = 0;
	const char *wanted = event_name(event);
	int length;

	if (!reply || !wanted || !reply_length || reply_length >= 256 ||
	    reply[reply_length - 1] != '\n' ||
	    memchr(reply, '\0', reply_length) ||
	    memchr(reply, '\r', reply_length) ||
	    memchr(reply, '\n', reply_length - 1))
		return -EPROTO;
	length = snprintf(expected, sizeof(expected),
		"OK %s %" PRIu32 " %" PRIu64 " %zu\n", wanted, generation,
		activation_epoch, count);
	if (length > 0 && (size_t)length == reply_length &&
	    !memcmp(reply, expected, reply_length))
		return 0;
	if (reply_length < sizeof("ERR 1 x\n") - 1 ||
	    memcmp(reply, "ERR ", 4))
		return -EPROTO;
	cursor = 4;
	if (reply[cursor] == '0' &&
	    cursor + 1 < reply_length && reply[cursor + 1] != ' ')
		return -EPROTO;
	while (cursor < reply_length && reply[cursor] != ' ') {
		unsigned int digit;

		if (reply[cursor] < '0' || reply[cursor] > '9')
			return -EPROTO;
		digit = (unsigned int)(reply[cursor] - '0');
		if (error > (UINT_MAX - digit) / 10)
			return -EPROTO;
		error = error * 10 + digit;
		cursor++;
	}
	if (!error || error > 4095 || cursor >= reply_length - 2 ||
	    reply[cursor] != ' ')
		return -EPROTO;
	cursor++;
	if (reply[cursor] == ' ' || reply[reply_length - 2] == ' ')
		return -EPROTO;
	for (; cursor < reply_length - 1; cursor++) {
		unsigned char byte = (unsigned char)reply[cursor];

		if (byte < 0x20 || byte > 0x7e)
			return -EPROTO;
	}
	return -(int)error;
}

static int64_t monotonic_milliseconds(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return -1;
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int wait_socket(int fd, short events, int64_t deadline)
{
	struct pollfd descriptor = {
		.fd = fd,
		.events = events,
	};

	for (;;) {
		int64_t now = monotonic_milliseconds();
		int timeout;
		int ret;

		if (now < 0)
			return -errno;
		if (now >= deadline)
			return -ETIMEDOUT;
		timeout = (int)(deadline - now);
		ret = poll(&descriptor, 1, timeout);
		if (ret > 0) {
			if (descriptor.revents & events)
				return 0;
			if (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL))
				return -EIO;
			continue;
		}
		if (!ret)
			return -ETIMEDOUT;
		if (errno != EINTR)
			return -errno;
	}
}

static int connect_before_deadline(int fd, const struct sockaddr_un *address,
	socklen_t address_length, int64_t deadline)
{
	int ret;

	for (;;) {
		if (!connect(fd, (const struct sockaddr *)address,
			address_length))
			return 0;
		if (errno == EINTR)
			continue;
		if (errno != EINPROGRESS && errno != EAGAIN &&
		    errno != EALREADY)
			return -errno;
		break;
	}
	ret = wait_socket(fd, POLLOUT, deadline);
	if (!ret) {
		int socket_error = 0;
		socklen_t length = sizeof(socket_error);

		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &length))
			return -errno;
		if (socket_error)
			return -socket_error;
	}
	return ret;
}

static int open_connected_socket(const char *socket_path, int64_t deadline)
{
	struct sockaddr_un address = { .sun_family = AF_UNIX };
	socklen_t address_length;
	int socket_type = SOCK_SEQPACKET;
	int flags;
	int fd;
	int ret;

	if (!socket_path || strlen(socket_path) >= sizeof(address.sun_path))
		return -ENAMETOOLONG;
#ifdef SOCK_CLOEXEC
	socket_type |= SOCK_CLOEXEC;
#endif
	fd = socket(AF_UNIX, socket_type, 0);
	if (fd < 0)
		return -errno;
#ifndef SOCK_CLOEXEC
	if (fcntl(fd, F_SETFD, FD_CLOEXEC)) {
		ret = -errno;
		goto error;
	}
#endif
	flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) {
		ret = -errno;
		goto error;
	}
	memcpy(address.sun_path, socket_path, strlen(socket_path) + 1);
	address_length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
		strlen(socket_path) + 1);
	ret = connect_before_deadline(fd, &address, address_length, deadline);
	if (ret)
		goto error;
	return fd;

error:
	close(fd);
	return ret;
}

static int send_before_deadline(int fd, const char *packet, size_t length,
	int64_t deadline)
{
	for (;;) {
		ssize_t sent;
		int ret = wait_socket(fd, POLLOUT, deadline);

		if (ret)
			return ret;
		sent = send(fd, packet, length, MSG_NOSIGNAL);
		if (sent == (ssize_t)length)
			return 0;
		if (sent >= 0)
			return -EIO;
		if (errno != EINTR && errno != EAGAIN &&
		    errno != EWOULDBLOCK)
			return -errno;
	}
}

static ssize_t receive_before_deadline(int fd, char *reply, size_t capacity,
	int64_t deadline)
{
	for (;;) {
		ssize_t received;
		int ret = wait_socket(fd, POLLIN, deadline);

		if (ret)
			return ret;
		received = recv(fd, reply, capacity, MSG_TRUNC);
		if (received >= 0)
			return received;
		if (errno != EINTR && errno != EAGAIN &&
		    errno != EWOULDBLOCK)
			return -errno;
	}
}

int xpon_wan_notify(const char *socket_path, uint8_t event,
	uint32_t generation, uint64_t activation_epoch,
	const struct xpon_plan_handoff *handoffs, size_t count)
{
	char packet[XPON_WAN_MAX_PACKET];
	char reply[256];
	ssize_t received;
	int64_t deadline;
	int64_t budget;
	int length;
	int fd;
	int ret;

	length = xpon_wan_format(event, generation, activation_epoch,
		handoffs, count, packet, sizeof(packet));
	if (length < 0)
		return length;
	deadline = monotonic_milliseconds();
	if (deadline < 0) {
		ret = -errno;
		goto clear;
	}
	/* OMCI is a request/response protocol.  These fixed reply deadlines are
	 * deliberately larger than xpon-wan's event-specific work budgets; the
	 * daemon stops issuing ubus/rtnetlink operations before this client can
	 * time out.  Do not multiply either budget by graph size and block the
	 * single OMCI RX loop for minutes.  FENCE keeps a separate, longer
	 * fail-closed lifecycle budget. */
	switch (event) {
	case XPON_WAN_PREPARE:
		budget = XPON_WAN_PREPARE_DEADLINE_MS;
		break;
	case XPON_WAN_COMMIT:
		budget = XPON_WAN_COMMIT_DEADLINE_MS;
		break;
	case XPON_WAN_ABORT:
		budget = XPON_WAN_ABORT_DEADLINE_MS;
		break;
	case XPON_WAN_FENCE:
		budget = XPON_WAN_FENCE_DEADLINE_MS;
		break;
	case XPON_WAN_SUSPEND:
		budget = XPON_WAN_SUSPEND_DEADLINE_MS;
		break;
	case XPON_WAN_RECOVER:
		budget = XPON_WAN_RECOVER_DEADLINE_MS;
		break;
	default:
		ret = -EINVAL;
		goto clear;
	}
	/* Connection setup has its own bounded phase.  Reset the clock after a
	 * successful connect and again after enqueueing the request; otherwise a
	 * slow connect could consume the daemon's response margin before the
	 * transaction has even started. */
	deadline += XPON_WAN_CONNECT_DEADLINE_MS;
	fd = open_connected_socket(socket_path, deadline);
	if (fd < 0) {
		ret = fd;
		goto clear;
	}
	deadline = monotonic_milliseconds();
	if (deadline < 0) {
		ret = -errno;
		goto out;
	}
	deadline += XPON_WAN_SEND_DEADLINE_MS;
	ret = send_before_deadline(fd, packet, (size_t)length, deadline);
	if (ret)
		goto out;
	deadline = monotonic_milliseconds();
	if (deadline < 0) {
		ret = -errno;
		goto out;
	}
	deadline += budget;
	received = receive_before_deadline(fd, reply, sizeof(reply), deadline);
	if (received < 0) {
		ret = (int)received;
		goto out;
	}
	if (!received || (size_t)received > sizeof(reply)) {
		ret = -EPROTO;
		goto out;
	}
	ret = xpon_wan_validate_reply(reply, received, event, generation,
		activation_epoch, count);
out:
	close(fd);
clear:
	memset(packet, 0, sizeof(packet));
	memset(reply, 0, sizeof(reply));
	return ret;
}

int xpon_wan_preflight(const char *socket_path,
	struct xpon_wan_identity *identity)
{
	struct stat status;
	int64_t deadline;
	int fd;

	if (!socket_path || !identity)
		return -EINVAL;
	if (lstat(socket_path, &status))
		return -errno;
	if (!S_ISSOCK(status.st_mode) || status.st_uid != 0 ||
	    (status.st_mode & 0077))
		return -EPERM;
	deadline = monotonic_milliseconds();
	if (deadline < 0)
		return -errno;
	fd = open_connected_socket(socket_path,
		deadline + XPON_WAN_CONNECT_DEADLINE_MS);
	if (fd < 0)
		return fd;
	close(fd);
	identity->device = (uint64_t)status.st_dev;
	identity->inode = (uint64_t)status.st_ino;
	return 0;
}
