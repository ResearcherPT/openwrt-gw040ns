// SPDX-License-Identifier: GPL-2.0-only
/*
 * xpond owns the OMCI transport boundary.  It intentionally does not execute
 * shell commands or alter UCI in response to an OLT packet.  Managed-entity
 * transactions go through the clean-room MIB engine, the transactional xPON
 * v4 provider and the separate xpon-wan adapter.
 */
#include <errno.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "omci_engine.h"
#include "omci_inventory.h"
#include "omci_schema.h"
#include "xpon_provider.h"
#include "xpon_wan_client.h"

#define OMCI_BASELINE_WIRE_LEN 44
#define OMCI_EXTENDED_MIN_WIRE_LEN 10
#define OMCI_EXTENDED_MAX_WIRE_LEN 1980
#define OMCI_DEVICE_ID_BASELINE 0x0a
#define OMCI_DEVICE_ID_EXTENDED 0x0b
#define OMCI_RESPONSE_BIT 0x20
#define XPOND_MIB_SNAPSHOT "/var/run/xpond/mib.snapshot"

static volatile sig_atomic_t running = 1;

static uint16_t xpond_get_be16(const unsigned char *value)
{
	return (uint16_t)value[0] << 8 | value[1];
}

static const char *xpond_omci_action_name(uint8_t action)
{
	switch (action) {
	case OMCI_ACTION_CREATE:
		return "Create";
	case OMCI_ACTION_DELETE:
		return "Delete";
	case OMCI_ACTION_SET:
		return "Set";
	case OMCI_ACTION_GET:
		return "Get";
	case OMCI_ACTION_GET_ALL_ALARMS:
		return "GetAllAlarms";
	case OMCI_ACTION_GET_ALL_ALARMS_NEXT:
		return "GetAllAlarmsNext";
	case OMCI_ACTION_MIB_UPLOAD:
		return "MibUpload";
	case OMCI_ACTION_MIB_UPLOAD_NEXT:
		return "MibUploadNext";
	case OMCI_ACTION_MIB_RESET:
		return "MibReset";
	case OMCI_ACTION_GET_NEXT:
		return "GetNext";
	case OMCI_ACTION_GET_CURRENT_DATA:
		return "GetCurrentData";
	case OMCI_ACTION_SET_TABLE:
		return "SetTable";
	default:
		return "Unknown";
	}
}

static bool xpond_omci_action_has_result(uint8_t action)
{
	switch (action) {
	case OMCI_ACTION_CREATE:
	case OMCI_ACTION_DELETE:
	case OMCI_ACTION_SET:
	case OMCI_ACTION_GET:
	case OMCI_ACTION_MIB_RESET:
	case OMCI_ACTION_GET_NEXT:
	case OMCI_ACTION_GET_CURRENT_DATA:
	case OMCI_ACTION_SET_TABLE:
		return true;
	default:
		return false;
	}
}

static int parse_ready_fd(const char *text, int *ready_fd)
{
	char *end;
	long value;

	errno = 0;
	value = strtol(text, &end, 10);
	if (errno || !*text || *end || value < 3 || value > 1023)
		return -EINVAL;
	*ready_fd = value;
	return 0;
}

static int signal_transport_ready(int *ready_fd)
{
	static const char ready[] = "READY\n";
	ssize_t written;
	int error = 0;

	if (*ready_fd < 0)
		return 0;
	written = write(*ready_fd, ready, sizeof(ready) - 1);
	if (written != (ssize_t)(sizeof(ready) - 1))
		error = written < 0 ? -errno : -EIO;
	if (close(*ready_fd) && !error)
		error = -errno;
	*ready_fd = -1;
	return error;
}

static void stop(int signal_number)
{
	(void)signal_number;
	running = 0;
}

static bool health_interval_elapsed(struct timespec *deadline)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return true;
	if (now.tv_sec < deadline->tv_sec ||
	    (now.tv_sec == deadline->tv_sec &&
	     now.tv_nsec < deadline->tv_nsec))
		return false;
	*deadline = now;
	deadline->tv_sec++;
	return true;
}

static int open_omci(const char *interface)
{
	struct sockaddr_ll address = { 0 };
	unsigned int index = if_nametoindex(interface);
	int fd;

	if (!index)
		return -ENODEV;
	fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
	if (fd < 0)
		return -errno;
	address.sll_family = AF_PACKET;
	address.sll_protocol = htons(ETH_P_ALL);
	address.sll_ifindex = index;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address))) {
		int error = -errno;
		close(fd);
		return error;
	}
	return fd;
}

static int observe_ethernet_unis(struct omci_runtime_telemetry *telemetry,
	uint8_t port_count)
{
	int fd;
	uint8_t slot;

	if (!telemetry || !port_count || port_count > OMCI_RUNTIME_UNI_MAX)
		return -EINVAL;
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	for (slot = 0; slot < port_count; slot++) {
		struct ifreq request = { 0 };
		int length = snprintf(request.ifr_name,
			sizeof(request.ifr_name), "lan%u", slot + 1U);

		if (length < 0 || (size_t)length >= sizeof(request.ifr_name)) {
			close(fd);
			return -ENAMETOOLONG;
		}
		if (!ioctl(fd, SIOCGIFFLAGS, &request)) {
			telemetry->uni_present[slot] = true;
			telemetry->uni_carrier[slot] =
				!!(request.ifr_flags & IFF_RUNNING);
		} else if (errno != ENODEV && errno != ENXIO) {
			int error = -errno;

			close(fd);
			return error;
		}
	}
	if (close(fd))
		return -errno;
	return 0;
}

static int flush_autonomous(struct omci_engine *engine, int fd)
{
	uint8_t wire[OMCI_BASELINE_WIRE_LENGTH];
	size_t wire_length;
	int ret;

	for (;;) {
		ssize_t sent;

		ret = omci_engine_poll_autonomous(engine, wire, sizeof(wire),
			&wire_length);
		if (ret == -EAGAIN)
			return 0;
		if (ret)
			return ret;
		sent = send(fd, wire, wire_length, 0);
		if (sent != (ssize_t)wire_length)
			return sent < 0 ? -errno : -EIO;
		/* poll_autonomous uses at-least-once persistence: the queued record
		 * remains in the previous atomic snapshot until transmission succeeds.
		 * Persisting the dequeue here prevents replay after a clean restart. */
		ret = omci_engine_snapshot_save(engine);
		if (ret)
			return ret;
	}
}

static int wait_for_activation(struct xpon_provider *provider)
{
	unsigned int polls = 0;

	while (running) {
		int ret = xpon_provider_ready(provider);

		if (!ret)
			return 0;
		if (ret != -EAGAIN && ret != -ENOLINK)
			return ret;
		if (!(polls++ % 20))
			syslog(LOG_INFO,
				"activation-wait: O5/OMCC not ready reason=%s",
				ret == -ENOLINK ? "optical-state" :
						  "graph/reconcile");
		/* Do not consume the packet socket while state is converging.  The
		 * first MIB Reset can be queued immediately after the OLT moves the
		 * ONU to O5, between two status reads.  Draining here would discard
		 * that valid transaction; leave it buffered until the coherent engine
		 * and graph are ready to answer. */
		ret = poll(NULL, 0, 250);
		if (ret < 0 && errno != EINTR)
			return -errno;
	}
	return -EINTR;
}

/* The stock OMCI daemon moves its internal generic payload at offset 10 to
 * the wire position at offset 8, then sends 44 bytes for a baseline message.
 * `omci` is a raw PON data netdev, so there is no Ethernet header to strip
 * here.  Extended messages retain the 10-byte wire header and carry their
 * big-endian data length at bytes 8..9. */
static int validate_omci_frame(const unsigned char *frame, size_t length)
{
	unsigned int payload_length;

	if (length < 4)
		return -EPROTO;
	if (frame[3] == OMCI_DEVICE_ID_BASELINE)
		return length == OMCI_BASELINE_WIRE_LEN ? 0 : -EMSGSIZE;
	if (frame[3] != OMCI_DEVICE_ID_EXTENDED ||
	    length < OMCI_EXTENDED_MIN_WIRE_LEN)
		return -EPROTO;
	payload_length = (unsigned int)frame[8] << 8 | frame[9];
	if (payload_length > OMCI_EXTENDED_MAX_WIRE_LEN -
		    OMCI_EXTENDED_MIN_WIRE_LEN ||
	    length != OMCI_EXTENDED_MIN_WIRE_LEN + payload_length)
		return -EMSGSIZE;
	return 0;
}

int main(int argc, char **argv)
{
	const char *interface = "omci";
	const char *data_interface = "pon";
	unsigned char frame[2048];
	unsigned char response[2048];
	struct omci_inventory inventory;
	struct omci_engine *engine = NULL;
	struct xpon_provider *provider = NULL;
	struct pollfd pollfd;
	struct timespec health_deadline = { 0 };
	int ret;
	int fd;
	int ready_fd = -1;
	int argument = 1;
	int exit_status = 0;

	if (argc == 2 && !strcmp(argv[1], "--wan-preflight")) {
		struct xpon_wan_identity identity;

		ret = xpon_wan_preflight(XPON_WAN_SOCKET_PATH, &identity);
		if (ret) {
			fprintf(stderr, "xpond: xpon-wan preflight failed: %s\n",
				strerror(-ret));
			return 1;
		}
		return 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "--ready-fd")) {
		ret = parse_ready_fd(argv[2], &ready_fd);
		if (ret) {
			fprintf(stderr, "xpond: invalid readiness descriptor\n");
			return 2;
		}
		argument = 3;
	}
	if (argc - argument > 2) {
		fprintf(stderr,
			"Usage: %s [--ready-fd FD] [omci-interface [pon-interface]]\n",
			argv[0]);
		return 2;
	}
	if (argc > argument)
		interface = argv[argument];
	if (argc > argument + 1)
		data_interface = argv[argument + 1];
	omci_inventory_defaults(&inventory);
	ret = omci_inventory_load_file(&inventory, "/etc/xpond/inventory");
	if (ret && ret != -ENOENT) {
		fprintf(stderr, "xpond: invalid hardware inventory: %s\n",
			strerror(-ret));
		omci_inventory_clear(&inventory);
		return 1;
	}
	ret = omci_inventory_load_identity(&inventory,
		"/etc/xpond/identity");
	if (ret || !inventory.serial_valid) {
		fprintf(stderr, "xpond: cannot load root-only ONU identity: %s\n",
			strerror(ret ? -ret : EINVAL));
		omci_inventory_clear(&inventory);
		return 1;
	}
	ret = omci_inventory_load_mac(&inventory, data_interface);
	if (ret) {
		fprintf(stderr, "xpond: cannot read %s MAC: %s\n",
			data_interface, strerror(-ret));
		omci_inventory_clear(&inventory);
		return 1;
	}
	fd = open_omci(interface);
	if (fd < 0) {
		fprintf(stderr, "xpond: cannot bind %s: %s\n", interface, strerror(-fd));
		omci_inventory_clear(&inventory);
		return 1;
	}
	openlog("xpond", LOG_PID, LOG_DAEMON);
	syslog(LOG_INFO, "OMCI transport attached to %s", interface);
	signal(SIGINT, stop);
	signal(SIGTERM, stop);
	/* READY is emitted only after the OMCI packet socket is bound and the
	 * exact Generic Netlink ABI/capabilities required by the compiler have
	 * been validated.  The supervisor can therefore START optical activation
	 * without the former window in which early OMCI frames had no consumer. */
	provider = xpon_provider_create();
	if (!provider) {
		syslog(LOG_ERR, "cannot attach xPON Generic Netlink v4");
		exit_status = 1;
		goto out;
	}
	ret = xpon_provider_constrain_inventory(provider, &inventory);
	if (ret) {
		syslog(LOG_ERR,
			"kernel xPON resource limits cannot represent the ONU inventory: %s",
			strerror(-ret));
		exit_status = 1;
		goto out;
	}
	ret = signal_transport_ready(&ready_fd);
	if (ret) {
		syslog(LOG_ERR, "cannot signal OMCI transport readiness: %s",
			strerror(-ret));
		exit_status = 1;
		goto out;
	}
	while (running) {
		bool wan_ready = true;

		if (!provider)
			provider = xpon_provider_create();
		if (!provider) {
			syslog(LOG_ERR, "cannot attach xPON Generic Netlink v4");
			exit_status = 1;
			break;
		}
		ret = wait_for_activation(provider);
		if (ret) {
			if (ret != -EINTR)
				syslog(LOG_ERR,
					"cannot enter coherent O5/OMCC session: %s",
					strerror(-ret));
			xpon_provider_destroy(provider);
			provider = NULL;
			if (ret == -EUCLEAN) {
				exit_status = 1;
				break;
			}
			continue;
		}
		ret = xpon_provider_constrain_inventory(provider, &inventory);
		if (ret) {
			syslog(LOG_ERR,
				"kernel xPON resource limits cannot represent the ONU inventory: %s",
				strerror(-ret));
			exit_status = 1;
			break;
		}
		engine = omci_engine_create(xpon_provider_operations(), provider,
			&inventory);
		if (!engine) {
			syslog(LOG_ERR, "cannot initialize OMCI engine");
			exit_status = 1;
			break;
		}
		ret = omci_engine_snapshot_configure(engine, XPOND_MIB_SNAPSHOT,
			xpon_provider_activation_epoch(provider));
		if (ret && ret != -ENOENT &&
		    !((ret == -ESTALE || ret == -EBADMSG) &&
		      xpon_provider_generation(provider) == 0)) {
			syslog(LOG_ERR,
				"cannot restore coherent runtime MIB: %s",
				strerror(-ret));
			exit_status = 1;
			break;
		}
		ret = xpon_provider_bootstrap(provider,
			omci_engine_committed_mib(engine));
		if (ret ||
		    omci_engine_set_generation(engine,
			    xpon_provider_generation(provider)) ||
		    omci_engine_snapshot_save(engine)) {
			syslog(LOG_ERR,
				"cannot bootstrap transactional graph: %s",
				strerror(ret ? -ret : EIO));
			exit_status = 1;
			break;
		}
		health_deadline = (struct timespec){ 0 };
		pollfd.fd = fd;
		pollfd.events = POLLIN;
		syslog(LOG_INFO,
			"O5/OMCC session ready (epoch=%llu generation=%u)",
			(unsigned long long)
				xpon_provider_activation_epoch(provider),
			xpon_provider_generation(provider));
		while (running) {
			int ready = poll(&pollfd, 1, 1000);

			if (ready < 0) {
				if (errno == EINTR)
					continue;
				syslog(LOG_ERR, "poll: %m");
				exit_status = 1;
				break;
			}
			if (ready &&
			    (pollfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
				syslog(LOG_ERR,
					"OMCI packet socket entered an error state (revents=0x%x)",
					pollfd.revents);
				exit_status = 1;
				break;
			}
			/*
			 * A busy OMCC must not starve epoch/O5/graph/WAN health.
			 * xpon-wan restart is recovered from its exact durable snapshot;
			 * only an explicit no-snapshot reply falls back to idempotent
			 * PREPARE+COMMIT.  OMCI mutations remain paused while its socket
			 * is absent.
			 */
			if (health_interval_elapsed(&health_deadline)) {
				struct omci_runtime_telemetry telemetry;

				ret = xpon_provider_health(provider);
				if (ret == -EAGAIN) {
					if (wan_ready)
						syslog(LOG_WARNING,
							"xPON/WAN temporarily unavailable; OMCI mutations paused");
					wan_ready = false;
				} else if (ret == -ENOLINK ||
					   ret == -ESTALE) {
					syslog(LOG_NOTICE,
						"full activation boundary detected; restarting supervised OMCI socket");
					exit_status = 1;
					break;
				} else if (ret) {
					syslog(LOG_ERR,
						"xPON transaction health is unrecoverable: %s",
						strerror(-ret));
					exit_status = 1;
					break;
				} else if (!wan_ready) {
					wan_ready = true;
					syslog(LOG_INFO,
						"xpon-wan handoff resynchronized");
				}
				/*
				 * Health is deliberately gated before telemetry and
				 * autonomous transmission: an epoch/O5 transition must
				 * never emit a stale alarm or AVC on the new OMCC.
				 */
				if (!ret) {
					ret = xpon_provider_telemetry(provider,
						&telemetry);
					if (!ret)
						ret = observe_ethernet_unis(&telemetry,
							inventory.ethernet_ports);
					if (!ret)
						ret = omci_engine_observe(engine,
							&telemetry);
					if (!ret)
						ret = flush_autonomous(engine, fd);
					if (ret) {
						syslog(LOG_ERR,
							"cannot update OMCI alarm/AVC/PM state: %s",
							strerror(-ret));
						exit_status = 1;
						break;
					}
				}
			}
			if (!ready)
				continue;
			if (!wan_ready) {
				/* Keep OMCI requests queued.  OLT retransmission plus the
				 * duplicate-TCI cache provide idempotence; consuming them here
				 * would lose the first MIB request after same-epoch recovery.
				 * Avoid a busy loop while POLLIN remains asserted. */
				(void)poll(NULL, 0, 100);
				continue;
			}
			if (pollfd.revents & POLLIN) {
				ssize_t length = recv(fd, frame, sizeof(frame), 0);
				size_t response_length;
				uint16_t class_id, entity_id, tci;
				uint8_t action;
				int valid;

				if (length < 0) {
					if (errno != EINTR)
						syslog(LOG_WARNING, "OMCI receive: %m");
					continue;
				}
				valid = validate_omci_frame(frame, length);
				/* Payload and identity material are deliberately never logged. */
				if (valid) {
					syslog(LOG_WARNING,
						"dropped malformed OMCI frame: %s",
						strerror(-valid));
					continue;
				}
				/* AF_PACKET can see this process's own response.  OMCI
				 * responses must never re-enter the dispatcher. */
				if (frame[2] & OMCI_RESPONSE_BIT)
					continue;
				tci = xpond_get_be16(frame);
				action = frame[2] & 0x1f;
				class_id = xpond_get_be16(frame + 4);
				entity_id = xpond_get_be16(frame + 6);
				/* Header metadata is enough to identify a stuck ME transaction.
				 * Never add the payload: it can carry operator policy or secrets. */
				syslog(LOG_INFO,
					"omci-rx: format=%s tci=0x%04x action=%s(%u) class=%u entity=0x%04x epoch=%llu generation=%u",
					frame[3] == OMCI_DEVICE_ID_BASELINE ?
						"baseline" : "extended",
					tci, xpond_omci_action_name(action), action,
					class_id, entity_id,
					(unsigned long long)
						xpon_provider_activation_epoch(provider),
					xpon_provider_generation(provider));
				valid = omci_engine_process(engine, frame, length,
					response, sizeof(response),
					&response_length);
				if (valid) {
					syslog(LOG_WARNING,
						"cannot form OMCI response: %s",
						strerror(-valid));
					continue;
				}
				if (xpond_omci_action_has_result(action)) {
					size_t result_offset =
						frame[3] == OMCI_DEVICE_ID_BASELINE ? 8 : 10;
					unsigned int result = response_length > result_offset ?
						response[result_offset] : 0xff;

					syslog(result ? LOG_WARNING : LOG_INFO,
						"omci-response: tci=0x%04x action=%s class=%u entity=0x%04x result=%u bytes=%zu generation=%u",
						tci, xpond_omci_action_name(action),
						class_id, entity_id, result,
						response_length,
						xpon_provider_generation(provider));
				} else {
					syslog(LOG_INFO,
						"omci-response: tci=0x%04x action=%s class=%u entity=0x%04x bytes=%zu generation=%u",
						tci, xpond_omci_action_name(action),
						class_id, entity_id, response_length,
						xpon_provider_generation(provider));
				}
				{
					ssize_t sent = send(fd, response,
						response_length, 0);

					if (sent < 0)
						syslog(LOG_WARNING,
							"OMCI response transmit: %m");
					else if (sent != (ssize_t)response_length)
						syslog(LOG_WARNING,
							"OMCI response transmit was short (%zd/%zu)",
							sent, response_length);
				}
				if (xpon_provider_poisoned(provider)) {
					syslog(LOG_ERR,
						"transaction outcome was uncertain; forcing full supervised restart");
					exit_status = 1;
					break;
				}
			}
		}
		/* Leaving the OMCI session is a terminal coordinator boundary.  Fence
		 * the local handoff before destroying the provider; the outer cleanup
		 * cannot do it afterwards and the supervisor will STOP the kernel next. */
		if (provider && xpon_provider_fence(provider))
			exit_status = 1;
		omci_engine_destroy(engine);
		engine = NULL;
		xpon_provider_destroy(provider);
		provider = NULL;
		if (exit_status)
			break;
	}
out:
	if (provider && xpon_provider_fence(provider))
		exit_status = 1;
	if (ready_fd >= 0)
		close(ready_fd);
	close(fd);
	omci_engine_destroy(engine);
	xpon_provider_destroy(provider);
	omci_inventory_clear(&inventory);
	closelog();
	return exit_status;
}
