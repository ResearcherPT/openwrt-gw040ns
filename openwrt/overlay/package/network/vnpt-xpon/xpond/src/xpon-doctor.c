// SPDX-License-Identifier: GPL-2.0-only
/*
 * Read-only post-boot diagnostics for the GW040-NS clean-room xPON stack.
 *
 * This program deliberately has no command capable of loading identity,
 * starting/stopping the PON, transmitting a packet, or touching MMIO/I2C.
 * It consumes status already exported by the kernel, sysfs/procfs metadata,
 * and xpon-wan's non-secret durable desired snapshot.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "airoha_xpon_uapi.h"
#include "xpon_netlink.h"
#include "xpon_wan_client.h"

#define DOCTOR_IDENTITY_PATH "/etc/xpond/identity"
#define DOCTOR_WAN_SNAPSHOT "/var/run/xpon-wan/desired.snapshot"
#define DOCTOR_MAX_RESULTS 160U
#define DOCTOR_MAX_SERVICES 32U
#define DOCTOR_MAX_SNAPSHOT 8192U
#define DOCTOR_DETAIL_LEN 320U
#define DOCTOR_ID_LEN 56U

enum doctor_stage {
	DOCTOR_PREFLIGHT,
	DOCTOR_ACTIVATION,
	DOCTOR_INTERNET,
};

enum doctor_level {
	DOCTOR_PASS,
	DOCTOR_INFO,
	DOCTOR_WARN,
	DOCTOR_FAIL,
	DOCTOR_UNKNOWN,
};

struct doctor_result {
	enum doctor_level level;
	char id[DOCTOR_ID_LEN];
	char detail[DOCTOR_DETAIL_LEN];
};

struct doctor_report {
	struct doctor_result result[DOCTOR_MAX_RESULTS];
	size_t count;
	unsigned int passed;
	unsigned int info;
	unsigned int warnings;
	unsigned int failures;
	unsigned int unknown;
	bool json;
};

struct doctor_service {
	uint32_t id;
	bool veip;
	uint8_t port;
	char device[IFNAMSIZ];
	uint64_t rx_packets;
	uint64_t tx_packets;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	bool stats_valid;
};

struct doctor_snapshot {
	char event[9];
	uint32_t generation;
	uint64_t activation_epoch;
	size_t service_count;
	struct doctor_service service[DOCTOR_MAX_SERVICES];
};

static const char *doctor_level_name(enum doctor_level level)
{
	switch (level) {
	case DOCTOR_PASS:
		return "PASS";
	case DOCTOR_INFO:
		return "INFO";
	case DOCTOR_WARN:
		return "WARN";
	case DOCTOR_FAIL:
		return "FAIL";
	case DOCTOR_UNKNOWN:
		return "UNKNOWN";
	default:
		return "INVALID";
	}
}

static const char *doctor_stage_name(enum doctor_stage stage)
{
	switch (stage) {
	case DOCTOR_PREFLIGHT:
		return "preflight";
	case DOCTOR_ACTIVATION:
		return "activation";
	case DOCTOR_INTERNET:
		return "internet";
	default:
		return "invalid";
	}
}

static const char *doctor_state_name(uint8_t state)
{
	static const char *const names[] = {
		"off", "phy-ready", "O1", "O2", "O3", "O4", "O5",
		"O6", "O7", "fault",
	};

	return state < sizeof(names) / sizeof(names[0]) ? names[state] :
		"unknown";
}

static void doctor_add(struct doctor_report *report, enum doctor_level level,
	const char *id, const char *format, ...)
{
	struct doctor_result *result;
	va_list arguments;

	if (report->count >= DOCTOR_MAX_RESULTS) {
		report->failures++;
		return;
	}
	result = &report->result[report->count++];
	result->level = level;
	snprintf(result->id, sizeof(result->id), "%s", id);
	va_start(arguments, format);
	vsnprintf(result->detail, sizeof(result->detail), format, arguments);
	va_end(arguments);
	switch (level) {
	case DOCTOR_PASS:
		report->passed++;
		break;
	case DOCTOR_INFO:
		report->info++;
		break;
	case DOCTOR_WARN:
		report->warnings++;
		break;
	case DOCTOR_FAIL:
		report->failures++;
		break;
	case DOCTOR_UNKNOWN:
		report->unknown++;
		break;
	}
}

static void doctor_json_string(const char *value)
{
	const unsigned char *cursor = (const unsigned char *)value;

	putchar('"');
	for (; *cursor; cursor++) {
		switch (*cursor) {
		case '"':
			fputs("\\\"", stdout);
			break;
		case '\\':
			fputs("\\\\", stdout);
			break;
		case '\b':
			fputs("\\b", stdout);
			break;
		case '\f':
			fputs("\\f", stdout);
			break;
		case '\n':
			fputs("\\n", stdout);
			break;
		case '\r':
			fputs("\\r", stdout);
			break;
		case '\t':
			fputs("\\t", stdout);
			break;
		default:
			if (*cursor < 0x20)
				printf("\\u%04x", (unsigned int)*cursor);
			else
				putchar(*cursor);
		}
	}
	putchar('"');
}

static void doctor_print(const struct doctor_report *report,
	enum doctor_stage stage, unsigned int observe_seconds)
{
	size_t index;

	if (!report->json) {
		printf("xpon-doctor: stage=%s observe=%us mode=read-only\n",
		       doctor_stage_name(stage), observe_seconds);
		for (index = 0; index < report->count; index++)
			printf("[%-7s] %-30s %s\n",
			       doctor_level_name(report->result[index].level),
			       report->result[index].id,
			       report->result[index].detail);
		printf("summary: pass=%u info=%u warn=%u unknown=%u fail=%u\n",
		       report->passed, report->info, report->warnings,
		       report->unknown, report->failures);
		return;
	}
	printf("{\"tool\":\"xpon-doctor\",\"stage\":");
	doctor_json_string(doctor_stage_name(stage));
	printf(",\"observe_seconds\":%u,\"read_only\":true,\"checks\":[",
	       observe_seconds);
	for (index = 0; index < report->count; index++) {
		if (index)
			putchar(',');
		fputs("{\"level\":", stdout);
		doctor_json_string(doctor_level_name(report->result[index].level));
		fputs(",\"id\":", stdout);
		doctor_json_string(report->result[index].id);
		fputs(",\"detail\":", stdout);
		doctor_json_string(report->result[index].detail);
		putchar('}');
	}
	printf("],\"summary\":{\"pass\":%u,\"info\":%u,\"warn\":%u,"
	       "\"unknown\":%u,\"fail\":%u}}\n",
	       report->passed, report->info, report->warnings,
	       report->unknown, report->failures);
}

static int doctor_read_file(const char *path, char *buffer, size_t capacity,
	size_t *length)
{
	size_t offset = 0;
	int fd;

	if (!capacity)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	while (offset < capacity - 1) {
		ssize_t received = read(fd, buffer + offset,
			capacity - 1 - offset);

		if (received > 0) {
			offset += (size_t)received;
			continue;
		}
		if (!received)
			break;
		if (errno != EINTR) {
			int ret = -errno;

			close(fd);
			return ret;
		}
	}
	if (offset == capacity - 1) {
		char extra;
		ssize_t received;

		do {
			received = read(fd, &extra, 1);
		} while (received < 0 && errno == EINTR);
		if (received != 0) {
			int ret = received < 0 ? -errno : -EOVERFLOW;

			close(fd);
			return ret;
		}
	}
	if (close(fd))
		return -errno;
	buffer[offset] = '\0';
	if (length)
		*length = offset;
	return 0;
}

static int doctor_read_u64(const char *path, uint64_t *value)
{
	char buffer[64];
	char *end = NULL;
	unsigned long long parsed;
	int ret = doctor_read_file(path, buffer, sizeof(buffer), NULL);

	if (ret)
		return ret;
	errno = 0;
	parsed = strtoull(buffer, &end, 0);
	if (errno || end == buffer)
		return -EINVAL;
	while (*end == '\n' || *end == ' ' || *end == '\t')
		end++;
	if (*end)
		return -EINVAL;
	*value = (uint64_t)parsed;
	return 0;
}

static int doctor_netdev_stats(struct doctor_service *service,
	unsigned int *flags, unsigned int *carrier)
{
	char path[PATH_MAX];
	uint64_t value;
	int ret;

	if (!if_nametoindex(service->device))
		return -ENODEV;
	snprintf(path, sizeof(path), "/sys/class/net/%s/flags",
		 service->device);
	ret = doctor_read_u64(path, &value);
	if (ret)
		return ret;
	if (flags)
		*flags = (unsigned int)value;
	snprintf(path, sizeof(path), "/sys/class/net/%s/carrier",
		 service->device);
	ret = doctor_read_u64(path, &value);
	if (ret)
		return ret;
	if (carrier)
		*carrier = !!value;
	snprintf(path, sizeof(path),
		 "/sys/class/net/%s/statistics/rx_packets", service->device);
	ret = doctor_read_u64(path, &service->rx_packets);
	if (ret)
		return ret;
	snprintf(path, sizeof(path),
		 "/sys/class/net/%s/statistics/tx_packets", service->device);
	ret = doctor_read_u64(path, &service->tx_packets);
	if (ret)
		return ret;
	snprintf(path, sizeof(path),
		 "/sys/class/net/%s/statistics/rx_bytes", service->device);
	ret = doctor_read_u64(path, &service->rx_bytes);
	if (ret)
		return ret;
	snprintf(path, sizeof(path),
		 "/sys/class/net/%s/statistics/tx_bytes", service->device);
	ret = doctor_read_u64(path, &service->tx_bytes);
	if (!ret)
		service->stats_valid = true;
	return ret;
}

static void doctor_check_secure_file(struct doctor_report *report,
	const char *id, const char *path, off_t expected_size)
{
	struct stat status;

	if (lstat(path, &status)) {
		doctor_add(report, DOCTOR_FAIL, id, "%s: %s", path,
			   strerror(errno));
		return;
	}
	if (!S_ISREG(status.st_mode) || status.st_uid != 0 ||
	    (status.st_mode & 07777) != 0600) {
		doctor_add(report, DOCTOR_FAIL, id,
			   "%s must be a root-owned regular file with mode 0600",
			   path);
		return;
	}
	if (!status.st_size ||
	    (expected_size >= 0 && status.st_size != expected_size)) {
		doctor_add(report, DOCTOR_FAIL, id,
			   "%s has invalid size (%jd; expected %jd)", path,
			   (intmax_t)status.st_size, (intmax_t)expected_size);
		return;
	}
	doctor_add(report, DOCTOR_PASS, id,
		   "%s metadata is safe (root-owned, mode 0600%s)", path,
		   expected_size >= 0 ? ", expected size" : "");
}

/* The BOB is provisioned at runtime from this unit's reservearea partition.
 * There is no blob in the rootfs to inspect; the driver's exported BOB cell
 * state is the authoritative evidence that it is available. */
static void doctor_check_flash_calibration(struct doctor_report *report)
{
	const char *base = "/sys/bus/platform/devices";
	DIR *directory = opendir(base);
	struct dirent *entry;
	char path[PATH_MAX], value[512];
	bool found = false, bob_present = false;
	FILE *file;

	if (!directory) {
		doctor_add(report, DOCTOR_FAIL, "calibration.source",
			   "cannot open %s: %s", base, strerror(errno));
		return;
	}

	while ((entry = readdir(directory))) {
		char *field;

		if (!strstr(entry->d_name, "pon-mac"))
			continue;
		snprintf(path, sizeof(path), "%s/%s/state", base,
			 entry->d_name);
		file = fopen(path, "re");
		if (!file)
			continue;
		if (fgets(value, sizeof(value), file)) {
			field = strstr(value, "bob=");
			if (field) {
				found = true;
				bob_present = field[4] == '1';
			}
		}
		fclose(file);
		if (found)
			break;
	}
	closedir(directory);

	if (!found)
		doctor_add(report, DOCTOR_FAIL, "calibration.source",
			   "airoha_xpon state sysfs is unavailable");
	else if (!bob_present)
		doctor_add(report, DOCTOR_FAIL, "calibration.source",
			   "EN7571 BOB nvmem cell from reservearea is unavailable");
	else
		doctor_add(report, DOCTOR_PASS, "calibration.source",
			   "EN7571 BOB loaded from this unit's reservearea");
}

static bool doctor_process_running(const char *wanted)
{
	DIR *directory = opendir("/proc");
	struct dirent *entry;
	bool found = false;

	if (!directory)
		return false;
	while ((entry = readdir(directory))) {
		char path[64];
		char comm[64];
		char *end = NULL;

		errno = 0;
		(void)strtoul(entry->d_name, &end, 10);
		if (errno || !entry->d_name[0] || !end || *end ||
		    strlen(entry->d_name) > 20)
			continue;
		snprintf(path, sizeof(path), "/proc/%s/comm", entry->d_name);
		if (doctor_read_file(path, comm, sizeof(comm), NULL))
			continue;
		comm[strcspn(comm, "\n")] = '\0';
		if (!strcmp(comm, wanted)) {
			found = true;
			break;
		}
	}
	closedir(directory);
	return found;
}

static bool doctor_interrupt_registered(const char *label)
{
	FILE *interrupts = fopen("/proc/interrupts", "r");
	char line[1024];
	bool found = false;

	if (!interrupts)
		return false;
	while (fgets(line, sizeof(line), interrupts))
		if (strstr(line, label)) {
			found = true;
			break;
		}
	fclose(interrupts);
	return found;
}

static int doctor_split_line(char *line, char **words, size_t capacity)
{
	char *save = NULL;
	char *word;
	size_t count = 0;

	for (word = strtok_r(line, " ", &save); word;
	     word = strtok_r(NULL, " ", &save)) {
		if (count == capacity)
			return -E2BIG;
		words[count++] = word;
	}
	return (int)count;
}

static int doctor_parse_u64(const char *word, uint64_t *value)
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

static int doctor_parse_id(const char *word, uint32_t *value)
{
	char *end = NULL;
	unsigned long parsed;
	size_t index;

	if (strlen(word) != 8)
		return -EINVAL;
	for (index = 0; index < 8; index++)
		if (!((word[index] >= '0' && word[index] <= '9') ||
		      (word[index] >= 'a' && word[index] <= 'f')))
			return -EINVAL;
	errno = 0;
	parsed = strtoul(word, &end, 16);
	if (errno || !end || *end || parsed > UINT32_MAX)
		return -EINVAL;
	*value = (uint32_t)parsed;
	return 0;
}

static int doctor_parse_snapshot(char *packet, size_t length,
	struct doctor_snapshot *snapshot)
{
	char *lines[DOCTOR_MAX_SERVICES + 3];
	char *words[6];
	char *save = NULL;
	char *line;
	uint64_t generation;
	uint64_t service_count;
	size_t line_count = 0;
	size_t index;
	int word_count;

	if (!length || length > DOCTOR_MAX_SNAPSHOT ||
	    memchr(packet, '\0', length) || packet[length - 1] != '\n' ||
	    (length > 1 && packet[length - 2] == '\n'))
		return -EINVAL;
	for (index = 0; index < length; index++)
		if (packet[index] == '\r' || packet[index] == '\t' ||
		    (packet[index] == ' ' && index && packet[index - 1] == ' ') ||
		    (packet[index] == '\n' && index && packet[index - 1] == '\n'))
			return -EINVAL;
	packet[length - 1] = '\0';
	for (line = strtok_r(packet, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		if (line_count == sizeof(lines) / sizeof(lines[0]) ||
		    !line[0] || line[0] == ' ' || line[strlen(line) - 1] == ' ')
			return -EINVAL;
		lines[line_count++] = line;
	}
	if (line_count < 2)
		return -EINVAL;
	memset(snapshot, 0, sizeof(*snapshot));
	word_count = doctor_split_line(lines[0], words,
				       sizeof(words) / sizeof(words[0]));
	if (word_count != 5 || strcmp(words[0], "XPON-WAN/1") ||
	    (strcmp(words[1], "COMMIT") && strcmp(words[1], "RECOVER") &&
	     strcmp(words[1], "FENCE")) ||
	    doctor_parse_u64(words[2], &generation) ||
	    generation > UINT32_MAX ||
	    doctor_parse_u64(words[3], &snapshot->activation_epoch) ||
	    !snapshot->activation_epoch ||
	    doctor_parse_u64(words[4], &service_count) ||
	    service_count > DOCTOR_MAX_SERVICES)
		return -EINVAL;
	snapshot->generation = (uint32_t)generation;
	snapshot->service_count = (size_t)service_count;
	if (!strcmp(words[1], "COMMIT"))
		memcpy(snapshot->event, "COMMIT", sizeof("COMMIT"));
	else if (!strcmp(words[1], "RECOVER"))
		memcpy(snapshot->event, "RECOVER", sizeof("RECOVER"));
	else
		memcpy(snapshot->event, "FENCE", sizeof("FENCE"));
	if (line_count != snapshot->service_count + 2 ||
	    strcmp(lines[line_count - 1], "END") ||
	    ((!strcmp(snapshot->event, "FENCE")) && snapshot->service_count))
		return -EINVAL;
	for (index = 0; index < snapshot->service_count; index++) {
		struct doctor_service *service = &snapshot->service[index];
		uint64_t port;

		word_count = doctor_split_line(lines[index + 1], words,
					       sizeof(words) / sizeof(words[0]));
		if (word_count != 4 || strcmp(words[0], "SERVICE") ||
		    doctor_parse_id(words[1], &service->id) ||
		    (strcmp(words[2], "VEIP") && strcmp(words[2], "PPTP")) ||
		    doctor_parse_u64(words[3], &port) || port > UINT8_MAX)
			return -EINVAL;
		service->veip = !strcmp(words[2], "VEIP");
		service->port = (uint8_t)port;
		if ((service->veip && service->port) ||
		    (!service->veip &&
		     (!service->port || service->port > 4)) ||
		    (index && snapshot->service[index - 1].id >= service->id))
			return -EINVAL;
		snprintf(service->device, sizeof(service->device), "xps%08x",
			 service->id);
	}
	return 0;
}

static int doctor_load_snapshot(struct doctor_snapshot *snapshot)
{
	char packet[DOCTOR_MAX_SNAPSHOT + 1];
	struct stat status;
	size_t offset = 0;
	int fd = open(DOCTOR_WAN_SNAPSHOT,
		      O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

	if (fd < 0)
		return -errno;
	if (fstat(fd, &status) || !S_ISREG(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & 07777) != 0600 ||
	    status.st_size <= 0 ||
	    status.st_size > (off_t)DOCTOR_MAX_SNAPSHOT) {
		close(fd);
		return -EPERM;
	}
	while (offset < DOCTOR_MAX_SNAPSHOT) {
		ssize_t received = read(fd, packet + offset,
			DOCTOR_MAX_SNAPSHOT - offset);

		if (received > 0) {
			offset += (size_t)received;
			continue;
		}
		if (!received)
			break;
		if (errno != EINTR) {
			int ret = -errno;

			close(fd);
			return ret;
		}
	}
	if (close(fd))
		return -errno;
	packet[offset] = '\0';
	return doctor_parse_snapshot(packet, offset, snapshot);
}

static void doctor_check_basic_netdev(struct doctor_report *report,
	const char *name)
{
	struct doctor_service service = {};
	unsigned int carrier = 0;
	unsigned int flags = 0;
	char id[DOCTOR_ID_LEN];
	int ret;

	snprintf(service.device, sizeof(service.device), "%s", name);
	snprintf(id, sizeof(id), "netdev.%s", name);
	ret = doctor_netdev_stats(&service, &flags, &carrier);
	if (ret) {
		doctor_add(report, DOCTOR_FAIL, id, "%s is unavailable: %s",
			   name, strerror(-ret));
		return;
	}
	if (!(flags & IFF_UP)) {
		doctor_add(report, DOCTOR_FAIL, id,
			   "%s exists but is administratively down", name);
		return;
	}
	doctor_add(report, DOCTOR_PASS, id,
		   "%s is up; carrier=%u rx=%" PRIu64 " tx=%" PRIu64,
		   name, carrier, service.rx_packets, service.tx_packets);
}

static bool doctor_zero_word(const char *word)
{
	for (; *word; word++)
		if (*word != '0')
			return false;
	return true;
}

static bool doctor_route_device(const char *device,
	const struct doctor_snapshot *snapshot)
{
	size_t index;

	for (index = 0; index < snapshot->service_count; index++) {
		char logical[IFNAMSIZ];
		char pppoe[32];

		if (!snapshot->service[index].veip)
			continue;
		snprintf(logical, sizeof(logical), "xw%08x",
			 snapshot->service[index].id);
		snprintf(pppoe, sizeof(pppoe), "pppoe-%s", logical);
		if (!strcmp(device, snapshot->service[index].device) ||
		    !strcmp(device, logical) ||
		    (strlen(device) >= 12 &&
		     strlen(device) < sizeof(pppoe) &&
		     !strncmp(device, pppoe, strlen(device))))
			return true;
	}
	return false;
}

static bool doctor_ipv4_default_route(const struct doctor_snapshot *snapshot)
{
	FILE *routes = fopen("/proc/net/route", "re");
	char line[512];
	bool found = false;

	if (!routes)
		return false;
	while (fgets(line, sizeof(line), routes)) {
		char device[IFNAMSIZ];
		unsigned long destination;
		unsigned long gateway;
		unsigned int flags;

		if (sscanf(line, "%15s %lx %lx %x", device, &destination,
			   &gateway, &flags) != 4)
			continue;
		(void)gateway;
		if (!destination && (flags & 0x1U) &&
		    doctor_route_device(device, snapshot)) {
			found = true;
			break;
		}
	}
	fclose(routes);
	return found;
}

static bool doctor_ipv6_default_route(const struct doctor_snapshot *snapshot)
{
	FILE *routes = fopen("/proc/net/ipv6_route", "re");
	char line[768];
	bool found = false;

	if (!routes)
		return false;
	while (fgets(line, sizeof(line), routes)) {
		char *words[16];
		char *save = NULL;
		char *word;
		size_t count = 0;

		for (word = strtok_r(line, " \t\n", &save); word;
		     word = strtok_r(NULL, " \t\n", &save)) {
			if (count == sizeof(words) / sizeof(words[0])) {
				count = 0;
				break;
			}
			words[count++] = word;
		}
		if (count >= 10 && doctor_zero_word(words[0]) &&
		    doctor_zero_word(words[1]) &&
		    doctor_route_device(words[count - 1], snapshot)) {
			found = true;
			break;
		}
	}
	fclose(routes);
	return found;
}

static void doctor_preflight(struct doctor_report *report,
	struct xpon_nl_status *caps, struct xpon_nl_status *status,
	bool *kernel_ready)
{
	struct xpon_wan_identity wan_identity;
	struct stat module;
	struct xpon_nl_client *client;
	int ret;

	*kernel_ready = false;
	if (geteuid())
		doctor_add(report, DOCTOR_FAIL, "runtime.privilege",
			   "run xpon-doctor as root");
	else
		doctor_add(report, DOCTOR_PASS, "runtime.privilege",
			   "running as root; no mutating operation is available");
	if (stat("/sys/module/airoha_xpon", &module) ||
	    !S_ISDIR(module.st_mode))
		doctor_add(report, DOCTOR_FAIL, "kernel.module",
			   "airoha_xpon is not loaded");
	else
		doctor_add(report, DOCTOR_PASS, "kernel.module",
			   "airoha_xpon is loaded");
	doctor_check_secure_file(report, "security.identity",
		DOCTOR_IDENTITY_PATH, -1);
	doctor_check_flash_calibration(report);
	doctor_check_basic_netdev(report, "omci");
	doctor_check_basic_netdev(report, "pon");
	if (doctor_interrupt_registered("airoha-xpon-phy"))
		doctor_add(report, DOCTOR_PASS, "irq.phy",
			   "EN7571/PON PHY IRQ is registered");
	else
		doctor_add(report, DOCTOR_FAIL, "irq.phy",
			   "airoha-xpon-phy is absent from /proc/interrupts");
	if (doctor_interrupt_registered("airoha-xpon-dying-gasp"))
		doctor_add(report, DOCTOR_PASS, "irq.dying-gasp",
			   "dying-gasp IRQ is registered (a zero count is normal)");
	else
		doctor_add(report, DOCTOR_FAIL, "irq.dying-gasp",
			   "airoha-xpon-dying-gasp is absent from /proc/interrupts");
	if (doctor_process_running("xpond"))
		doctor_add(report, DOCTOR_PASS, "daemon.xpond",
			   "xpond process is running");
	else
		doctor_add(report, DOCTOR_FAIL, "daemon.xpond",
			   "xpond process is not running");
	if (doctor_process_running("xpon-wan"))
		doctor_add(report, DOCTOR_PASS, "daemon.xpon-wan",
			   "xpon-wan process is running");
	else
		doctor_add(report, DOCTOR_FAIL, "daemon.xpon-wan",
			   "xpon-wan process is not running");
	ret = xpon_wan_preflight(XPON_WAN_SOCKET_PATH, &wan_identity);
	if (ret)
		doctor_add(report, DOCTOR_FAIL, "wan.control",
			   "root-only control socket is not accepting connections: %s",
			   strerror(-ret));
	else
		doctor_add(report, DOCTOR_PASS, "wan.control",
			   "root-only SOCK_SEQPACKET listener is reachable");

	client = xpon_nl_open();
	if (!client) {
		doctor_add(report, DOCTOR_FAIL, "kernel.netlink",
			   "Generic Netlink family airoha_xpon is unavailable");
		return;
	}
	ret = xpon_nl_get_caps(client, caps);
	if (ret) {
		doctor_add(report, DOCTOR_FAIL, "kernel.capabilities",
			   "CAPS_GET failed: %s", strerror(-ret));
		goto out;
	}
	if (caps->abi_version != AIROHA_XPON_GENL_VERSION)
		doctor_add(report, DOCTOR_FAIL, "kernel.abi",
			   "kernel ABI=%u, userspace ABI=%u",
			   caps->abi_version, AIROHA_XPON_GENL_VERSION);
	else
		doctor_add(report, DOCTOR_PASS, "kernel.abi",
			   "Generic Netlink ABI v%u matches",
			   caps->abi_version);
	if ((caps->capabilities & AIROHA_XPON_CAPS_REQUIRED) !=
	    AIROHA_XPON_CAPS_REQUIRED)
		doctor_add(report, DOCTOR_FAIL, "kernel.capabilities",
			   "required=0x%016" PRIx64 " applied=0x%016" PRIx64,
			   (uint64_t)AIROHA_XPON_CAPS_REQUIRED,
			   caps->capabilities);
	else
		doctor_add(report, DOCTOR_PASS, "kernel.capabilities",
			   "required graph/VLAN/handoff/rollback caps are present "
			   "(0x%016" PRIx64 ")", caps->capabilities);
	if (!caps->max_tconts || !caps->max_gems || !caps->max_queues ||
	    !caps->max_schedulers || !caps->max_traffic_descriptors)
		doctor_add(report, DOCTOR_FAIL, "kernel.capacity",
			   "one or more resource limits are zero");
	else
		doctor_add(report, DOCTOR_PASS, "kernel.capacity",
			   "T-CONT=%u GEM=%u queue=%u scheduler=%u TD=%u",
			   caps->max_tconts, caps->max_gems, caps->max_queues,
			   caps->max_schedulers,
			   caps->max_traffic_descriptors);
	ret = xpon_nl_get_status(client, status);
	if (ret) {
		doctor_add(report, DOCTOR_FAIL, "kernel.status",
			   "STATUS_GET failed or omitted a mandatory v4 field: %s",
			   strerror(-ret));
		goto out;
	}
	if (status->abi_version != AIROHA_XPON_GENL_VERSION) {
		doctor_add(report, DOCTOR_FAIL, "kernel.status-abi",
			   "status ABI=%u, expected=%u", status->abi_version,
			   AIROHA_XPON_GENL_VERSION);
		goto out;
	}
	doctor_add(report, DOCTOR_PASS, "kernel.status",
		   "state=%s epoch=%" PRIu64 " generation=%u flags=0x%x",
		   doctor_state_name(status->state), status->activation_epoch,
		   status->generation, status->flags);
	*kernel_ready = true;
out:
	xpon_nl_close(client);
}

static void doctor_activation(struct doctor_report *report,
	const struct xpon_nl_status *status)
{
	const uint8_t all_ddmi = AIROHA_XPON_DDMI_TEMPERATURE_VALID |
		AIROHA_XPON_DDMI_VOLTAGE_VALID |
		AIROHA_XPON_DDMI_BIAS_VALID |
		AIROHA_XPON_DDMI_TX_POWER_VALID |
		AIROHA_XPON_DDMI_RX_POWER_VALID;

	if (!status->calibration_valid)
		doctor_add(report, DOCTOR_FAIL, "optical.calibration",
			   "BOB/EN7571 calibration is not valid");
	else
		doctor_add(report, DOCTOR_PASS, "optical.calibration",
			   "per-device EN7571 calibration is valid");
	if (status->state != AIROHA_XPON_O5)
		doctor_add(report, DOCTOR_FAIL, "pon.activation",
			   "state=%s, expected O5", doctor_state_name(status->state));
	else if (status->onu_id == 0xff)
		doctor_add(report, DOCTOR_FAIL, "pon.activation",
			   "O5 is reported with an invalid ONU-ID");
	else
		doctor_add(report, DOCTOR_PASS, "pon.activation",
			   "O5 reached; ONU-ID=%u epoch=%" PRIu64,
			   status->onu_id, status->activation_epoch);
	if (!status->los_valid)
		doctor_add(report, DOCTOR_UNKNOWN, "optical.signal",
			   "LOS source is not valid; do not infer signal presence");
	else if (status->los || status->lof)
		doctor_add(report, DOCTOR_FAIL, "optical.signal",
			   "LOS=%u LOF=%u", status->los, status->lof);
	else
		doctor_add(report, DOCTOR_PASS, "optical.signal",
			   "LOS is valid and neither LOS nor LOF is asserted");
	if (status->rogue || status->optical_fault)
		doctor_add(report, DOCTOR_FAIL, "optical.safety",
			   "rogue=%u optical_fault=%u", status->rogue,
			   status->optical_fault);
	else
		doctor_add(report, DOCTOR_PASS, "optical.safety",
			   "no latched rogue or optical-control fault");
	doctor_add(report, DOCTOR_INFO, "optical.rogue-policy",
		   "the read-only ABI reports latched state only; the unproven "
		   "0x4810 threshold is intentionally not inferred");
	if (!status->omcc_valid)
		doctor_add(report, DOCTOR_FAIL, "omcc.assignment",
			   "Configure-Port-ID has not established an OMCC");
	else
		doctor_add(report, DOCTOR_PASS, "omcc.assignment",
			   "OMCC Port-ID=%u is owned by kernel PLOAM state",
			   status->omcc_port_id);
	{
		struct doctor_service control = {};
		unsigned int flags = 0;
		unsigned int carrier = 0;
		int ret;

		snprintf(control.device, sizeof(control.device), "omci");
		ret = doctor_netdev_stats(&control, &flags, &carrier);
		if (ret || !(flags & IFF_UP) || !carrier)
			doctor_add(report, DOCTOR_FAIL, "omcc.netdev",
				   "omci netdev is not UP with carrier in O5");
		else
			doctor_add(report, DOCTOR_PASS, "omcc.netdev",
				   "omci carrier is up; rx=%" PRIu64
				   " tx=%" PRIu64, control.rx_packets,
				   control.tx_packets);
	}
	if ((status->ddmi_valid & all_ddmi) != all_ddmi)
		doctor_add(report, DOCTOR_WARN, "optical.ddmi",
			   "partial DDMI validity=0x%02x (expected mask 0x%02x)",
			   status->ddmi_valid, all_ddmi);
	else
		doctor_add(report, DOCTOR_PASS, "optical.ddmi",
			   "temp=%.2fC voltage=%.4fV bias=%.3fmA "
			   "tx=%u(0.1uW) rx=%u(0.1uW)",
			   status->ddmi_temperature / 256.0,
			   status->ddmi_voltage / 10000.0,
			   status->ddmi_bias_current * 0.002,
			   status->ddmi_tx_power, status->ddmi_rx_power);
	if (status->ddmi_alarm)
		doctor_add(report, DOCTOR_WARN, "optical.ddmi-alarm",
			   "SFF-8472 alarm mask=0x%02x", status->ddmi_alarm);
	else
		doctor_add(report, DOCTOR_PASS, "optical.ddmi-alarm",
			   "no DDMI threshold alarm");
	if (!status->ploamd_rx || !status->ploamu_tx)
		doctor_add(report, DOCTOR_FAIL, "pon.ploam-counters",
			   "O5 with PLOAMd=%" PRIu64 " PLOAMu=%" PRIu64,
			   status->ploamd_rx, status->ploamu_tx);
	else
		doctor_add(report, DOCTOR_PASS, "pon.ploam-counters",
			   "PLOAMd=%" PRIu64 " PLOAMu=%" PRIu64
			   " BIP=%" PRIu64 " REI=%" PRIu64
			   " FEC-uncorrectable=%" PRIu64,
			   status->ploamd_rx, status->ploamu_tx,
			   status->bip_errors, status->rei_tx,
			   status->fec_uncorrectable_codewords);
	if (status->flags & (AIROHA_XPON_STATUS_RECONCILE_REQUIRED |
			     AIROHA_XPON_STATUS_GRAPH_FENCED |
			     AIROHA_XPON_STATUS_QDMA_FAULT |
			     AIROHA_XPON_STATUS_RESET_PENDING))
		doctor_add(report, DOCTOR_FAIL, "pon.lifecycle",
			   "activation is not healthy while flags=0x%x",
			   status->flags);
	else if (status->flags & AIROHA_XPON_STATUS_CANDIDATE_OPEN)
		doctor_add(report, DOCTOR_WARN, "pon.lifecycle",
			   "an OMCI graph candidate is currently open");
	else
		doctor_add(report, DOCTOR_PASS, "pon.lifecycle",
			   "no optical/datapath recovery is pending");
}

static bool doctor_has_veip(const struct doctor_snapshot *snapshot)
{
	size_t index;

	for (index = 0; index < snapshot->service_count; index++)
		if (snapshot->service[index].veip)
			return true;
	return false;
}

static bool doctor_xps_name(const char *name)
{
	size_t index;

	if (strlen(name) != 11 || memcmp(name, "xps", 3))
		return false;
	for (index = 3; index < 11; index++)
		if (!((name[index] >= '0' && name[index] <= '9') ||
		      (name[index] >= 'a' && name[index] <= 'f')))
			return false;
	return true;
}

static int doctor_count_xps(unsigned int *count)
{
	DIR *directory = opendir("/sys/class/net");
	struct dirent *entry;
	unsigned int found = 0;

	if (!directory)
		return -errno;
	while ((entry = readdir(directory)))
		if (doctor_xps_name(entry->d_name))
			found++;
	if (closedir(directory))
		return -errno;
	*count = found;
	return 0;
}

static void doctor_internet(struct doctor_report *report,
	const struct xpon_nl_status *status, struct doctor_snapshot *snapshot,
	bool *snapshot_ready)
{
	unsigned int xps_count = 0;
	size_t index;
	int ret;

	*snapshot_ready = false;
	if (status->flags)
		doctor_add(report, DOCTOR_FAIL, "graph.lifecycle",
			   "non-zero status flags=0x%x (candidate/fence/reset/fault)",
			   status->flags);
	else
		doctor_add(report, DOCTOR_PASS, "graph.lifecycle",
			   "no candidate, fence, QDMA fault or pending reconcile");
	if (!status->carrier)
		doctor_add(report, DOCTOR_FAIL, "graph.carrier",
			   "aggregate PON data carrier is down");
	else
		doctor_add(report, DOCTOR_PASS, "graph.carrier",
			   "aggregate PON data carrier is up");
	if (!status->generation || !status->graph_commits ||
	    !status->tcont_count || !status->gem_count ||
	    !status->endpoint_count)
		doctor_add(report, DOCTOR_FAIL, "graph.resources",
			   "generation=%u commits=%" PRIu64
			   " T-CONT=%u GEM=%u endpoint=%u",
			   status->generation, status->graph_commits,
			   status->tcont_count, status->gem_count,
			   status->endpoint_count);
	else
		doctor_add(report, DOCTOR_PASS, "graph.resources",
			   "generation=%u commits=%" PRIu64
			   " T-CONT=%u GEM=%u endpoint=%u",
			   status->generation, status->graph_commits,
			   status->tcont_count, status->gem_count,
			   status->endpoint_count);
	{
		struct doctor_service control = {};
		unsigned int flags = 0;
		unsigned int carrier = 0;

		snprintf(control.device, sizeof(control.device), "omci");
		ret = doctor_netdev_stats(&control, &flags, &carrier);
		if (ret || !(flags & IFF_UP) || !carrier ||
		    !control.rx_packets || !control.tx_packets)
			doctor_add(report, DOCTOR_FAIL, "omci.exchange",
				   "no proven bidirectional OMCI exchange "
				   "(rx=%" PRIu64 " tx=%" PRIu64 ")",
				   control.rx_packets, control.tx_packets);
		else
			doctor_add(report, DOCTOR_PASS, "omci.exchange",
				   "bidirectional OMCI counters: rx=%" PRIu64
				   " tx=%" PRIu64, control.rx_packets,
				   control.tx_packets);
	}
	ret = doctor_count_xps(&xps_count);
	if (ret)
		doctor_add(report, DOCTOR_UNKNOWN, "graph.netdev-inventory",
			   "cannot enumerate /sys/class/net: %s", strerror(-ret));
	else if (xps_count != status->endpoint_count)
		doctor_add(report, DOCTOR_FAIL, "graph.netdev-inventory",
			   "kernel endpoints=%u but canonical xps* netdevs=%u",
			   status->endpoint_count, xps_count);
	else
		doctor_add(report, DOCTOR_PASS, "graph.netdev-inventory",
			   "canonical xps* netdev count matches %u endpoints",
			   status->endpoint_count);
	doctor_add(report, DOCTOR_INFO, "graph.recovery-counters",
		   "rollback=%" PRIu64 " reconcile=%" PRIu64
		   " QDMA-reset=%" PRIu64 " watchdog-reset=%" PRIu64,
		   status->graph_rollbacks, status->reconcile_events,
		   status->qdma_resets, status->optical_watchdog_resets);
	ret = doctor_load_snapshot(snapshot);
	if (ret) {
		doctor_add(report, DOCTOR_FAIL, "wan.snapshot",
			   "%s is absent, unsafe or malformed: %s",
			   DOCTOR_WAN_SNAPSHOT, strerror(-ret));
		return;
	}
	if (strcmp(snapshot->event, "COMMIT")) {
		doctor_add(report, DOCTOR_FAIL, "wan.snapshot",
			   "durable state=%s, not an active COMMIT",
			   snapshot->event);
		return;
	}
	if (!snapshot->service_count) {
		doctor_add(report, DOCTOR_FAIL, "wan.snapshot",
			   "active snapshot contains no locally enabled service");
		return;
	}
	doctor_add(report, DOCTOR_PASS, "wan.snapshot",
		   "active COMMIT epoch=%" PRIu64 " generation=%u services=%zu",
		   snapshot->activation_epoch, snapshot->generation,
		   snapshot->service_count);
	if (snapshot->activation_epoch != status->activation_epoch ||
	    snapshot->generation != status->generation ||
	    snapshot->service_count > status->endpoint_count) {
		doctor_add(report, DOCTOR_FAIL, "wan.consistency",
			   "kernel(epoch=%" PRIu64 ",gen=%u,endpoints=%u) "
			   "!= WAN(epoch=%" PRIu64 ",gen=%u,services=%zu)",
			   status->activation_epoch, status->generation,
			   status->endpoint_count, snapshot->activation_epoch,
			   snapshot->generation, snapshot->service_count);
		return;
	}
	doctor_add(report, DOCTOR_PASS, "wan.consistency",
		   "kernel and WAN share the same epoch/generation; "
		   "enabled services fit endpoint graph");
	for (index = 0; index < snapshot->service_count; index++) {
		struct doctor_service *service = &snapshot->service[index];
		unsigned int flags = 0;
		unsigned int carrier = 0;
		char id[DOCTOR_ID_LEN];

		snprintf(id, sizeof(id), "service.%08x", service->id);
		ret = doctor_netdev_stats(service, &flags, &carrier);
		if (ret)
			doctor_add(report, DOCTOR_FAIL, id,
				   "%s %s/%u is unavailable: %s", service->device,
				   service->veip ? "VEIP" : "PPTP", service->port,
				   strerror(-ret));
		else if (!(flags & IFF_UP) || !carrier)
			doctor_add(report, DOCTOR_FAIL, id,
				   "%s %s/%u admin_up=%u carrier=%u",
				   service->device,
				   service->veip ? "VEIP" : "PPTP", service->port,
				   !!(flags & IFF_UP), carrier);
		else
			doctor_add(report, DOCTOR_PASS, id,
				   "%s %s/%u is up; rx=%" PRIu64
				   " tx=%" PRIu64, service->device,
				   service->veip ? "VEIP" : "PPTP", service->port,
				   service->rx_packets, service->tx_packets);
	}
	if (doctor_has_veip(snapshot)) {
		bool ipv4 = doctor_ipv4_default_route(snapshot);
		bool ipv6 = doctor_ipv6_default_route(snapshot);

		if (!ipv4 && !ipv6)
			doctor_add(report, DOCTOR_FAIL, "wan.default-route",
				   "VEIP exists but no service-related IPv4/IPv6 "
				   "default route is installed");
		else
			doctor_add(report, DOCTOR_PASS, "wan.default-route",
				   "service-related default route: IPv4=%u IPv6=%u",
				   ipv4, ipv6);
	} else {
		doctor_add(report, DOCTOR_INFO, "wan.default-route",
			   "PPTP bridge-only snapshot; a router default route is not "
			   "expected on the ONU");
	}
	doctor_add(report, DOCTOR_INFO, "internet.proof",
		   "read-only checks prove plumbing/state consistency, not remote "
		   "reachability; no traffic was injected");
	*snapshot_ready = true;
}

static int doctor_sleep(unsigned int seconds)
{
	struct timespec request = { .tv_sec = (time_t)seconds };

	for (;;) {
		if (!nanosleep(&request, &request))
			return 0;
		if (errno != EINTR)
			return -errno;
	}
}

static uint64_t doctor_counter_delta(uint64_t after, uint64_t before)
{
	return after >= before ? after - before : 0;
}

static void doctor_observe(struct doctor_report *report,
	const struct xpon_nl_status *before,
	const struct doctor_snapshot *snapshot, unsigned int seconds)
{
	struct xpon_nl_client *client;
	struct xpon_nl_status after;
	uint64_t rx_delta = 0;
	uint64_t tx_delta = 0;
	size_t index;
	int ret;

	if (!seconds) {
		doctor_add(report, DOCTOR_INFO, "observe.window",
			   "counter delta sampling disabled (--observe 0)");
		return;
	}
	ret = doctor_sleep(seconds);
	if (ret) {
		doctor_add(report, DOCTOR_UNKNOWN, "observe.window",
			   "sampling wait failed: %s", strerror(-ret));
		return;
	}
	client = xpon_nl_open();
	if (!client) {
		doctor_add(report, DOCTOR_UNKNOWN, "observe.kernel",
			   "cannot reopen Generic Netlink after sampling window");
		return;
	}
	ret = xpon_nl_get_status(client, &after);
	xpon_nl_close(client);
	if (ret) {
		doctor_add(report, DOCTOR_UNKNOWN, "observe.kernel",
			   "second STATUS_GET failed: %s", strerror(-ret));
		return;
	}
	if (after.activation_epoch != before->activation_epoch ||
	    after.generation != before->generation ||
	    after.state != AIROHA_XPON_O5 || after.flags || !after.carrier ||
	    !after.omcc_valid || !after.los_valid || after.los || after.lof ||
	    after.rogue || after.optical_fault) {
		doctor_add(report, DOCTOR_FAIL, "observe.stability",
			   "state changed during %us: state=%s epoch=%" PRIu64
			   " generation=%u flags=0x%x", seconds,
			   doctor_state_name(after.state), after.activation_epoch,
			   after.generation, after.flags);
	} else {
		doctor_add(report, DOCTOR_PASS, "observe.stability",
			   "O5 epoch/generation remained stable for %us", seconds);
	}
	if (after.qdma_resets != before->qdma_resets ||
	    after.optical_watchdog_resets != before->optical_watchdog_resets ||
	    after.fifo_errors != before->fifo_errors ||
	    after.gem_interleave_errors != before->gem_interleave_errors ||
	    after.alignment_underrun != before->alignment_underrun) {
		doctor_add(report, DOCTOR_FAIL, "observe.hard-errors",
			   "counter increased: qdma=%" PRIu64 " watchdog=%" PRIu64
			   " fifo=%" PRIu64 " gem-interleave=%" PRIu64
			   " underrun=%" PRIu64,
			   doctor_counter_delta(after.qdma_resets,
				before->qdma_resets),
			   doctor_counter_delta(after.optical_watchdog_resets,
				before->optical_watchdog_resets),
			   doctor_counter_delta(after.fifo_errors,
				before->fifo_errors),
			   doctor_counter_delta(after.gem_interleave_errors,
				before->gem_interleave_errors),
			   doctor_counter_delta(after.alignment_underrun,
				before->alignment_underrun));
	} else {
		doctor_add(report, DOCTOR_PASS, "observe.hard-errors",
			   "no QDMA/watchdog/FIFO/GEM-interleave/underrun increase");
	}
	if (after.fec_uncorrectable_codewords !=
	    before->fec_uncorrectable_codewords)
		doctor_add(report, DOCTOR_WARN, "observe.fec",
			   "uncorrectable FEC codewords increased by %" PRIu64,
			   doctor_counter_delta(after.fec_uncorrectable_codewords,
				before->fec_uncorrectable_codewords));
	else
		doctor_add(report, DOCTOR_PASS, "observe.fec",
			   "no uncorrectable FEC increase");
	for (index = 0; index < snapshot->service_count; index++) {
		struct doctor_service current = snapshot->service[index];
		unsigned int flags;
		unsigned int carrier;

		if (!snapshot->service[index].stats_valid ||
		    doctor_netdev_stats(&current, &flags, &carrier))
			continue;
		if (!(flags & IFF_UP) || !carrier) {
			doctor_add(report, DOCTOR_FAIL, "observe.service-carrier",
				   "%s lost admin/carrier during the sample window",
				   current.device);
			continue;
		}
		if (current.rx_packets >= snapshot->service[index].rx_packets)
			rx_delta += current.rx_packets -
				snapshot->service[index].rx_packets;
		if (current.tx_packets >= snapshot->service[index].tx_packets)
			tx_delta += current.tx_packets -
				snapshot->service[index].tx_packets;
	}
	if (rx_delta || tx_delta)
		doctor_add(report, DOCTOR_PASS, "observe.service-traffic",
			   "passive xps* delta over %us: rx=%" PRIu64
			   " tx=%" PRIu64 " packets", seconds, rx_delta, tx_delta);
	else
		doctor_add(report, DOCTOR_INFO, "observe.service-traffic",
			   "no passive xps* packet delta in %us; this is not a "
			   "failure because the doctor does not generate traffic",
			   seconds);
}

static void doctor_usage(const char *program)
{
	fprintf(stderr,
		"Usage: %s [--stage preflight|activation|internet] "
		"[--observe 0..60] [--json]\n"
		"Default: --stage internet --observe 5. All operations are "
		"read-only.\n",
		program);
}

static int doctor_parse_stage(const char *value, enum doctor_stage *stage)
{
	if (!strcmp(value, "preflight"))
		*stage = DOCTOR_PREFLIGHT;
	else if (!strcmp(value, "activation"))
		*stage = DOCTOR_ACTIVATION;
	else if (!strcmp(value, "internet"))
		*stage = DOCTOR_INTERNET;
	else
		return -EINVAL;
	return 0;
}

int main(int argc, char **argv)
{
	struct doctor_report report = {};
	struct doctor_snapshot snapshot = {};
	struct xpon_nl_status caps = {};
	struct xpon_nl_status status = {};
	enum doctor_stage stage = DOCTOR_INTERNET;
	unsigned int observe_seconds = 0;
	bool observe_set = false;
	bool kernel_ready;
	bool snapshot_ready = false;
	int index;

	for (index = 1; index < argc; index++) {
		if (!strcmp(argv[index], "--stage") && index + 1 < argc) {
			if (doctor_parse_stage(argv[++index], &stage)) {
				doctor_usage(argv[0]);
				return 64;
			}
		} else if (!strcmp(argv[index], "--observe") &&
			   index + 1 < argc) {
			char *end = NULL;
			unsigned long value;

			errno = 0;
			value = strtoul(argv[++index], &end, 10);
			if (errno || !end || *end || value > 60) {
				doctor_usage(argv[0]);
				return 64;
			}
			observe_seconds = (unsigned int)value;
			observe_set = true;
		} else if (!strcmp(argv[index], "--json")) {
			report.json = true;
		} else if (!strcmp(argv[index], "--help")) {
			doctor_usage(argv[0]);
			return 0;
		} else {
			doctor_usage(argv[0]);
			return 64;
		}
	}
	if (!observe_set && stage == DOCTOR_INTERNET)
		observe_seconds = 5;
	doctor_preflight(&report, &caps, &status, &kernel_ready);
	if (kernel_ready && stage >= DOCTOR_ACTIVATION)
		doctor_activation(&report, &status);
	if (kernel_ready && stage >= DOCTOR_INTERNET)
		doctor_internet(&report, &status, &snapshot, &snapshot_ready);
	if (kernel_ready && snapshot_ready && stage == DOCTOR_INTERNET)
		doctor_observe(&report, &status, &snapshot, observe_seconds);
	doctor_print(&report, stage, observe_seconds);
	if (report.failures)
		return 2;
	if (report.warnings || report.unknown)
		return 1;
	return 0;
}
