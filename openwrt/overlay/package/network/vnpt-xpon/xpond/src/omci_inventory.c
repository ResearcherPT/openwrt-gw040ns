// SPDX-License-Identifier: GPL-2.0-only
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifdef __linux__
#include <net/if.h>
#include <linux/sockios.h>
#endif
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "omci_inventory.h"

static void clear_bytes(void *pointer, size_t length)
{
	volatile uint8_t *bytes = pointer;

	while (length--)
		*bytes++ = 0;
}

static int secure_regular_file(const char *path, bool secret, FILE **stream)
{
	struct stat status;
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

	if (fd < 0)
		return -errno;
	if (fstat(fd, &status) || !S_ISREG(status.st_mode) ||
	    status.st_uid != 0 || (status.st_mode & (secret ? 0077 : 0022))) {
		close(fd);
		return -EPERM;
	}
	*stream = fdopen(fd, "r");
	if (!*stream) {
		int error = -errno;

		close(fd);
		return error;
	}
	return 0;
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

static int parse_hex(const char *text, uint8_t *output, size_t length)
{
	size_t index;

	if (strlen(text) != length * 2)
		return -EINVAL;
	for (index = 0; index < length; index++) {
		int high = hex_nibble(text[index * 2]);
		int low = hex_nibble(text[index * 2 + 1]);

		if (high < 0 || low < 0)
			return -EINVAL;
		output[index] = (uint8_t)(high << 4 | low);
	}
	return 0;
}

static char *trim(char *text)
{
	char *end;

	while (isspace((unsigned char)*text))
		text++;
	end = text + strlen(text);
	while (end > text && isspace((unsigned char)end[-1]))
		*--end = '\0';
	return text;
}

static int parse_number(const char *text, unsigned long maximum,
	unsigned long *value)
{
	char *end;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(text, &end, 0);
	if (errno || !*text || *end || parsed > maximum)
		return -EINVAL;
	*value = parsed;
	return 0;
}

static int fixed_text(uint8_t *destination, size_t size, const char *text)
{
	size_t length = strlen(text);

	if (!length || length > size)
		return -EINVAL;
	memset(destination, 0, size);
	memcpy(destination, text, length);
	return 0;
}

void omci_inventory_defaults(struct omci_inventory *inventory)
{
	memset(inventory, 0, sizeof(*inventory));
	/* The ROMFILE contains inherited F600/RP0201 template values, but those
	 * are not the final wire fingerprint.  The exact stock libpon_svc startup
	 * path overwrites them from deviceParaStatic.conf before ponmgr_cfg calls
	 * omci_lib_notify_onu_ready().  G.988 carries 14 bytes for each Version,
	 * hence the stock 15-byte CustomerSWVersion is truncated to 14 bytes. */
	memcpy(inventory->version, "GW040-NSv1", 10);
	memcpy(inventory->software_image_version, "GW040NS-SW-V1.", 14);
	memcpy(inventory->equipment_id, "GW040-NS", 8);
	inventory->vendor_product_code = 340;
	inventory->total_priority_queues = 248;
	inventory->total_gem_ports = 256;
	/* Stock advertises 0x007f (all seven Ethernet connectivity models),
	 * including multi-UNI bridge models the clean-room endpoint backend does
	 * not yet implement.  Advertise only 1:M mapping, 1:P filtering and
	 * 1:MP map-filtering; this is an intentional capability-safe difference
	 * from the stock fingerprint. */
	inventory->connectivity_capability = 0x0016;
	inventory->qos_flexibility = 0;
	inventory->total_tconts = 31;
	inventory->gem_block_length = 48;
	inventory->onu_response_time = 35000;
	inventory->omcc_version = 0xa0;
	inventory->tm_option = 2;
	inventory->survival_time = 10;
	inventory->extended_tc_layer = 3;
	/* Capability 1 and mode 1 are AES-128, the algorithm the kernel key
	 * exchange implements. */
	inventory->security_capability = 1;
	inventory->security_mode = 1;
	inventory->total_schedulers = 31;
	inventory->sr_indication = 1;
	inventory->piggyback_dba = 1;
	inventory->sf_threshold = 5;
	inventory->sd_threshold = 9;
	/* Correct GW040-NS romfile: GEPortNum=4, FEPortNum=0 and the four
	 * PortList1 Ethernet entries are type 47.  Stock initPptpEthUniStruct
	 * initializes maximum frame size to 0x05ee (1518 bytes). */
	inventory->ethernet_ports = 4;
	inventory->ethernet_expected_type = 47;
	inventory->ethernet_max_frame_size = 1518;
}

int omci_inventory_load_identity(struct omci_inventory *inventory,
	const char *path)
{
	char line[256];
	FILE *input;
	bool serial_seen = false;
	bool gpon_password_seen = false;
	bool enable_seen = false;
	bool operator_seen = false;
	bool loid_seen = false;
	bool ctc_password_seen = false;
	int ret;

	if (!inventory || !path)
		return -EINVAL;
	ret = secure_regular_file(path, true, &input);
	if (ret)
		return ret;
	ret = 0;
	while (fgets(line, sizeof(line), input)) {
		bool complete = strchr(line, '\n') || feof(input);
		char *key;
		char *value;

		if (!complete) {
			ret = -E2BIG;
			break;
		}
		key = trim(line);
		if (!*key || *key == '#')
			continue;
		value = strchr(key, '=');
		if (!value) {
			ret = -EINVAL;
			break;
		}
		*value++ = '\0';
		key = trim(key);
		value = trim(value);
		if (!strcmp(key, "serial_hex")) {
			if (serial_seen) {
				ret = -EEXIST;
				break;
			}
			serial_seen = true;
			ret = parse_hex(value, inventory->serial,
				sizeof(inventory->serial));
			if (!ret)
				inventory->serial_valid = true;
		} else if (!strcmp(key, "password_hex")) {
			/* Consumed by xponctl, but validate it here so xpond never
			 * accepts a partially corrupt shared identity file. */
			uint8_t ignored[10];

			if (gpon_password_seen) {
				ret = -EEXIST;
				break;
			}
			gpon_password_seen = true;
			ret = parse_hex(value, ignored, sizeof(ignored));
			clear_bytes(ignored, sizeof(ignored));
		} else if (!strcmp(key, "ctc_loid_enable")) {
			if (enable_seen) {
				ret = -EEXIST;
				break;
			}
			enable_seen = true;
			if (!strcmp(value, "1"))
				inventory->ctc_loid_enabled = true;
			else if (strcmp(value, "0"))
				ret = -EINVAL;
		} else if (!strcmp(key, "ctc_operator_hex")) {
			if (operator_seen) {
				ret = -EEXIST;
				break;
			}
			operator_seen = true;
			ret = parse_hex(value, inventory->ctc_operator_id,
				sizeof(inventory->ctc_operator_id));
		} else if (!strcmp(key, "ctc_loid_hex")) {
			if (loid_seen) {
				ret = -EEXIST;
				break;
			}
			loid_seen = true;
			ret = parse_hex(value, inventory->ctc_loid,
				sizeof(inventory->ctc_loid));
		} else if (!strcmp(key, "ctc_password_hex")) {
			if (ctc_password_seen) {
				ret = -EEXIST;
				break;
			}
			ctc_password_seen = true;
			ret = parse_hex(value, inventory->ctc_password,
				sizeof(inventory->ctc_password));
		} else {
			ret = -EINVAL;
		}
		if (ret)
			break;
	}
	if (!ret && (!serial_seen || !inventory->serial_valid ||
	    !gpon_password_seen))
		ret = -ENOENT;
	if (!ret && inventory->ctc_loid_enabled &&
	    (!enable_seen || !operator_seen || !loid_seen ||
	     !ctc_password_seen))
		ret = -EINVAL;
	if (!ret && !inventory->ctc_loid_enabled &&
	    (operator_seen || loid_seen || ctc_password_seen))
		ret = -EINVAL;
	clear_bytes(line, sizeof(line));
	if (fclose(input) && !ret)
		ret = -errno;
	return ret;
}

int omci_inventory_load_file(struct omci_inventory *inventory,
	const char *path)
{
	static const char *const allowed_keys[] = {
		"version", "software_version", "equipment_id", "mac_hex", "omcc_version",
		"vendor_product_code", "total_tconts",
		"total_priority_queues", "total_schedulers",
		"total_gem_ports", "ethernet_ports",
		"ethernet_expected_type", "ethernet_max_frame_size",
	};
	char line[256];
	FILE *input;
	uint16_t seen = 0;
	int ret;

	if (!inventory || !path)
		return -EINVAL;
	ret = secure_regular_file(path, false, &input);
	if (ret)
		return ret;
	while (fgets(line, sizeof(line), input)) {
		bool complete = strchr(line, '\n') || feof(input);
		char *key;
		char *value;
		unsigned long parsed;
		size_t key_index;

		if (!complete) {
			ret = -E2BIG;
			break;
		}
		key = trim(line);
		if (!*key || *key == '#')
			continue;
		value = strchr(key, '=');
		if (!value) {
			ret = -EINVAL;
			break;
		}
		*value++ = '\0';
		key = trim(key);
		value = trim(value);
		for (key_index = 0; key_index < sizeof(allowed_keys) /
		     sizeof(allowed_keys[0]); key_index++)
			if (!strcmp(key, allowed_keys[key_index]))
				break;
		if (key_index == sizeof(allowed_keys) / sizeof(allowed_keys[0])) {
			ret = -EINVAL;
			break;
		}
		if (seen & (UINT16_C(1) << key_index)) {
			ret = -EEXIST;
			break;
		}
		seen |= UINT16_C(1) << key_index;
		if (!strcmp(key, "version"))
			ret = fixed_text(inventory->version,
				sizeof(inventory->version), value);
		else if (!strcmp(key, "software_version"))
			ret = fixed_text(inventory->software_image_version,
				sizeof(inventory->software_image_version), value);
		else if (!strcmp(key, "equipment_id"))
			ret = fixed_text(inventory->equipment_id,
				sizeof(inventory->equipment_id), value);
		else if (!strcmp(key, "mac_hex")) {
			ret = parse_hex(value, inventory->mac,
				sizeof(inventory->mac));
			if (!ret)
				inventory->mac_valid = true;
		} else if (!strcmp(key, "omcc_version")) {
			ret = parse_number(value, UINT8_MAX, &parsed);
			if (!ret)
				inventory->omcc_version = parsed;
		} else if (!strcmp(key, "vendor_product_code")) {
			ret = parse_number(value, UINT16_MAX, &parsed);
			if (!ret)
				inventory->vendor_product_code = parsed;
		} else if (!strcmp(key, "total_tconts")) {
			ret = parse_number(value, 31, &parsed);
			if (!ret && parsed)
				inventory->total_tconts = parsed;
			else if (!ret)
				ret = -EINVAL;
		} else if (!strcmp(key, "total_priority_queues")) {
			ret = parse_number(value, 248, &parsed);
			if (!ret)
				inventory->total_priority_queues = parsed;
		} else if (!strcmp(key, "total_schedulers")) {
			ret = parse_number(value, 31, &parsed);
			if (!ret)
				inventory->total_schedulers = parsed;
		} else if (!strcmp(key, "total_gem_ports")) {
			ret = parse_number(value, 256, &parsed);
			if (!ret)
				inventory->total_gem_ports = parsed;
		} else if (!strcmp(key, "ethernet_ports")) {
			ret = parse_number(value, 4, &parsed);
			if (!ret && parsed)
				inventory->ethernet_ports = parsed;
			else if (!ret)
				ret = -EINVAL;
		} else if (!strcmp(key, "ethernet_expected_type")) {
			ret = parse_number(value, UINT8_MAX, &parsed);
			if (!ret)
				inventory->ethernet_expected_type = parsed;
		} else if (!strcmp(key, "ethernet_max_frame_size")) {
			ret = parse_number(value, UINT16_MAX, &parsed);
			if (!ret && parsed >= 1518)
				inventory->ethernet_max_frame_size = parsed;
			else if (!ret)
				ret = -EINVAL;
		} else {
			ret = -EINVAL;
		}
		if (ret)
			break;
	}
	if (ferror(input) && !ret)
		ret = errno ? -errno : -EIO;
	if (fclose(input) && !ret)
		ret = -errno;
	return ret;
}

int omci_inventory_load_mac(struct omci_inventory *inventory,
	const char *interface)
{
#ifdef __linux__
	struct ifreq request = { 0 };
	int fd;

	if (!inventory || !interface)
		return -EINVAL;
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (strlen(interface) >= sizeof(request.ifr_name)) {
		close(fd);
		return -ENAMETOOLONG;
	}
	memcpy(request.ifr_name, interface, strlen(interface) + 1);
	if (ioctl(fd, SIOCGIFHWADDR, &request)) {
		int error = -errno;

		close(fd);
		return error;
	}
	close(fd);
	memcpy(inventory->mac, request.ifr_hwaddr.sa_data,
	       sizeof(inventory->mac));
	inventory->mac_valid = true;
	return 0;
#else
	(void)inventory;
	(void)interface;
	return -EOPNOTSUPP;
#endif
}

void omci_inventory_clear(struct omci_inventory *inventory)
{
	if (inventory)
		clear_bytes(inventory, sizeof(*inventory));
}
