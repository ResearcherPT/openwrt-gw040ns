/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_OMCI_INVENTORY_H
#define XPOND_OMCI_INVENTORY_H

#include <stdbool.h>
#include <stdint.h>

#define OMCI_INVENTORY_VERSION_LENGTH 14
#define OMCI_INVENTORY_EQUIPMENT_LENGTH 20
#define OMCI_CTC_OPERATOR_LENGTH 4
#define OMCI_CTC_LOID_LENGTH 24
#define OMCI_CTC_PASSWORD_LENGTH 12

struct omci_inventory {
	uint8_t serial[8];
	uint8_t mac[6];
	uint8_t version[OMCI_INVENTORY_VERSION_LENGTH];
	uint8_t software_image_version[OMCI_INVENTORY_VERSION_LENGTH];
	uint8_t equipment_id[OMCI_INVENTORY_EQUIPMENT_LENGTH];
	uint8_t ctc_operator_id[OMCI_CTC_OPERATOR_LENGTH];
	uint8_t ctc_loid[OMCI_CTC_LOID_LENGTH];
	uint8_t ctc_password[OMCI_CTC_PASSWORD_LENGTH];
	uint16_t vendor_product_code;
	uint16_t total_priority_queues;
	uint16_t total_gem_ports;
	uint16_t connectivity_capability;
	uint16_t qos_flexibility;
	uint16_t total_tconts;
	uint16_t gem_block_length;
	uint16_t onu_response_time;
	uint8_t omcc_version;
	uint8_t tm_option;
	uint8_t survival_time;
	uint8_t extended_tc_layer;
	uint8_t security_capability;
	/* The only mode whose key exchange the PLOAM/OMCC backend implements.
	 * A Set of any other value is refused instead of silently stored. */
	uint8_t security_mode;
	uint8_t total_schedulers;
	uint8_t sr_indication;
	uint8_t piggyback_dba;
	uint8_t sf_threshold;
	uint8_t sd_threshold;
	uint8_t ethernet_ports;
	uint8_t ethernet_expected_type;
	uint16_t ethernet_max_frame_size;
	bool serial_valid;
	bool mac_valid;
	bool ctc_loid_enabled;
};

void omci_inventory_defaults(struct omci_inventory *inventory);
int omci_inventory_load_identity(struct omci_inventory *inventory,
	const char *path);
int omci_inventory_load_file(struct omci_inventory *inventory,
	const char *path);
int omci_inventory_load_mac(struct omci_inventory *inventory,
	const char *interface);
void omci_inventory_clear(struct omci_inventory *inventory);

#endif
