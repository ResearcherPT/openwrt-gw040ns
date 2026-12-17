/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XPOND_OMCI_ENGINE_H
#define XPOND_OMCI_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "omci_mib.h"

#define OMCI_BASELINE_WIRE_LENGTH 44
#define OMCI_BASELINE_CONTENT_LENGTH 32
#define OMCI_EXTENDED_HEADER_LENGTH 10
#define OMCI_RUNTIME_UNI_MAX 4

struct omci_engine;

struct omci_runtime_telemetry {
	uint64_t ploamd_rx;
	uint64_t ploamu_tx;
	uint64_t rx_drops;
	uint64_t tx_drops;
	uint64_t qdma_resets;
	uint64_t grant_done;
	uint64_t bwmap_errors;
	uint64_t fifo_errors;
	uint64_t gem_interleave_errors;
	uint64_t tx_late;
	uint64_t alignment_underrun;
	uint64_t pop_up_irqs;
	uint64_t fec_stop_events;
	uint64_t optical_watchdog_resets;
	uint64_t ber_intervals;
	uint64_t bip_errors;
	uint64_t rei_tx;
	uint64_t fec_corrected_bytes;
	uint64_t fec_corrected_codewords;
	uint64_t fec_uncorrectable_codewords;
	uint64_t fec_total_codewords;
	uint64_t fec_seconds;
	int16_t ddmi_temperature;
	uint16_t ddmi_voltage;
	uint16_t ddmi_bias_current;
	uint16_t ddmi_tx_power;
	uint16_t ddmi_rx_power;
	uint8_t state;
	uint8_t ddmi_valid;
	uint8_t ddmi_alarm;
	bool los_valid;
	bool los;
	bool lof;
	bool rogue;
	bool carrier;
	bool optical_fault;
	bool uni_present[OMCI_RUNTIME_UNI_MAX];
	bool uni_carrier[OMCI_RUNTIME_UNI_MAX];
};

/* apply() must leave hardware/runtime unchanged on failure.  On success the
 * candidate graph and all resources are already active, so the engine may
 * publish candidate as committed MIB and acknowledge the OLT. */
struct omci_provider_ops {
	int (*apply)(void *private_data, const struct omci_mib *committed,
		     const struct omci_mib *candidate, uint32_t generation);
	int (*authentication_status)(void *private_data, uint8_t status);
	/* A backend-gated ME is not exposed merely because its wire schema is
	 * known.  The provider returns true only after the matching kernel
	 * capability and its transactional backend are both available. */
	bool (*supports_backend)(void *private_data, uint8_t backend);
	/* Refresh read-only values/tables for status and per-object PM MEs.
	 * Get requests use the completed interval; Get current data requests use
	 * the live interval.  The callback must update only the addressed ME. */
	int (*refresh_runtime_me)(void *private_data, struct omci_mib *mib,
		uint16_t class_id, uint16_t entity_id, bool current_data);
};

struct omci_engine *omci_engine_create(const struct omci_provider_ops *ops,
	void *private_data, const struct omci_inventory *inventory);
void omci_engine_destroy(struct omci_engine *engine);

/* Returns zero when a syntactically valid response was produced.  The OMCI
 * result is encoded in the response payload. */
int omci_engine_process(struct omci_engine *engine,
			const uint8_t *request, size_t request_length,
			uint8_t *response, size_t response_capacity,
			size_t *response_length);

const struct omci_mib *omci_engine_committed_mib(
	const struct omci_engine *engine);
int omci_engine_snapshot_configure(struct omci_engine *engine,
	const char *path, uint64_t activation_epoch);
int omci_engine_snapshot_save(struct omci_engine *engine);
int omci_engine_set_generation(struct omci_engine *engine,
	uint32_t generation);
int omci_engine_observe(struct omci_engine *engine,
	const struct omci_runtime_telemetry *telemetry);
int omci_engine_poll_autonomous(struct omci_engine *engine,
	uint8_t *wire, size_t capacity, size_t *wire_length);

#endif
