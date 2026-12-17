// SPDX-License-Identifier: GPL-2.0-only
/* Internet-service MEs independently transcribed as schema facts from the
 * G-040NS stock table and checked against G.988 terminology.  This file does
 * not import or depend on stock code, binary structures or callbacks. */
#include "omci_schema.h"

#define A(index, length, access) \
	{ index, length, access, false, OMCI_TABLE_NONE }
#define T(index, length, access, semantics) \
	{ index, length, access, true, semantics }
#define R (OMCI_ACTION_BIT(OMCI_ACTION_GET))
#define RS (R | OMCI_ACTION_BIT(OMCI_ACTION_SET))
#define CRUD (OMCI_ACTION_BIT(OMCI_ACTION_CREATE) | \
	      OMCI_ACTION_BIT(OMCI_ACTION_DELETE) | RS)

static const struct omci_attribute_schema onu_data_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE),
};

/* Exact stock layouts from omciMeInitForCardholder/initCardholderStruct and
 * omciMeInitForCircuitPack/initCircuitPackStruct.  These ONU-created MEs are
 * part of the equipment fingerprint uploaded before service provisioning.
 * Writable inventory/expectation fields are value-constrained by the engine;
 * Circuit Pack administrative state is a real service-graph lock. */
static const struct omci_attribute_schema cardholder_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 1, OMCI_ATTR_READ_WRITE),
	A(3, 1, OMCI_ATTR_READ_WRITE), A(4, 20, OMCI_ATTR_READ_WRITE),
	A(5, 20, OMCI_ATTR_READ_WRITE), A(6, 1, OMCI_ATTR_READ),
	A(7, 1, OMCI_ATTR_READ), A(8, 1, OMCI_ATTR_READ_WRITE),
	A(9, 1, OMCI_ATTR_READ_WRITE),
};

static const struct omci_attribute_schema circuit_pack_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 1, OMCI_ATTR_READ),
	A(3, 8, OMCI_ATTR_READ), A(4, 14, OMCI_ATTR_READ),
	A(5, 4, OMCI_ATTR_READ), A(6, 1, OMCI_ATTR_READ_WRITE),
	A(7, 1, OMCI_ATTR_READ), A(8, 1, OMCI_ATTR_READ_WRITE),
	A(9, 20, OMCI_ATTR_READ), A(10, 1, OMCI_ATTR_READ_WRITE),
	A(11, 1, OMCI_ATTR_READ), A(12, 1, OMCI_ATTR_READ),
	A(13, 1, OMCI_ATTR_READ), A(14, 4, OMCI_ATTR_READ_WRITE),
};

/* Battery backup (6), administrative state (7) and credentials status (12)
 * are read-write in the stock ME table.  Their values are constrained by
 * omci_engine.c to the ones this port can actually honour. */
static const struct omci_attribute_schema onu_g_attrs[] = {
	A(1, 4, OMCI_ATTR_READ), A(2, 14, OMCI_ATTR_READ),
	A(3, 8, OMCI_ATTR_READ), A(4, 1, OMCI_ATTR_READ),
	A(5, 1, OMCI_ATTR_READ),
	A(6, 1, OMCI_ATTR_READ_WRITE), A(7, 1, OMCI_ATTR_READ_WRITE),
	A(8, 1, OMCI_ATTR_READ), A(9, 1, OMCI_ATTR_READ),
	A(10, 24, OMCI_ATTR_READ), A(11, 12, OMCI_ATTR_READ),
	A(12, 1, OMCI_ATTR_READ_WRITE), A(13, 2, OMCI_ATTR_READ),
};

/* Attribute 5 is the security mode.  The stock table publishes SecurityCap=1
 * (AES-128) together with a read-write mode; keeping the mode read-only was a
 * fingerprint and semantic mismatch.  The engine accepts only the mode whose
 * key exchange the PLOAM/OMCC backend implements. */
static const struct omci_attribute_schema onu2_g_attrs[] = {
	A(1, 20, OMCI_ATTR_READ), A(2, 1, OMCI_ATTR_READ),
	A(3, 2, OMCI_ATTR_READ), A(4, 1, OMCI_ATTR_READ),
	A(5, 1, OMCI_ATTR_READ_WRITE), A(6, 2, OMCI_ATTR_READ),
	A(7, 1, OMCI_ATTR_READ), A(8, 1, OMCI_ATTR_READ),
	A(9, 2, OMCI_ATTR_READ),
	A(10, 4, OMCI_ATTR_READ), A(11, 2, OMCI_ATTR_READ),
	A(12, 1, OMCI_ATTR_READ_WRITE), A(13, 2, OMCI_ATTR_READ),
	A(14, 2, OMCI_ATTR_READ_WRITE),
};

/* The OLT owns these identity/time values.  Keeping them in the transactional
 * MIB is the complete backend: they do not authorize any Linux WAN, firewall
 * or management change.  Stock creates entity 0 and exposes Get/Set. */
static const struct omci_attribute_schema olt_g_attrs[] = {
	A(1, 4, OMCI_ATTR_READ_WRITE), A(2, 20, OMCI_ATTR_READ_WRITE),
	A(3, 14, OMCI_ATTR_READ_WRITE), A(4, 14, OMCI_ATTR_READ_WRITE),
};

static const struct omci_attribute_schema tcont_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE), A(2, 1, OMCI_ATTR_READ),
	A(3, 1, OMCI_ATTR_READ_WRITE),
};

/* Stock creates one UNI-G for every Ethernet PPTP with the same entity ID.
 * Attribute 2 is a second administrative lock above the PPTP lock; accepting
 * it as MIB-only state would leave an OLT-locked UNI forwarding traffic.
 * Stock initializes attribute 3 to 2 (OMCI and non-OMCI capable), but the
 * clean port advertises OMCI-only until the non-OMCI management-identifier
 * and relay-agent backends exist. */
static const struct omci_attribute_schema uni_g_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE), A(2, 1, OMCI_ATTR_READ_WRITE),
	A(3, 1, OMCI_ATTR_READ), A(4, 2, OMCI_ATTR_READ_WRITE),
	A(5, 2, OMCI_ATTR_READ_WRITE),
};

/*
 * Attribute 5 is the deprecated slot of the stock layout.  Omitting it shifted
 * every following attribute in a Get value vector and in MIB upload chunks, so
 * it is declared even though it carries no meaning.  ARC (8) and its interval
 * (9) retain the stock read-write layout, but the engine currently accepts
 * only their disabled value because no timed alarm suppressor is wired yet.
 * Optical and BER thresholds stay read-only.  The kernel now reports DDMI and
 * owns the OLT-scheduled BIP/REI interval, but there is no transactional UAPI
 * for changing the running SF/SD exponents or EN7571 alarm thresholds yet;
 * telemetry alone does not make these attributes safely writable.
 */
static const struct omci_attribute_schema ani_g_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ),
	A(3, 2, OMCI_ATTR_READ_WRITE), A(4, 1, OMCI_ATTR_READ),
	A(5, 1, OMCI_ATTR_READ),
	A(6, 1, OMCI_ATTR_READ), A(7, 1, OMCI_ATTR_READ),
	A(8, 1, OMCI_ATTR_READ_WRITE), A(9, 1, OMCI_ATTR_READ_WRITE),
	A(10, 2, OMCI_ATTR_READ), A(11, 1, OMCI_ATTR_READ),
	A(12, 1, OMCI_ATTR_READ), A(13, 2, OMCI_ATTR_READ),
	A(14, 2, OMCI_ATTR_READ), A(15, 1, OMCI_ATTR_READ),
	A(16, 1, OMCI_ATTR_READ),
};

static const struct omci_attribute_schema gem_ctp_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 2, OMCI_ATTR_READ_WRITE_SET_CREATE), A(6, 1, OMCI_ATTR_READ),
	A(7, 2, OMCI_ATTR_READ_WRITE_SET_CREATE), A(8, 1, OMCI_ATTR_READ),
	A(9, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(10, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

static const struct omci_attribute_schema gem_iwtp_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 2, OMCI_ATTR_READ_WRITE_SET_CREATE), A(5, 1, OMCI_ATTR_READ),
	A(6, 1, OMCI_ATTR_READ), A(7, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	/* GAL loopback configuration is read-write in stock.  Only the
	 * "no loopback" code point has a datapath meaning here. */
	A(8, 1, OMCI_ATTR_READ_WRITE),
};

static const struct omci_attribute_schema scheduler_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE), A(2, 2, OMCI_ATTR_READ),
	A(3, 1, OMCI_ATTR_READ_WRITE), A(4, 1, OMCI_ATTR_READ_WRITE),
};

static const struct omci_attribute_schema traffic_descriptor_attrs[] = {
	A(1, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(6, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(7, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(8, 1, OMCI_ATTR_READ_SET_CREATE),
};

static const struct omci_attribute_schema priority_queue_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ),
	A(3, 2, OMCI_ATTR_READ_WRITE), A(4, 2, OMCI_ATTR_READ_WRITE),
	A(5, 2, OMCI_ATTR_READ_WRITE), A(6, 4, OMCI_ATTR_READ_WRITE),
	A(7, 2, OMCI_ATTR_READ_WRITE), A(8, 1, OMCI_ATTR_READ_WRITE),
	A(9, 2, OMCI_ATTR_READ_WRITE), A(10, 4, OMCI_ATTR_READ_WRITE),
	A(11, 2, OMCI_ATTR_READ_WRITE), A(12, 2, OMCI_ATTR_READ_WRITE),
	A(13, 8, OMCI_ATTR_READ_WRITE), A(14, 2, OMCI_ATTR_READ_WRITE),
	A(15, 1, OMCI_ATTR_READ_WRITE), A(16, 1, OMCI_ATTR_READ_WRITE),
};

static const struct omci_attribute_schema bridge_profile_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(6, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(7, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(8, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(9, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(10, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

static const struct omci_attribute_schema bridge_configuration_attrs[] = {
	A(1, 6, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ),
	A(3, 8, OMCI_ATTR_READ), A(4, 4, OMCI_ATTR_READ),
	A(5, 1, OMCI_ATTR_READ), A(6, 2, OMCI_ATTR_READ),
	A(7, 2, OMCI_ATTR_READ), A(8, 2, OMCI_ATTR_READ),
};

static const struct omci_attribute_schema bridge_port_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(6, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(7, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(8, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(9, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(10, 6, OMCI_ATTR_READ), A(11, 2, OMCI_ATTR_READ_WRITE),
	A(12, 2, OMCI_ATTR_READ_WRITE), A(13, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

static const struct omci_attribute_schema mapper_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(6, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(7, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(8, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(9, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(10, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	/* Stock access 3, format 5: a plain 24-octet DSCP-to-P-bit vector, not
	 * a table attribute.  Get/Set carry it; service_plan.c resolves it into
	 * the implied P-bit of unmarked frames. */
	A(11, 24, OMCI_ATTR_READ_WRITE),
	A(12, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(13, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

static const struct omci_attribute_schema vlan_filter_attrs[] = {
	A(1, 24, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

static const struct omci_attribute_schema vlan_operation_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

static const struct omci_attribute_schema extended_vlan_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE_SET_CREATE), A(2, 2, OMCI_ATTR_READ),
	A(3, 2, OMCI_ATTR_READ_WRITE), A(4, 2, OMCI_ATTR_READ_WRITE),
	A(5, 1, OMCI_ATTR_READ_WRITE),
	T(6, 16, OMCI_ATTR_READ_WRITE, OMCI_TABLE_EXTENDED_VLAN),
	A(7, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	/* Stock access 3, format 5.  Feeds treatment P-bit code point 10. */
	A(8, 24, OMCI_ATTR_READ_WRITE),
};

static const struct omci_attribute_schema multicast_gem_iwtp_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 2, OMCI_ATTR_READ_WRITE_SET_CREATE), A(5, 1, OMCI_ATTR_READ),
	A(6, 1, OMCI_ATTR_READ),
	A(7, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(8, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	T(9, 12, OMCI_ATTR_READ_WRITE, OMCI_TABLE_MULTICAST_ADDRESS),
	T(10, 24, OMCI_ATTR_READ_WRITE, OMCI_TABLE_MULTICAST_ADDRESS),
};

static const struct omci_attribute_schema multicast_operations_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(6, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	T(7, 24, OMCI_ATTR_READ_WRITE, OMCI_TABLE_MULTICAST_ACL),
	T(8, 24, OMCI_ATTR_READ_WRITE, OMCI_TABLE_MULTICAST_ACL),
	T(9, 10, OMCI_ATTR_READ, OMCI_TABLE_RUNTIME),
	A(10, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(11, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(12, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(13, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(14, 4, OMCI_ATTR_READ_WRITE),
	A(15, 1, OMCI_ATTR_READ_WRITE),
	A(16, 3, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

static const struct omci_attribute_schema multicast_subscriber_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(4, 4, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(5, 1, OMCI_ATTR_READ_WRITE_SET_CREATE),
	T(6, 20, OMCI_ATTR_READ_WRITE, OMCI_TABLE_MULTICAST_PACKAGE),
	T(7, 22, OMCI_ATTR_READ_WRITE, OMCI_TABLE_MULTICAST_PACKAGE),
};

static const struct omci_attribute_schema multicast_monitor_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE_SET_CREATE), A(2, 4, OMCI_ATTR_READ),
	A(3, 4, OMCI_ATTR_READ), A(4, 4, OMCI_ATTR_READ),
	T(5, 24, OMCI_ATTR_READ, OMCI_TABLE_RUNTIME),
	T(6, 58, OMCI_ATTR_READ, OMCI_TABLE_RUNTIME),
};

static const struct omci_attribute_schema ethernet_pm_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 4, OMCI_ATTR_READ), A(4, 4, OMCI_ATTR_READ),
	A(5, 4, OMCI_ATTR_READ), A(6, 4, OMCI_ATTR_READ),
	A(7, 4, OMCI_ATTR_READ), A(8, 4, OMCI_ATTR_READ),
	A(9, 4, OMCI_ATTR_READ), A(10, 4, OMCI_ATTR_READ),
	A(11, 4, OMCI_ATTR_READ), A(12, 4, OMCI_ATTR_READ),
	A(13, 4, OMCI_ATTR_READ), A(14, 4, OMCI_ATTR_READ),
	A(15, 4, OMCI_ATTR_READ), A(16, 4, OMCI_ATTR_READ),
};

static const struct omci_attribute_schema gem_port_pm_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 4, OMCI_ATTR_READ), A(4, 4, OMCI_ATTR_READ),
	A(5, 5, OMCI_ATTR_READ), A(6, 5, OMCI_ATTR_READ),
	A(7, 5, OMCI_ATTR_READ), A(8, 4, OMCI_ATTR_READ),
};

static const struct omci_attribute_schema bridge_pm_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 4, OMCI_ATTR_READ),
};

static const struct omci_attribute_schema bridge_port_pm_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 4, OMCI_ATTR_READ), A(4, 4, OMCI_ATTR_READ),
	A(5, 4, OMCI_ATTR_READ), A(6, 4, OMCI_ATTR_READ),
	A(7, 4, OMCI_ATTR_READ),
};

static const struct omci_attribute_schema ethernet_frame_pm_attrs[] = {
	A(1, 1, OMCI_ATTR_READ), A(2, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
	A(3, 4, OMCI_ATTR_READ), A(4, 4, OMCI_ATTR_READ),
	A(5, 4, OMCI_ATTR_READ), A(6, 4, OMCI_ATTR_READ),
	A(7, 4, OMCI_ATTR_READ), A(8, 4, OMCI_ATTR_READ),
	A(9, 4, OMCI_ATTR_READ), A(10, 4, OMCI_ATTR_READ),
	A(11, 4, OMCI_ATTR_READ), A(12, 4, OMCI_ATTR_READ),
	A(13, 4, OMCI_ATTR_READ), A(14, 4, OMCI_ATTR_READ),
	A(15, 4, OMCI_ATTR_READ), A(16, 4, OMCI_ATTR_READ),
};

/* The interdomain name is a pure label: storing it in the MIB is the whole
 * G.988 semantics.  The TCP/UDP pointer stays writable only so the OLT can
 * clear it; class 136 has no backend and a live pointer is refused by the
 * engine before the candidate MIB can commit. */
static const struct omci_attribute_schema veip_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE), A(2, 1, OMCI_ATTR_READ),
	A(3, 25, OMCI_ATTR_READ_WRITE), A(4, 2, OMCI_ATTR_READ_WRITE),
	A(5, 2, OMCI_ATTR_READ),
};

/*
 * Stock publishes attributes 1, 3, 4, 5, 8..15 as read-write.  Everything the
 * clean-room UNI backend can honour is declared read-write here and value
 * constrained in omci_engine.c.  The remaining stock-writable fields keep
 * their wire access bits for fingerprint compatibility, but unsupported
 * non-default values are rejected before commit instead of being silently
 * stored.
 */
static const struct omci_attribute_schema pptp_ethernet_uni_attrs[] = {
	A(1, 1, OMCI_ATTR_READ_WRITE), A(2, 1, OMCI_ATTR_READ),
	A(3, 1, OMCI_ATTR_READ_WRITE), A(4, 1, OMCI_ATTR_READ_WRITE),
	A(5, 1, OMCI_ATTR_READ_WRITE), A(6, 1, OMCI_ATTR_READ),
	A(7, 1, OMCI_ATTR_READ), A(8, 2, OMCI_ATTR_READ_WRITE),
	A(9, 1, OMCI_ATTR_READ_WRITE), A(10, 2, OMCI_ATTR_READ_WRITE),
	A(11, 1, OMCI_ATTR_READ_WRITE), A(12, 1, OMCI_ATTR_READ_WRITE),
	A(13, 1, OMCI_ATTR_READ_WRITE), A(14, 1, OMCI_ATTR_READ_WRITE),
	A(15, 1, OMCI_ATTR_READ_WRITE),
};

static const struct omci_attribute_schema software_image_attrs[] = {
	A(1, 14, OMCI_ATTR_READ), A(2, 1, OMCI_ATTR_READ),
	A(3, 1, OMCI_ATTR_READ), A(4, 1, OMCI_ATTR_READ),
	A(5, 25, OMCI_ATTR_READ), A(6, 16, OMCI_ATTR_READ),
};

static const struct omci_attribute_schema gal_ethernet_attrs[] = {
	A(1, 2, OMCI_ATTR_READ_WRITE_SET_CREATE),
};

/* Proprietary CTC LOID authentication singleton reverse-confirmed from
 * getCtcLOIDValue/getCtcPasswordValue/setAuthStatusValue.  The instance is
 * absent unless a root-only local identity explicitly enables the profile. */
static const struct omci_attribute_schema ctc_loid_auth_attrs[] = {
	A(1, 4, OMCI_ATTR_READ), A(2, 24, OMCI_ATTR_READ),
	A(3, 12, OMCI_ATTR_READ), A(4, 1, OMCI_ATTR_READ_WRITE),
};

#define MEB(id, text, attrs, actions, service, backend) \
	{ id, text, attrs, sizeof(attrs) / sizeof((attrs)[0]), actions, service, \
	  backend }
#define ME(id, text, attrs, actions, service) \
	MEB(id, text, attrs, actions, service, OMCI_BACKEND_NONE)

#define PM_ACTIONS (OMCI_ACTION_BIT(OMCI_ACTION_CREATE) | \
	OMCI_ACTION_BIT(OMCI_ACTION_DELETE) | RS | \
	OMCI_ACTION_BIT(OMCI_ACTION_GET_CURRENT_DATA))

static const struct omci_me_schema schemas[] = {
	/* MIB reset/upload use ONU data as the protocol anchor.  The engine keeps
	 * the MIB in memory and snapshots it for MIB Upload, so these actions are
	 * available even though persistence is deliberately outside this layer. */
	{ 2, "ONU data", onu_data_attrs,
	  sizeof(onu_data_attrs) / sizeof(onu_data_attrs[0]),
	  OMCI_ACTION_BIT(OMCI_ACTION_GET_ALL_ALARMS) |
	  OMCI_ACTION_BIT(OMCI_ACTION_GET_ALL_ALARMS_NEXT) |
	  OMCI_ACTION_BIT(OMCI_ACTION_MIB_UPLOAD) |
	  OMCI_ACTION_BIT(OMCI_ACTION_MIB_UPLOAD_NEXT) |
	  OMCI_ACTION_BIT(OMCI_ACTION_MIB_RESET) | RS, false,
	  OMCI_BACKEND_NONE },
	ME(5, "Cardholder", cardholder_attrs, RS, false),
	/* Attribute 6 is consumed by service_plan.c.  Stock also exposes the
	 * Circuit Pack reboot action; deliberately do not advertise it because an
	 * OLT must not be allowed to reboot the OpenWrt router. */
	ME(6, "Circuit pack", circuit_pack_attrs, RS, true),
	ME(7, "Software image", software_image_attrs, R, false),
	/* Administrative state is consumed by service_plan.c and changes the
	 * endpoint handed to the kernel/WAN adapter.  Treat Set as a real graph
	 * transaction; otherwise the MIB could say disabled while traffic keeps
	 * flowing in the previously committed graph. */
	ME(11, "PPTP Ethernet UNI", pptp_ethernet_uni_attrs, RS, true),
	ME(131, "OLT-G", olt_g_attrs, RS, false),
	/* The ONU-G administrative state locks every service endpoint, so a Set
	 * is a graph transaction and not a bookkeeping update. */
	ME(256, "ONU-G", onu_g_attrs, RS, true),
	ME(257, "ONU2-G", onu2_g_attrs, RS, true),
	ME(262, "T-CONT", tcont_attrs, RS, true),
	ME(264, "UNI-G", uni_g_attrs, RS, true),
	/* ARC and the GEM block length are handled inside the OMCI layer and
	 * never change the committed service graph. */
	ME(263, "ANI-G", ani_g_attrs, RS, false),
	ME(266, "GEM IWTP", gem_iwtp_attrs, CRUD, true),
	ME(268, "GEM port CTP", gem_ctp_attrs, CRUD, true),
	ME(272, "GAL Ethernet profile", gal_ethernet_attrs, CRUD, true),
	ME(277, "Priority queue", priority_queue_attrs, RS, true),
	ME(278, "Traffic scheduler", scheduler_attrs, RS, true),
	ME(280, "Traffic descriptor", traffic_descriptor_attrs, CRUD, true),
	ME(45, "MAC bridge service profile", bridge_profile_attrs, CRUD, true),
	ME(46, "MAC bridge configuration data", bridge_configuration_attrs, R,
	   false),
	ME(47, "MAC bridge port configuration", bridge_port_attrs, CRUD, true),
	ME(78, "VLAN tag operation", vlan_operation_attrs, CRUD, true),
	ME(84, "VLAN tag filter", vlan_filter_attrs, CRUD, true),
	ME(130, "802.1p mapper", mapper_attrs, CRUD, true),
	ME(171, "Extended VLAN tag operation", extended_vlan_attrs,
	   CRUD | OMCI_ACTION_BIT(OMCI_ACTION_GET_NEXT) |
	   OMCI_ACTION_BIT(OMCI_ACTION_SET_TABLE), true),
	MEB(281, "Multicast GEM IWTP", multicast_gem_iwtp_attrs,
	   CRUD | OMCI_ACTION_BIT(OMCI_ACTION_GET_NEXT) |
	   OMCI_ACTION_BIT(OMCI_ACTION_SET_TABLE), true,
	   OMCI_BACKEND_MULTICAST),
	MEB(309, "Multicast operations profile", multicast_operations_attrs,
	   CRUD | OMCI_ACTION_BIT(OMCI_ACTION_GET_NEXT) |
	   OMCI_ACTION_BIT(OMCI_ACTION_SET_TABLE), true,
	   OMCI_BACKEND_MULTICAST),
	/* Stock omci omitted GetNext from the class-310 initializer even though
	 * both table attributes require it.  G.988 includes GetNext; use the
	 * interoperable standard behaviour while retaining stock SetTable rules. */
	MEB(310, "Multicast subscriber config", multicast_subscriber_attrs,
	   CRUD | OMCI_ACTION_BIT(OMCI_ACTION_GET_NEXT) |
	   OMCI_ACTION_BIT(OMCI_ACTION_SET_TABLE), true,
	   OMCI_BACKEND_MULTICAST),
	MEB(311, "Multicast subscriber monitor", multicast_monitor_attrs,
	   CRUD | OMCI_ACTION_BIT(OMCI_ACTION_GET_NEXT), false,
	   OMCI_BACKEND_MULTICAST_STATS),
	MEB(24, "Ethernet PM history data", ethernet_pm_attrs, PM_ACTIONS,
	   false, OMCI_BACKEND_OBJECT_PM),
	MEB(51, "MAC bridge PM history data", bridge_pm_attrs, PM_ACTIONS,
	   false, OMCI_BACKEND_OBJECT_PM),
	MEB(52, "MAC bridge port PM history data", bridge_port_pm_attrs,
	   PM_ACTIONS, false, OMCI_BACKEND_OBJECT_PM),
	MEB(267, "GEM port PM history data", gem_port_pm_attrs, PM_ACTIONS,
	   false, OMCI_BACKEND_OBJECT_PM),
	MEB(321, "Ethernet frame downstream PM history data",
	   ethernet_frame_pm_attrs, PM_ACTIONS, false,
	   OMCI_BACKEND_OBJECT_PM),
	MEB(322, "Ethernet frame upstream PM history data",
	   ethernet_frame_pm_attrs, PM_ACTIONS, false,
	   OMCI_BACKEND_OBJECT_PM),
	ME(329, "VEIP", veip_attrs, RS, true),
	ME(0xfffa, "CTC LOID authentication", ctc_loid_auth_attrs, RS, false),
};

const struct omci_me_schema *omci_schema_find(uint16_t class_id)
{
	size_t index;

	for (index = 0; index < sizeof(schemas) / sizeof(schemas[0]); index++)
		if (schemas[index].class_id == class_id)
			return &schemas[index];
	return NULL;
}

const struct omci_attribute_schema *omci_schema_attribute(
	const struct omci_me_schema *schema, uint8_t attribute_index)
{
	size_t index;

	if (!schema)
		return NULL;
	for (index = 0; index < schema->attribute_count; index++)
		if (schema->attributes[index].index == attribute_index)
			return &schema->attributes[index];
	return NULL;
}

bool omci_schema_action_allowed(const struct omci_me_schema *schema,
	uint8_t action)
{
	return schema && action < 32 &&
		!!(schema->allowed_actions & OMCI_ACTION_BIT(action));
}

size_t omci_schema_count(void)
{
	return sizeof(schemas) / sizeof(schemas[0]);
}

const struct omci_me_schema *omci_schema_at(size_t index)
{
	return index < omci_schema_count() ? &schemas[index] : NULL;
}

size_t omci_schema_data_length(const struct omci_me_schema *schema)
{
	size_t length = 0;
	size_t index;

	if (!schema)
		return 0;
	for (index = 0; index < schema->attribute_count; index++)
		length += schema->attributes[index].length;
	return length;
}

int omci_schema_attribute_offset(const struct omci_me_schema *schema,
	uint8_t attribute_index, size_t *offset)
{
	size_t current = 0;
	size_t index;

	if (!schema || !offset)
		return -1;
	for (index = 0; index < schema->attribute_count; index++) {
		if (schema->attributes[index].index == attribute_index) {
			*offset = current;
			return 0;
		}
		current += schema->attributes[index].length;
	}
	return -1;
}
