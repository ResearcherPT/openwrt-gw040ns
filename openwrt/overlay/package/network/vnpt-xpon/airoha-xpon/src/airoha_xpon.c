// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room GPON control plane for VNPT GW040-NS (EN7523 + EN7571).
 *
 * The register protocol in this file was independently reconstructed from
 * observed hardware behaviour and public GPON specifications.  It does not
 * use, load, link against, or reproduce the vendor kernel ABI.
 *
 * Important safety invariant: probe only asserts the board TX-disable GPIO;
 * it never starts the laser, PON MAC, I2C BOSA, IRQs or persistent storage.
 * Optical transmission is possible only after an administrator sends
 * SET_IDENTITY then START over Generic Netlink.  STOP, error paths and module
 * removal return both board and PHY gates to the transmit-inhibited state.
 */

#include <linux/bitfield.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/gpio/consumer.h>
#include <linux/i2c.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/math64.h>
#include <linux/mfd/syscon.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/of_device.h>
#include <linux/of_net.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/platform_device.h>
#include <linux/random.h>
#include <linux/regmap.h>
#include <linux/reset.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include <net/genetlink.h>

#include "airoha_xpon_uapi.h"
#include <linux/airoha_xpon_qdma.h>

#define XPON_MAX_TCONTS		32
#define XPON_MAX_GEM_PORTS	4096
#define XPON_MAX_SERVICE_GEMS	256
#define XPON_MAX_SERVICE_RULES	256
#define XPON_MAX_ENDPOINTS	32
#define XPON_MAX_QOS_QUEUES	248
#define XPON_MAX_SCHEDULERS	31
#define XPON_MAX_TRAFFIC_DESCRIPTORS	32
#define XPON_NO_TCONT		U8_MAX

/* Wire values shared with xpond's service-graph model.  They are parsed from
 * nested netlink attributes and never copied as a compiler-padded struct. */
#define AIROHA_XPON_VID_ANY		4096
#define AIROHA_XPON_VID_COPY_INNER	4096
#define AIROHA_XPON_VID_COPY_OUTER	4097
#define XPON_V4_PBIT_ANY		8
#define AIROHA_XPON_PBIT_COPY_INNER	8
#define AIROHA_XPON_PBIT_COPY_OUTER	9
#define AIROHA_XPON_PBIT_FROM_DSCP	10
#define XPON_TRANSFORM_FLAG_DISCARD	BIT(0)
#define XPON_TRANSFORM_FLAG_DEFAULT	BIT(1)
#define XPON_TRANSFORM_FLAG_REQUIRES_V4	BIT(2)
#define AIROHA_XPON_ENDPOINT_PPTP_ETHERNET_UNI	1
#define AIROHA_XPON_ENDPOINT_VEIP	11

enum xpon_v4_tag_count {
	AIROHA_XPON_TAGS_UNTAGGED = 0,
	AIROHA_XPON_TAGS_SINGLE = 1,
	AIROHA_XPON_TAGS_DOUBLE = 2,
	AIROHA_XPON_TAGS_ANY = 0xff,
};

enum xpon_v4_tpid_mode {
	AIROHA_XPON_TPID_DONT_CARE = 0,
	AIROHA_XPON_TPID_8100 = 4,
	AIROHA_XPON_TPID_INPUT = 5,
	AIROHA_XPON_TPID_INPUT_DEI_0 = 6,
	AIROHA_XPON_TPID_INPUT_DEI_1 = 7,
	AIROHA_XPON_TPID_COPY_INNER = 8,
	AIROHA_XPON_TPID_COPY_OUTER = 9,
};

enum xpon_v4_downstream_mode {
	AIROHA_XPON_DOWNSTREAM_TRANSPARENT = 0,
	AIROHA_XPON_DOWNSTREAM_INVERSE = 1,
	AIROHA_XPON_DOWNSTREAM_INVERSE_VID_PBIT_FORWARD = 2,
	AIROHA_XPON_DOWNSTREAM_INVERSE_VID_FORWARD = 3,
	AIROHA_XPON_DOWNSTREAM_INVERSE_PBIT_FORWARD = 4,
	AIROHA_XPON_DOWNSTREAM_INVERSE_VID_PBIT_DISCARD = 5,
	AIROHA_XPON_DOWNSTREAM_INVERSE_VID_DISCARD = 6,
	AIROHA_XPON_DOWNSTREAM_INVERSE_PBIT_DISCARD = 7,
	AIROHA_XPON_DOWNSTREAM_DISCARD = 8,
	AIROHA_XPON_DOWNSTREAM_STRIP_OUTER = 9,
};

#define XPON_MAC_ONU_ID		0x4000
#define XPON_MAC_GLOBAL_CFG	0x4004
#define XPON_MAC_INT_STATUS	0x4008
#define XPON_MAC_INT_ENABLE	0x400c
#define XPON_MAC_TCONT_BASE	0x4020
#define XPON_MAC_GEM_CMD	0x4040
#define XPON_MAC_GEM_DATA	0x4044
#define XPON_MAC_OMCI_GEM	0x4048
#define XPON_MAC_PLOAM_TX	0x4054
#define XPON_MAC_PLOAM_RX_LEN	0x4058
#define XPON_MAC_PLOAM_RX	0x405c
#define XPON_MAC_AES_SWITCH_TIME	0x4060
#define XPON_MAC_AES_SHADOW_KEY0	0x4074
#define XPON_MAC_AES_SWITCH	0x4084
#define XPON_MAC_PLOU_GUARD_BITS	0x4094
#define XPON_MAC_PLOU_PREAMBLE12	0x4098
#define XPON_MAC_PLOU_PREAMBLE3	0x409c
#define XPON_MAC_PLOU_DELIMITER	0x40a0
#define XPON_MAC_PREASSIGNED_DELAY	0x40a4
#define XPON_MAC_SERIAL0		0x40b0
#define XPON_MAC_SERIAL1		0x40b4
#define XPON_MAC_SN_MESSAGE	0x40b8
#define XPON_MAC_STATE		0x40bc
#define XPON_MAC_EQD		0x40a8
#define XPON_MAC_PLOU_EXT	0x40ac
#define XPON_MAC_SUPERFRAME	0x4358
#define XPON_MAC_SW_RESET	0x43a0
#define XPON_MAC_TCONT_IND_CMD	0x4180
#define XPON_MAC_TCONT_IND_DATA	0x4184
#define XPON_MAC_TYPE_B_CTRL	0x4160
#define XPON_MAC_DYING_GASP	0x421c
#define XPON_MAC_BWM_FILTER	0x4220
#define XPON_MAC_SFIFO_STATUS	0x4224
#define XPON_MAC_DEBUG_STATUS1	0x4228
#define XPON_MAC_DEBUG_STATUS2	0x422c
#define XPON_MAC_GRANT_STATUS	0x4234
#define XPON_MAC_BFIFO_STATUS	0x4250
#define XPON_MAC_GRANT_SIZE	0x43d4

#define XPON_PHY_FW_READY	0x0104
#define XPON_PHY_CSR_PHYSET3	0x0108
#define XPON_PHY_XPON_SETTING	0x0138
#define XPON_PHY_GPON_MODE	0x0124
#define XPON_PHY_TDC_SETTING	0x01f8
#define XPON_PHY_SERDES_CFG	0x3028
#define XPON_PHY_SERDES_CTRL	0x300c
#define XPON_PHY_SERDES_0	0x4600
#define XPON_PHY_SERDES_1	0x4608
#define XPON_PHY_SERDES_2	0x4530
#define XPON_PHY_SERDES_3	0x4200
#define XPON_PHY_SERDES_4	0x424c
#define XPON_PHY_SERDES_5	0x4214
#define XPON_PHY_SERDES_6	0x4124
#define XPON_PHY_SERDES_7	0x4120
#define XPON_PHY_SERDES_8	0x4100
#define XPON_PHY_SERDES_9	0x4248
#define XPON_PHY_SERDES_10	0x4110
#define XPON_PHY_SERDES_11	0x4344
#define XPON_PHY_SERDES_12	0x4204
/* Clock-and-data recovery gate used around the EN7571 burst-timing program. */
#define XPON_PHY_CDR_SQUELCH	0x4620
#define XPON_PHY_CDR_ENABLE	0x4614
#define XPON_PHY_CDR_SQUELCH_BIT	BIT(20)
#define XPON_PHY_CDR_DISABLE_BIT	BIT(26)
#define XPON_PHY_BEN		0x4244
#define XPON_PHY_BIT_DELAY	0x433c
#define XPON_PHY_LOS_STATUS	0x05e0
#define XPON_PHY_INT_ENABLE	0x05f0
#define XPON_PHY_INT_CLEAR	0x05f4
#define XPON_PHY_INT_STATUS	0x05f8
#define XPON_PHY_PMA_INT_STATUS	0x4800
#define XPON_PHY_PMA_INT_ENABLE	0x4804
#define XPON_PHY_PMA_INT_CLEAR	0x4808
#define XPON_PHY_PMA_ROGUE_CTRL	0x480c
#define XPON_PHY_GPON_PREAMBLE	0x0400
#define XPON_PHY_GPON_DELIMITER_GUARD	0x0404
#define XPON_PHY_GPON_EXTENDED_PREAMBLE	0x0408
#define XPON_PHY_COUNTER_ENABLE	0x0230
#define XPON_PHY_COUNTER_CTRL	0x0234
#define XPON_PHY_FRAME_COUNTER_CTRL	0x0298
#define XPON_PHY_PLOU_COUNTER_CTRL	0x0424
#define XPON_PHY_FEC_CORRECTED_BYTES	0x0238
#define XPON_PHY_FEC_CORRECTED_CODEWORDS	0x023c
#define XPON_PHY_FEC_UNCORRECTABLE_CODEWORDS	0x0240
#define XPON_PHY_FEC_TOTAL_CODEWORDS	0x0244
#define XPON_PHY_FEC_SECONDS	0x0248
#define XPON_PHY_BIP_COUNTER	0x024c

#define XPON_PHY_INT_LOS	BIT(0)
#define XPON_PHY_INT_LOF	BIT(1)
#define XPON_PHY_INT_TX_FAULT	BIT(2)
#define XPON_PHY_INT_TX_SD_FAIL	BIT(4)
#define XPON_PHY_INT_READY	BIT(5)
#define XPON_PHY_INT_ILLEGAL	BIT(6)
#define XPON_PHY_INT_FAULTS	(XPON_PHY_INT_LOS | XPON_PHY_INT_LOF | \
				 XPON_PHY_INT_TX_FAULT | \
				 XPON_PHY_INT_TX_SD_FAIL | \
				 XPON_PHY_INT_ILLEGAL)
#define XPON_PHY_PMA_ROGUE	BIT(7)
#define XPON_PHY_PMA_ROGUE_ENABLE	BIT(12)
#define XPON_PHY_SQUELCH_DEGLITCH	BIT(2)
#define XPON_PHY_RESTART_PULSE	(BIT(31) | BIT(27))
#define XPON_PHY_DEFAULT_XPON_SETTING	0x10f
#define XPON_PHY_DEFAULT_TDC_SETTING	0x2d
#define XPON_PHY_DEFAULT_DELIMITER	0xaaab5983

/* EN7523 NP-SCU controls used by the stock PHY initialisation after selecting
 * GPON mode.  Clear only the documented PON bits; these registers are shared
 * with other SoC blocks and must never be restored from a stale snapshot. */
#define EN7523_SCU_GPIO_SSR		0x0860
#define EN7523_SCU_GPIO_SSR_PON_SHARE	BIT(10)
#define EN7523_SCU_RST_ACC_CHK_BMAP	0x092c
#define EN7523_SCU_RST_ACC_CHK_PON_PBUS	BIT(2)
#define EN7523_SCU_WAN_CONF		0x0070
#define EN7523_SCU_WAN_CONF_MODE		GENMASK(7, 0)
/*
 * NP-SCU reset-control bank 2 (RST_CTRL2).  Bit 0 is EN7523_XPON_PHY_RST (see
 * dt-bindings/reset/airoha,en7523-reset.h and drivers/clk/clk-en7523.c: reset
 * id 0 -> RST_CTRL2, bit 0).  This is the vendor's SCU_RST_RG bit that
 * pon_phy_scu_reset_init() pulses immediately before Mode_Config_7523().  We
 * write it raw (not via the reset framework) because pon_pcs owns this reset
 * line exclusively; a second reset_control claim fails probe with -EBUSY.
 */
#define EN7523_SCU_RST_CTRL2		0x0830
#define EN7523_SCU_RST_CTRL2_XPON_PHY	BIT(0)

#define XPON_TX_GUARD_BITS	20
#define XPON_TX_GUARD_PATTERN	0xaa
#define XPON_LOS_POLL_INTERVAL	msecs_to_jiffies(250)
#define XPON_TO1_INTERVAL	msecs_to_jiffies(10000)
#define XPON_TO2_INTERVAL	msecs_to_jiffies(100)
#define XPON_TO1_RESET_COUNT	20
#define XPON_DBA_BLOCK_SIZE	0x30
#define XPON_OPTICAL_INTERVAL	msecs_to_jiffies(1000)
/* Consecutive 1 Hz optical-loop I2C errors tolerated before the control loop
 * fails closed.  A single BOSA I2C transient must not drop an established link;
 * primary TX safety (LOS/rogue PHY IRQ and the down-link Iav watchdog) is
 * independent of this control/telemetry loop.  This is a conservative bound
 * (~3 s) pending a stock-oracle value for the exact tolerance. */
#define XPON_OPTICAL_FAULT_TOLERANCE	3

#define XPON_QDMA_GEM_MASK	GENMASK(25, 14)
#define XPON_QDMA_OMCI		BIT(8)

#define XPON_OMCI_BASELINE_LENGTH	44
#define XPON_OMCI_EXTENDED_HEADER	10
#define XPON_OMCI_DEVICE_BASELINE	0x0a
#define XPON_OMCI_DEVICE_EXTENDED	0x0b

#define XPON_BOB_MODE_OFFSET	0x94
#define XPON_BOB_MODE_EN7571_GPON	0x07050701
#define XPON_BOB_SIZE		225

/* EN7571 identification registers on the board's fixed I2C address. */
#define EN7571_I2C_HW_ID		0x0170
#define EN7571_HW_ID			0x03

/* EN7571 optical-control register blocks.  A number of controls live in a
 * byte within a four-byte I2C register window; do not replace those with a
 * one-byte write at the window base. */
#define EN7571_SW_RESET		0x0300
#define EN7571_BURST_CTRL		0x015c
#define EN7571_BURST_CTRL_BYTE		1
#define EN7571_PWRADC_CTRL		0x0038
#define EN7571_PWRADC_VALUE		0x0208
#define EN7571_RSSI_GAIN		0x0014
/* Gain select is byte 2 of the four-byte 0x0014 window; byte 1 carries the
 * calibration strobes used once during RSSI calibration. */
#define EN7571_RSSI_GAIN_BYTE		2
#define EN7571_RSSI_SAMPLE		0x0200
#define EN7571_TGEN_TIMING		0x0008
#define EN7571_IBIAS_MONITOR		0x013c
#define EN7571_IMOD_MONITOR		0x014c
#define EN7571_LOS_CTRL1		0x011c
#define EN7571_LOS_CTRL2		0x0120
#define EN7571_ROGUE_CLEAR		0x0169
#define EN7571_DCL_CTRL		0x0228
#define EN7571_SAFE_CTRL		0x0100
#define EN7571_ADC_MUX			0x0024
#define EN7571_ADC_BG_CTRL		0x0025
#define EN7571_APD_CTRL			0x0030
#define EN7571_EFUSE_TEMP		0x0044
#define EN7571_SVADC_VALUE		0x0154
#define EN7571_SVADC_TRIGGER		0x0159
#define EN7571_TXSD_CTRL		0x020b
#define EN7571_TXSD_SAMPLE		0x0204
#define EN7571_TXSD_LEVEL		0x000c
#define EN7571_IAV_MONITOR		0x02b0
#define EN7571_KT_CTRL			0x0230

#define EN7571_ADC_LOW_UV		875000
#define EN7571_ADC_SPAN_UV		885000
#define EN7571_APD_DEFAULT_ABOVE_MV_C	100
#define EN7571_APD_DEFAULT_BELOW_MV_C	70
#define EN7571_APD_DEFAULT_REF_MV	35000
#define EN7571_APD_DEFAULT_PERIOD	60
#define EN7571_APD_MIN_PERIOD		10
#define EN7571_SAMPLE_SETTLE_ITERATIONS	20
#define EN7571_SAMPLE_SETTLE_US		1000
#define EN7571_EFUSE_SETTLE_MS		50

/* SFF-8472 alarm bitmap exactly as the stock EN7571 loop maintains it.  The
 * thresholds are internal constants of the reversed binary, not OMCI
 * calibration; the stock OMCI threshold provider deliberately reports "no
 * threshold" and this port keeps that behaviour. */
#define EN7571_ALARM_TX_POWER_HIGH	BIT(0)
#define EN7571_ALARM_TX_POWER_LOW	BIT(1)
#define EN7571_ALARM_BIAS_HIGH		BIT(2)
#define EN7571_ALARM_BIAS_LOW		BIT(3)
#define EN7571_ALARM_RX_POWER_HIGH	BIT(4)
#define EN7571_ALARM_RX_POWER_LOW	BIT(5)
#define EN7571_TX_POWER_LOW_LIMIT	10000
#define EN7571_TX_POWER_HIGH_LIMIT	0x8a9a
#define EN7571_BIAS_LOW_LIMIT		500
#define EN7571_BIAS_HIGH_LIMIT		0xc351
#define EN7571_RX_POWER_LOW_LIMIT	10
#define EN7571_RX_POWER_HIGH_LIMIT	0x9d0
/* Average-cur watchdog trip level in milliampere.  Stock converts Iav
 * with 0.02198 mA per code and re-initialises the EN7571 above
 * 85 mA while the PON link is down. */
#define EN7571_IAV_SCALE_NUM		2198
#define EN7571_IAV_SCALE_DEN		100000
#define EN7571_WATCHDOG_IAV_MA		85

/* GPON MAC status/mask at 0x4008/0x400c is W1C. */
#define XPON_INT_PLOAMD	BIT(0)
#define XPON_INT_PLOAMU	BIT(1)
#define XPON_INT_GRANT_DONE	BIT(15)
#define XPON_INT_FIFO_ERROR	BIT(17)
#define XPON_INT_GRANT_MISMATCH	BIT(18)
#define XPON_INT_GEM_INTERLEAVE	BIT(21)
#define XPON_INT_BFIFO_FULL	BIT(22)
#define XPON_INT_SFIFO_FULL	BIT(23)
#define XPON_INT_EQD_DONE	BIT(24)
#define XPON_INT_POP_UP		BIT(27)
#define XPON_INT_FEC_STOP	BIT(30)
#define XPON_INT_DATAPATH_HARD	(XPON_INT_FIFO_ERROR | \
				 XPON_INT_GRANT_MISMATCH | \
				 XPON_INT_GEM_INTERLEAVE | \
				 XPON_INT_BFIFO_FULL | XPON_INT_SFIFO_FULL)
#define XPON_INT_RUNTIME		(XPON_INT_PLOAMD | XPON_INT_PLOAMU | \
				 XPON_INT_GRANT_DONE | \
				 XPON_INT_DATAPATH_HARD | \
				 XPON_INT_EQD_DONE | XPON_INT_POP_UP | \
				 XPON_INT_FEC_STOP)

#define XPON_DEBUG_BWM_UNCORRECTABLE	BIT(2)
#define XPON_DEBUG_SFIFO_FULL		BIT(7)
#define XPON_DEBUG_BFIFO_FULL		BIT(8)
#define XPON_DEBUG_TX_LATE		BIT(16)
#define XPON_DEBUG_ALIGNMENT_UNDERRUN	BIT(19)
#define XPON_DEBUG_ALEN_NONZERO		BIT(24)
#define XPON_DEBUG_DATAPATH_HARD		(XPON_DEBUG_BWM_UNCORRECTABLE | \
					 XPON_DEBUG_SFIFO_FULL | \
					 XPON_DEBUG_BFIFO_FULL | \
					 XPON_DEBUG_TX_LATE | \
					 XPON_DEBUG_ALIGNMENT_UNDERRUN | \
					 XPON_DEBUG_ALEN_NONZERO)

/* PLOAMd type values as assigned by the G.984.3 activation table. */
#define XPON_PLOAM_UPSTREAM_OVERHEAD	1
#define XPON_PLOAM_ASSIGN_ONU_ID	3
#define XPON_PLOAM_RANGING_TIME	4
#define XPON_PLOAM_DEACTIVATE_ONU	5
#define XPON_PLOAM_DISABLE_SN	6
#define XPON_PLOAM_ENCRYPT_PORT	8
#define XPON_PLOAM_REQUEST_PASSWORD	9
#define XPON_PLOAM_ASSIGN_ALLOC	10
#define XPON_PLOAM_POP_UP		12
#define XPON_PLOAM_REQUEST_KEY		13
#define XPON_PLOAM_CONFIG_PORT	14
#define XPON_PLOAM_BER_INTERVAL	18
#define XPON_PLOAM_KEY_SWITCH_TIME	19
#define XPON_PLOAM_EXTENDED_BURST_LENGTH	20
#define XPON_PLOAM_PON_ID		21
#define XPON_PLOAM_SWIFT_POP_UP	22
#define XPON_PLOAM_RANGING_ADJUSTMENT	23

#define XPON_PLOAMU_PASSWORD	2
#define XPON_PLOAMU_DYING_GASP	3
#define XPON_PLOAMU_ENCRYPTION_KEY	5
#define XPON_PLOAMU_REI		8
#define XPON_PLOAMU_ACKNOWLEDGE	9

static const char *xpon_state_name(enum airoha_xpon_state state)
{
	switch (state) {
	case AIROHA_XPON_OFF:
		return "OFF";
	case AIROHA_XPON_PHY_READY:
		return "PHY_READY";
	case AIROHA_XPON_O1:
		return "O1";
	case AIROHA_XPON_O2:
		return "O2";
	case AIROHA_XPON_O3:
		return "O3";
	case AIROHA_XPON_O4:
		return "O4";
	case AIROHA_XPON_O5:
		return "O5";
	case AIROHA_XPON_O6:
		return "O6";
	case AIROHA_XPON_O7:
		return "O7";
	case AIROHA_XPON_FAULT:
		return "FAULT";
	default:
		return "UNKNOWN";
	}
}

static const char *xpon_ploam_name(u8 type)
{
	switch (type) {
	case XPON_PLOAM_UPSTREAM_OVERHEAD:
		return "Upstream_Overhead";
	case XPON_PLOAM_ASSIGN_ONU_ID:
		return "Assign_ONU-ID";
	case XPON_PLOAM_RANGING_TIME:
		return "Ranging_Time";
	case XPON_PLOAM_DEACTIVATE_ONU:
		return "Deactivate_ONU-ID";
	case XPON_PLOAM_DISABLE_SN:
		return "Disable_Serial_Number";
	case XPON_PLOAM_ENCRYPT_PORT:
		return "Encrypted_Port-ID";
	case XPON_PLOAM_REQUEST_PASSWORD:
		return "Request_Password";
	case XPON_PLOAM_ASSIGN_ALLOC:
		return "Assign_Alloc-ID";
	case XPON_PLOAM_POP_UP:
		return "POPUP";
	case XPON_PLOAM_REQUEST_KEY:
		return "Request_Key";
	case XPON_PLOAM_CONFIG_PORT:
		return "Configure_Port-ID";
	case XPON_PLOAM_BER_INTERVAL:
		return "BER_Interval";
	case XPON_PLOAM_KEY_SWITCH_TIME:
		return "Key_Switching_Time";
	case XPON_PLOAM_EXTENDED_BURST_LENGTH:
		return "Extended_Burst_Length";
	case XPON_PLOAM_PON_ID:
		return "PON-ID";
	case XPON_PLOAM_SWIFT_POP_UP:
		return "Swift_POPUP";
	case XPON_PLOAM_RANGING_ADJUSTMENT:
		return "Ranging_Adjustment";
	default:
		return "unknown";
	}
}

struct airoha_xpon_tcont {
	bool valid;
	u16 alloc_id;
};

struct airoha_xpon_gem {
	bool valid;
	bool encrypted;
	bool encryption_requested;
};

struct airoha_xpon_vlan_tag {
	u16 vid;
	u8 pbit;
	u8 tpid_mode;
	u8 dei;
};

struct airoha_xpon_match {
	struct airoha_xpon_vlan_tag outer;
	struct airoha_xpon_vlan_tag inner;
	u64 dscp_mask;
	u16 ethertype;
	u16 precedence;
	u8 tag_count;
	u8 extended_criteria;
	u8 dscp_non_ip;
};

struct airoha_xpon_transform {
	struct airoha_xpon_vlan_tag outer;
	struct airoha_xpon_vlan_tag inner;
	u16 input_tpid;
	u16 output_tpid;
	u16 flags;
	u8 remove_tags;
	u8 add_tags;
	u8 downstream_mode;
};

struct airoha_xpon_service_rule {
	u32 service_id;
	u32 endpoint_id;
	u16 gem_port;
	u16 flags;
	u16 alloc_id;
	u16 mapper_entity;
	u16 vlan_profile_entity;
	u8 direction;
	u8 logical_tcont;
	u8 channel;
	u8 queue;
	u8 meter;
	struct airoha_xpon_match match;
	struct airoha_xpon_transform transform;
};

struct airoha_xpon_service_tcont {
	bool valid;
	u16 entity_id;
	u16 alloc_id;
	u8 policy;
};

struct airoha_xpon_service_gem {
	u16 entity_id;
	u16 port_id;
	u16 alloc_id;
	u16 upstream_queue;
	u16 upstream_td;
	u16 downstream_queue;
	u16 downstream_td;
	u8 logical_tcont;
	u8 direction;
};

struct airoha_xpon_service_endpoint {
	u32 id;
	u16 bridge_id;
	u16 ani_bridge_port;
	u16 uni_bridge_port;
	u16 entity_id;
	u8 type;
	u8 port_number;
	u8 administrative_state;
	u8 handoff_type;
	u8 local_slot;
	bool handoff_valid;
	bool registered;
	bool reused;
	struct net_device *dev;
};

struct airoha_xpon_qos_queue {
	u32 id;
	u16 parent_entity;
	u16 related_port;
	u16 scheduler_id;
	u16 traffic_descriptor_id;
	u32 maximum_bytes;
	u32 allocated_bytes;
	u32 backpressure_time_us;
	u32 backpressure_threshold_bytes;
	u8 direction;
	u8 parent_type;
	u8 omci_priority;
	u8 hw_queue;
	u8 weight;
	bool valid;
};

struct airoha_xpon_qos_scheduler {
	u32 id;
	u16 tcont_entity;
	u16 parent_id;
	u8 policy;
	u8 priority_weight;
	u8 applied_mode;
	u8 applied_channel;
	bool valid;
};

struct airoha_xpon_traffic_descriptor {
	u32 id;
	u32 cir;
	u32 pir;
	u32 cbs;
	u32 pbs;
	u32 applied_cir;
	u32 applied_pir;
	u32 applied_cbs;
	u32 applied_pbs;
	u8 colour_mode;
	u8 ingress_marking;
	u8 egress_marking;
	u8 meter_type;
	u8 slot;
	bool valid;
};

struct airoha_xpon_service_graph {
	struct rcu_head rcu;
	u32 generation;
	u64 activation_epoch;
	u16 endpoint_count;
	u16 tcont_count;
	u16 gem_count;
	u16 rule_count;
	u16 qos_queue_count;
	u16 scheduler_count;
	u16 traffic_descriptor_count;
	struct airoha_xpon_service_endpoint endpoint[XPON_MAX_ENDPOINTS];
	struct airoha_xpon_service_tcont tcont[XPON_MAX_TCONTS];
	struct airoha_xpon_service_gem gem[XPON_MAX_SERVICE_GEMS];
	struct airoha_xpon_service_rule rule[XPON_MAX_SERVICE_RULES];
	struct airoha_xpon_qos_queue qos_queue[XPON_MAX_QOS_QUEUES];
	struct airoha_xpon_qos_scheduler scheduler[XPON_MAX_SCHEDULERS];
	struct airoha_xpon_traffic_descriptor
		traffic_descriptor[XPON_MAX_TRAFFIC_DESCRIPTORS];
};

struct airoha_xpon_stats {
	u64 ploamd_rx;
	u64 ploamu_tx;
	u64 state_transitions;
	u64 los_transitions;
	u64 pon_rx_packets;
	u64 pon_tx_packets;
	u64 omci_rx_packets;
	u64 omci_tx_packets;
	u64 rx_drops;
	u64 tx_drops;
	u64 qdma_resets;
	u64 graph_commits;
	u64 graph_rollbacks;
	u64 reconcile_events;
	u64 dying_gasp_irqs;
	u64 dying_gasp_tx;
	u64 grant_done;
	u64 bwmap_errors;
	u64 fifo_errors;
	u64 gem_interleave_errors;
	u64 tx_late;
	u64 alignment_underrun;
	u64 pop_up_irqs;
	u64 fec_stop_events;
	u64 optical_watchdog_resets;
	u64 ber_intervals;
	u64 bip_errors;
	u64 rei_tx;
	u64 fec_corrected_bytes;
	u64 fec_corrected_codewords;
	u64 fec_uncorrectable_codewords;
	u64 fec_total_codewords;
	u64 fec_seconds;
};

struct airoha_xpon_service_priv {
	struct airoha_xpon *xpon;
	u32 endpoint_id;
};

struct airoha_xpon {
	struct device *dev;
	void __iomem *mac;
	void __iomem *phy;
	struct gpio_desc *tx_disable;
	struct regmap *scu;
	struct i2c_client *laser;
	struct reset_control *mac_reset;
	struct reset_control *phy_reset;
	int mac_irq;
	int phy_irq;
	int dying_gasp_irq;
	struct mutex lock;
	spinlock_t stats_lock;
	spinlock_t optical_lock;
	spinlock_t phy_irq_lock;
	struct work_struct datapath_work;
	struct net_device *backend;
	struct net_device *pon_dev;
	struct net_device *omci_dev;
	struct airoha_xpon_qdma *qdma;
	struct airoha_xpon_service_graph __rcu *graph;
	struct airoha_xpon_service_graph *pending_graph;
	struct airoha_xpon_service_graph *rollback_graph;

	enum airoha_xpon_state state;
	u8 onu_id;
	u8 serial[AIROHA_XPON_SERIAL_LEN];
	u8 password[AIROHA_XPON_PASSWORD_LEN];
	bool identity_valid;
	bool calibration_valid;
	u32 bob_crc32c;
	bool pwradc_valid;
	u16 pwradc_offset;
	bool adc_cal_valid;
	u16 adc_low;
	u16 adc_high;
	bool rssi_cal_valid;
	u16 rssi_vref;
	u16 rssi_v;
	bool efuse_temp_valid;
	bool temperature_cal_valid;
	s32 efuse_temp_mc;
	s32 ic_temp_mc;
	s32 bosa_temp_mc;
	s32 env_temp_mc;
	s32 bosa_temp_offset_mc;
	s32 env_temp_offset_mc;
	s32 apd_above_mv_c;
	s32 apd_below_mv_c;
	s32 apd_ref_mv;
	s32 apd_breakpoint_mv[4];
	u16 kt_factor_low;
	u16 kt_factor_high;
	u16 kt_base_iav;
	u16 ddmi_voltage;
	u16 ddmi_bias_current;
	s16 ddmi_temperature;
	u16 ddmi_tx_power;
	u16 ddmi_rx_power;
	u8 ddmi_alarm;
	u8 ddmi_valid;
	bool tx_power_cal_valid;
	u16 tx_power_adc_cal;
	u16 tx_power_cal;
	bool rx_power_cal_valid;
	u16 rx_rssi_cal[3];
	u16 rx_power_cal[3];
	u8 apd_dac;
	u16 apd_period;
	u32 optical_tick;
	u8 optical_consec_faults;
	bool internal_ddmi;
	bool optical_monitor_enabled;
	bool optical_fault;
	u16 omci_gem_port;
	bool omci_gem_valid;
	u8 aes_key[16];
	u8 aes_key_index;
	bool aes_key_valid;
	bool aes_key_active;
	bool aes_switch_scheduled;
	u32 aes_switch_counter;
	u32 eqd_reference;
	u32 eqd_byte_delay;
	u8 eqd_bit_delay;
	bool eqd_valid;
	bool laser_initialized;
	bool blocks_enabled;
	bool active;
	bool phy_irq_enabled;
	bool qdma_fault;
	bool service_fenced;
	bool reconcile_required;
	bool reset_reconcile_pending;
	bool dying_gasp_irq_enabled;
	bool dying_gasp_pending;
	bool phy_ready;
	bool rogue_latched;
	u32 phy_irq_status;
	bool los_known;
	bool los_asserted;
	bool lof_asserted;
	u64 activation_epoch;
	u8 to1_expiries;
	u8 last_ploam[12];
	u64 last_ploam_epoch;
	unsigned long last_ploam_jiffies;
	u8 last_ploam_duplicates;
	bool last_ploam_valid;
	bool last_ploam_response_sent;
	u32 ber_interval_ms;
	u8 rei_sequence;
	u32 fec_last[5];
	bool fec_last_valid;
	struct delayed_work los_work;
	struct delayed_work optical_work;
	struct delayed_work ber_work;
	struct delayed_work to1_work;
	struct delayed_work to2_work;
	struct airoha_xpon_stats stats;

	struct airoha_xpon_tcont tcont[XPON_MAX_TCONTS];
	struct airoha_xpon_gem *gem;
};

static DEFINE_MUTEX(xpon_global_lock);
static struct airoha_xpon *xpon_global;
static struct genl_family airoha_xpon_genl_family;

static void xpon_emit_event(struct airoha_xpon *xpon,
			    enum airoha_xpon_event event, u8 old_state,
			    u8 new_state);
static void xpon_emit_los_event(struct airoha_xpon *xpon,
				enum airoha_xpon_event event, bool asserted);
static void xpon_set_ben(struct airoha_xpon *xpon, bool enabled);
static void xpon_set_state(struct airoha_xpon *xpon,
			   enum airoha_xpon_state state);
static void xpon_update_carrier_locked(struct airoha_xpon *xpon);
static int xpon_graph_reset_locked(struct airoha_xpon *xpon);
static void xpon_preserve_graph_for_reconcile_locked(struct airoha_xpon *xpon);
static int xpon_quiesce_data_locked(struct airoha_xpon *xpon);
static int xpon_restart_activation(struct airoha_xpon *xpon);
static int xpon_typeb_reset_and_restore(struct airoha_xpon *xpon);
static int xpon_start_locked(struct airoha_xpon *xpon);
static int xpon_stop_locked(struct airoha_xpon *xpon);
static int xpon_en7571_prepare(struct airoha_xpon *xpon);
static void xpon_phy_counters_start(struct airoha_xpon *xpon);
static void xpon_phy_sample_fec(struct airoha_xpon *xpon);
static int xpon_inhibit_upstream_locked(struct airoha_xpon *xpon,
					 bool disable_serial);
static void xpon_clear_onu_id(struct airoha_xpon *xpon);
static void xpon_set_serial_message(struct airoha_xpon *xpon, bool enabled);
static bool xpon_graph_ready_locked(struct airoha_xpon *xpon,
	const struct airoha_xpon_service_graph *graph);

static u32 xpon_crc32c(const u8 *data, size_t length)
{
	u32 crc = U32_MAX;
	unsigned int bit;

	while (length--) {
		crc ^= *data++;
		for (bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^
				(0x82f63b78U & (0U - (crc & 1U)));
	}
	return ~crc;
}

static int xpon_bosa_read(struct airoha_xpon *xpon, u16 reg, void *data,
			  size_t len)
{
	u8 address[] = { reg >> 8, reg & 0xff };
	struct i2c_msg messages[2];

	if (!xpon->laser)
		return -ENODEV;
	messages[0].addr = xpon->laser->addr;
	messages[0].flags = 0;
	messages[0].len = sizeof(address);
	messages[0].buf = address;
	messages[1].addr = xpon->laser->addr;
	messages[1].flags = I2C_M_RD;
	messages[1].len = len;
	messages[1].buf = data;

	return i2c_transfer(xpon->laser->adapter, messages, ARRAY_SIZE(messages)) ==
		ARRAY_SIZE(messages) ? 0 : -EIO;
}

static int xpon_bosa_write(struct airoha_xpon *xpon, u16 reg,
			   const void *data, size_t len)
{
	u8 buffer[2 + 4];
	struct i2c_msg message;

	if (!xpon->laser)
		return -ENODEV;
	if (len > sizeof(buffer) - 2)
		return -EINVAL;

	buffer[0] = reg >> 8;
	buffer[1] = reg & 0xff;
	memcpy(buffer + 2, data, len);
	message.addr = xpon->laser->addr;
	message.flags = 0;
	message.len = 2 + len;
	message.buf = buffer;

	return i2c_transfer(xpon->laser->adapter, &message, 1) == 1 ? 0 : -EIO;
}

static int xpon_bosa_update8(struct airoha_xpon *xpon, u16 reg, u8 mask,
			     u8 value)
{
	u8 reg_value;
	int ret;

	ret = xpon_bosa_read(xpon, reg, &reg_value, sizeof(reg_value));
	if (ret)
		return ret;
	reg_value = (reg_value & ~mask) | (value & mask);
	return xpon_bosa_write(xpon, reg, &reg_value, sizeof(reg_value));
}

static int xpon_bosa_update_window_byte(struct airoha_xpon *xpon, u16 reg,
					u8 index, u8 mask, u8 value)
{
	u8 data[4];
	int ret;

	if (index >= ARRAY_SIZE(data))
		return -EINVAL;
	ret = xpon_bosa_read(xpon, reg, data, sizeof(data));
	if (ret)
		return ret;
	data[index] = (data[index] & ~mask) | (value & mask);
	return xpon_bosa_write(xpon, reg, data, sizeof(data));
}

static int xpon_bosa_write_window(struct airoha_xpon *xpon, u16 reg,
				  const u8 data[4])
{
	return xpon_bosa_write(xpon, reg, data, 4);
}

static int xpon_validate_en7571(struct airoha_xpon *xpon)
{
	u8 hw_id;
	int ret;

	ret = xpon_bosa_read(xpon, EN7571_I2C_HW_ID, &hw_id, sizeof(hw_id));
	if (ret)
		return ret;
	/*
	 * Stock proves 0x015c byte 1 as burst/reset control, not a silicon
	 * revision encoding.  Do not infer a revision from byte 0.
	 */
	if (hw_id != EN7571_HW_ID)
		return dev_err_probe(xpon->dev, -ENODEV,
				     "unsupported BOSA id=%#x\n", hw_id);

	return 0;
}

static int xpon_en7571_hw_reset(struct airoha_xpon *xpon)
{
	int ret;

	ret = xpon_bosa_update_window_byte(xpon, EN7571_BURST_CTRL,
					   EN7571_BURST_CTRL_BYTE, BIT(0), 0);
	if (ret)
		return ret;
	return xpon_bosa_update_window_byte(xpon, EN7571_BURST_CTRL,
					    EN7571_BURST_CTRL_BYTE,
					    BIT(0), BIT(0));
}

static int xpon_en7571_enable_core(struct airoha_xpon *xpon)
{
	/* en7571_7571_enable() sets byte 0 bit 0 immediately after the two
	 * EN7571 resets.  This is distinct from DCL_start(), which controls
	 * byte 1 bit 0 of the same four-byte window later in initialisation. */
	return xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 0,
					    BIT(0), BIT(0));
}

static void xpon_en7571_sample_settle(void)
{
	unsigned int index;

	/* The stock ARM binary emits twenty const_udelay(0x066665b0) calls.
	 * Comparing it with the 1-us and 1000-us constants in Mode_Config_7523()
	 * proves that this is 1000 us, giving a roughly 20-ms conversion window.
	 * Preserve the twenty sampling intervals without busy-waiting. */
	for (index = 0; index < EN7571_SAMPLE_SETTLE_ITERATIONS; index++)
		usleep_range(EN7571_SAMPLE_SETTLE_US,
			     EN7571_SAMPLE_SETTLE_US + 500);
}

static int xpon_en7571_calibrate_pwradc(struct airoha_xpon *xpon)
{
	u8 data[4];
	int ret;

	/* Calibrate the power-ADC while burst enable remains inhibited.  This is
	 * an EN7571 self-calibration transaction, not a laser test pattern. */
	ret = xpon_bosa_read(xpon, EN7571_PWRADC_CTRL, data, sizeof(data));
	if (ret)
		return ret;
	data[3] = (data[3] & ~BIT(4)) | BIT(4);
	ret = xpon_bosa_write_window(xpon, EN7571_PWRADC_CTRL, data);
	if (ret)
		return ret;

	ret = xpon_bosa_read(xpon, EN7571_PWRADC_VALUE, data, sizeof(data));
	if (ret)
		return ret;
	data[3] = (data[3] & ~GENMASK(2, 0)) | GENMASK(2, 0);
	ret = xpon_bosa_write_window(xpon, EN7571_PWRADC_VALUE, data);
	if (ret)
		return ret;
	data[3] = (data[3] & ~BIT(7)) | BIT(7);
	ret = xpon_bosa_write_window(xpon, EN7571_PWRADC_VALUE, data);
	if (ret)
		return ret;
	xpon_en7571_sample_settle();

	ret = xpon_bosa_read(xpon, EN7571_PWRADC_VALUE, data, sizeof(data));
	if (ret)
		return ret;
	xpon->pwradc_valid = !!(data[2] & BIT(4));
	if (xpon->pwradc_valid)
		xpon->pwradc_offset = (((u16)data[2] & 0x0f) << 12) |
				      ((u16)data[1] << 4) | (data[0] >> 4);

	data[3] &= ~GENMASK(2, 0);
	ret = xpon_bosa_write_window(xpon, EN7571_PWRADC_VALUE, data);
	if (ret)
		return ret;
	ret = xpon_bosa_read(xpon, EN7571_PWRADC_CTRL, data, sizeof(data));
	if (ret)
		return ret;
	data[3] &= ~BIT(4);
	return xpon_bosa_write_window(xpon, EN7571_PWRADC_CTRL, data);
}

static int xpon_en7571_enable_pwradc(struct airoha_xpon *xpon)
{
	int ret;

	ret = xpon_bosa_update8(xpon, 0x0000, 0x0e, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, EN7571_PWRADC_CTRL, 3,
					   BIT(4), 0);
	if (ret)
		return ret;
	return xpon_bosa_update8(xpon, 0x02b4, GENMASK(1, 0), BIT(0));
}

static int xpon_parse_en7571_bob(struct airoha_xpon *xpon,
				 const struct firmware *firmware)
{
	u32 apd0, apd1, config, value;
	u32 rx_point[3];
	unsigned int index;
	u16 point[4];

	/* Stock stores the DDMI Tx reference as ADC in the low half and optical
	 * power in the high half at 0x40.  Rx points at 0x50/54/58 use the same
	 * low-half sample/high-half power layout.  These values drive optional
	 * DDMI only: stock skips absent/degenerate points instead of refusing PON
	 * activation, so preserve that distinction and leave the corresponding
	 * validity flag clear. */
	xpon->tx_power_cal_valid = false;
	xpon->tx_power_adc_cal = 0;
	xpon->tx_power_cal = 0;
	value = get_unaligned_le32(firmware->data + 0x40);
	if (value != U32_MAX && (value & 0xffff) && (value >> 16)) {
		xpon->tx_power_adc_cal = value & 0xffff;
		xpon->tx_power_cal = value >> 16;
		xpon->tx_power_cal_valid = true;
	}

	/* Exact stock behaviour: selector one requests the unsupported quadratic
	 * fit; every other nibble, including the erased-field marker 0xf, selects
	 * the piecewise-linear path. */
	config = get_unaligned_le32(firmware->data + 0x5c);
	if ((config & 0x0f) == 1)
		return -EOPNOTSUPP;

	xpon->rx_power_cal_valid = true;
	for (index = 0; index < ARRAY_SIZE(rx_point); index++) {
		rx_point[index] = get_unaligned_le32(firmware->data + 0x50 +
						      index * sizeof(u32));
		if (rx_point[index] == U32_MAX ||
		    !(rx_point[index] & 0xffff) || !(rx_point[index] >> 16)) {
			xpon->rx_power_cal_valid = false;
			break;
		}
		xpon->rx_rssi_cal[index] = rx_point[index] & 0xffff;
		xpon->rx_power_cal[index] = rx_point[index] >> 16;
	}
	if (xpon->rx_power_cal_valid &&
	    (!(xpon->rx_rssi_cal[2] < xpon->rx_rssi_cal[1] &&
	       xpon->rx_rssi_cal[1] < xpon->rx_rssi_cal[0]) ||
	     !(xpon->rx_power_cal[2] < xpon->rx_power_cal[1] &&
	       xpon->rx_power_cal[1] < xpon->rx_power_cal[0])))
		xpon->rx_power_cal_valid = false;

	xpon->apd_above_mv_c = EN7571_APD_DEFAULT_ABOVE_MV_C;
	xpon->apd_below_mv_c = EN7571_APD_DEFAULT_BELOW_MV_C;
	xpon->apd_ref_mv = EN7571_APD_DEFAULT_REF_MV;
	xpon->apd_breakpoint_mv[0] = 30000;
	xpon->apd_breakpoint_mv[1] = 36000;
	xpon->apd_breakpoint_mv[2] = 42000;
	xpon->apd_breakpoint_mv[3] = 45600;
	xpon->apd_period = EN7571_APD_DEFAULT_PERIOD;

	value = get_unaligned_le32(firmware->data + 0x10);
	if (value != U32_MAX) {
		if (!value || value > INT_MAX / 10)
			return -ERANGE;
		xpon->apd_above_mv_c = value * 10;
	}
	value = get_unaligned_le32(firmware->data + 0x14);
	if (value != U32_MAX) {
		if (!value || value > INT_MAX / 10)
			return -ERANGE;
		xpon->apd_below_mv_c = value * 10;
	}
	value = get_unaligned_le32(firmware->data + 0x18);
	if (value != U32_MAX) {
		if (!value || value > INT_MAX / 10)
			return -ERANGE;
		xpon->apd_ref_mv = value * 10;
	}
	value = get_unaligned_le32(firmware->data + 0x1c);
	if (value != U32_MAX) {
		if (value > U16_MAX)
			return -ERANGE;
		xpon->apd_period = max_t(u16, value,
					 EN7571_APD_MIN_PERIOD);
	}

	apd0 = get_unaligned_le32(firmware->data + 0x30);
	apd1 = get_unaligned_le32(firmware->data + 0x34);
	if (apd0 != U32_MAX || apd1 != U32_MAX) {
		if (apd0 == U32_MAX || apd1 == U32_MAX)
			return -EBADMSG;
		point[0] = apd0 >> 16;
		point[1] = apd0;
		point[2] = apd1 >> 16;
		point[3] = apd1;
		if (!point[0] || point[0] >= point[1] ||
		    point[1] >= point[2] || point[2] >= point[3])
			return -EBADMSG;
		xpon->apd_breakpoint_mv[0] = point[0] * 100;
		xpon->apd_breakpoint_mv[1] = point[1] * 100;
		xpon->apd_breakpoint_mv[2] = point[2] * 100;
		xpon->apd_breakpoint_mv[3] = point[3] * 100;
	}

	config = get_unaligned_le32(firmware->data + 0x2c);
	xpon->internal_ddmi = config != 0;
	if (config == 2)
		return -EOPNOTSUPP;
	if (config != U32_MAX && config > 2)
		return -EBADMSG;

	/* SCL, DOL and ERC use different cur-control loops.  This clean-room
	 * implementation must not silently substitute adaptive KT for them. */
	config = get_unaligned_le32(firmware->data + 0x90);
	if (config == 1 || config == 2)
		return -EOPNOTSUPP;
	if (config != U32_MAX && config != 0)
		return -EBADMSG;
	if (get_unaligned_le32(firmware->data + 0x60) != U32_MAX)
		return -EOPNOTSUPP;
	config = get_unaligned_le32(firmware->data + 0x68);
	if (config == 2 || config == 3)
		return -EOPNOTSUPP;
	if (config != U32_MAX && config != 0 && config != 1)
		return -EBADMSG;

	value = get_unaligned_le32(firmware->data + 0x64);
	if (value == U32_MAX)
		value = 0x00060020;
	xpon->kt_factor_high = value;
	xpon->kt_factor_low = value >> 16;
	if (xpon->kt_factor_high > 0x3ff || xpon->kt_factor_low > 0x3ff)
		return -ERANGE;
	value = get_unaligned_le32(firmware->data);
	xpon->kt_base_iav = value == U32_MAX ? 0 : value >> 16 & 0xfff;

	value = get_unaligned_le32(firmware->data + 0x24);
	if ((value & 0xffff) == 0xffff)
		xpon->bosa_temp_offset_mc = 5000;
	else if ((value & 0xffff) > INT_MAX / 1000)
		return -ERANGE;
	else
		xpon->bosa_temp_offset_mc = (value & 0xffff) * 1000;
	if ((value >> 16) == 0xffff)
		xpon->env_temp_offset_mc = 10000;
	else
		xpon->env_temp_offset_mc = (value >> 16) * 100;

	return 0;
}

static int xpon_en7571_svadc_get(struct airoha_xpon *xpon, u16 *sample)
{
	u8 trigger, data[2];
	int ret;

	ret = xpon_bosa_read(xpon, EN7571_SVADC_TRIGGER, &trigger, 1);
	if (ret)
		return ret;
	trigger |= BIT(4);
	ret = xpon_bosa_write(xpon, EN7571_SVADC_TRIGGER, &trigger, 1);
	if (ret)
		return ret;
	ret = xpon_bosa_read(xpon, EN7571_SVADC_VALUE, data, sizeof(data));
	if (ret)
		return ret;
	*sample = get_unaligned_le16(data);
	return 0;
}

static int xpon_en7571_adc_calibration(struct airoha_xpon *xpon)
{
	u32 sum = 0;
	u16 sample;
	u8 saved, value;
	int index, restore_ret, ret;

	ret = xpon_bosa_read(xpon, EN7571_ADC_MUX, &saved, 1);
	if (ret)
		return ret;
	value = (saved & 0xe1) | 6;
	ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &value, 1);
	if (ret)
		return ret;
	for (index = 0; index < 8; index++) {
		ret = xpon_en7571_svadc_get(xpon, &sample);
		if (ret)
			goto restore_mux;
		sum += sample;
	}
	xpon->adc_high = ((sum >> 2) + 1) >> 1;
restore_mux:
	restore_ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &saved, 1);
	if (!ret)
		ret = restore_ret;
	if (ret)
		return ret;

	ret = xpon_bosa_read(xpon, EN7571_ADC_BG_CTRL, &saved, 1);
	if (ret)
		return ret;
	value = saved | 0x4c;
	ret = xpon_bosa_write(xpon, EN7571_ADC_BG_CTRL, &value, 1);
	if (ret)
		return ret;
	sum = 0;
	for (index = 0; index < 8; index++) {
		ret = xpon_en7571_svadc_get(xpon, &sample);
		if (ret)
			goto restore_bg;
		sum += sample;
	}
	xpon->adc_low = ((sum >> 2) + 1) >> 1;
restore_bg:
	restore_ret = xpon_bosa_write(xpon, EN7571_ADC_BG_CTRL, &saved, 1);
	if (!ret)
		ret = restore_ret;
	if (ret)
		return ret;
	if (xpon->adc_high <= xpon->adc_low)
		return -ERANGE;
	xpon->adc_cal_valid = true;
	return 0;
}

static int xpon_en7571_adc_to_uv(const struct airoha_xpon *xpon, u16 adc,
				 s32 *voltage_uv)
{
	s64 voltage;

	if (!xpon->adc_cal_valid || xpon->adc_high <= xpon->adc_low)
		return -ENODATA;
	voltage = EN7571_ADC_LOW_UV +
		div_s64((s64)((s32)adc - xpon->adc_low) *
			  EN7571_ADC_SPAN_UV,
			xpon->adc_high - xpon->adc_low);
	if (voltage < INT_MIN || voltage > INT_MAX)
		return -ERANGE;
	*voltage_uv = voltage;
	return 0;
}

static int xpon_en7571_rssi_calibration(struct airoha_xpon *xpon)
{
	u8 rssi[2], saved_mux, mux;
	int restore_ret, ret;

	ret = xpon_bosa_read(xpon, EN7571_RSSI_GAIN, rssi, sizeof(rssi));
	if (ret)
		return ret;
	rssi[1] |= BIT(4);
	ret = xpon_bosa_write(xpon, EN7571_RSSI_GAIN, rssi, sizeof(rssi));
	if (ret)
		return ret;
	rssi[1] |= BIT(6);
	ret = xpon_bosa_write(xpon, EN7571_RSSI_GAIN, rssi, sizeof(rssi));
	if (ret)
		goto clear_rssi;
	ret = xpon_bosa_read(xpon, EN7571_ADC_MUX, &saved_mux, 1);
	if (ret)
		goto clear_rssi;
	mux = (saved_mux & 0xe1) | 2;
	ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &mux, 1);
	if (ret)
		goto clear_rssi;
	ret = xpon_en7571_svadc_get(xpon, &xpon->rssi_vref);
	if (ret)
		goto restore_mux;
	ret = xpon_bosa_read(xpon, EN7571_RSSI_GAIN, rssi, sizeof(rssi));
	if (ret)
		goto restore_mux;
	rssi[1] &= ~BIT(6);
	ret = xpon_bosa_write(xpon, EN7571_RSSI_GAIN, rssi, sizeof(rssi));
	if (ret)
		goto restore_mux;
	ret = xpon_en7571_svadc_get(xpon, &xpon->rssi_v);
restore_mux:
	restore_ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &saved_mux, 1);
	if (!ret)
		ret = restore_ret;
clear_rssi:
	restore_ret = xpon_bosa_read(xpon, EN7571_RSSI_GAIN, rssi,
				     sizeof(rssi));
	if (!restore_ret) {
		rssi[1] &= ~(BIT(6) | BIT(4));
		restore_ret = xpon_bosa_write(xpon, EN7571_RSSI_GAIN, rssi,
					       sizeof(rssi));
	}
	if (!ret)
		ret = restore_ret;
	if (ret)
		return ret;
	if (xpon->rssi_vref >= xpon->rssi_v)
		return -ERANGE;
	xpon->rssi_cal_valid = true;
	return 0;
}

static int xpon_en7571_efuse_temperature(struct airoha_xpon *xpon)
{
	u8 data[4];
	u8 raw;
	int ret;

	ret = xpon_bosa_read(xpon, EN7571_EFUSE_TEMP, data, sizeof(data));
	if (ret)
		return ret;
	data[2] |= BIT(0);
	ret = xpon_bosa_write_window(xpon, EN7571_EFUSE_TEMP, data);
	if (ret)
		return ret;
	/* en7571_eFuse_temperature_get() waits 50 one-millisecond conversion
	 * intervals before consuming the signed temperature trim. */
	msleep(EN7571_EFUSE_SETTLE_MS);
	ret = xpon_bosa_read(xpon, EN7571_EFUSE_TEMP, data, sizeof(data));
	if (ret)
		return ret;
	raw = data[0];
	if (raw < 0x7f)
		xpon->efuse_temp_mc = raw * 300;
	else
		xpon->efuse_temp_mc = -((s32)0x100 - raw) * 300;
	xpon->efuse_temp_valid = true;
	return 0;
}

static int xpon_en7571_temperature_get(struct airoha_xpon *xpon)
{
	u8 saved, mux;
	u16 adc;
	s32 voltage_uv;
	s64 temperature;
	int restore_ret, ret;

	if (!xpon->efuse_temp_valid)
		return -ENODATA;
	ret = xpon_bosa_read(xpon, EN7571_ADC_MUX, &saved, 1);
	if (ret)
		return ret;
	mux = (saved & 0xe1) | 8;
	ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &mux, 1);
	if (ret)
		return ret;
	ret = xpon_en7571_svadc_get(xpon, &adc);
	restore_ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &saved, 1);
	if (!ret)
		ret = restore_ret;
	if (ret)
		return ret;
	ret = xpon_en7571_adc_to_uv(xpon, adc, &voltage_uv);
	if (ret)
		return ret;
	temperature = 495800 - div_s64((s64)voltage_uv * 327500, 1000000) -
		      xpon->efuse_temp_mc - 3440;
	if (temperature < INT_MIN || temperature > INT_MAX)
		return -ERANGE;
	xpon->ic_temp_mc = temperature;
	xpon->bosa_temp_mc = xpon->ic_temp_mc - xpon->bosa_temp_offset_mc;
	xpon->env_temp_mc = xpon->ic_temp_mc - xpon->env_temp_offset_mc;
	temperature = div_s64((s64)xpon->ic_temp_mc * 256, 1000);
	xpon->ddmi_temperature = (s16)clamp_t(s64, temperature,
						 -32768, 32767);
	xpon->ddmi_valid |= AIROHA_XPON_DDMI_TEMPERATURE_VALID;
	return 0;
}

static int xpon_en7571_apd_initialization(struct airoha_xpon *xpon)
{
	u8 data[4];
	int ret;

	ret = xpon_bosa_read(xpon, EN7571_APD_CTRL, data, sizeof(data));
	if (ret)
		return ret;
	data[2] |= BIT(5);
	ret = xpon_bosa_write_window(xpon, EN7571_APD_CTRL, data);
	if (ret)
		return ret;
	ret = xpon_bosa_read(xpon, EN7571_APD_CTRL, data, sizeof(data));
	if (ret)
		return ret;
	data[1] |= BIT(0);
	return xpon_bosa_write_window(xpon, EN7571_APD_CTRL, data);
}

static int xpon_en7571_apd_control(struct airoha_xpon *xpon)
{
	s32 span;
	s64 adjustment, code, target_mv;

	if (xpon->bosa_temp_mc <= 25000) {
		adjustment = div_s64((s64)(25000 - xpon->bosa_temp_mc) *
					 xpon->apd_below_mv_c, 1000);
		target_mv = xpon->apd_ref_mv - adjustment;
	} else {
		adjustment = div_s64((s64)(xpon->bosa_temp_mc - 25000) *
					 xpon->apd_above_mv_c, 1000);
		target_mv = xpon->apd_ref_mv + adjustment;
	}
	if (target_mv < xpon->apd_breakpoint_mv[0])
		return -ERANGE;
	if (target_mv < xpon->apd_breakpoint_mv[1]) {
		span = xpon->apd_breakpoint_mv[1] -
		       xpon->apd_breakpoint_mv[0];
		code = div_s64((s64)(target_mv - xpon->apd_breakpoint_mv[0]) *
				 64, span);
	} else if (target_mv < xpon->apd_breakpoint_mv[2]) {
		span = xpon->apd_breakpoint_mv[2] -
		       xpon->apd_breakpoint_mv[1];
		code = 64 + div_s64((s64)(target_mv -
				 xpon->apd_breakpoint_mv[1]) * 64, span);
	} else {
		span = xpon->apd_breakpoint_mv[3] -
		       xpon->apd_breakpoint_mv[2];
		if (target_mv < xpon->apd_breakpoint_mv[3])
			code = 128 + div_s64((s64)(target_mv -
				       xpon->apd_breakpoint_mv[2]) * 64, span);
		else
			code = 192 + div_s64((s64)(target_mv -
				       xpon->apd_breakpoint_mv[3]) * 64, span);
	}
	if (code < 0 || code > U8_MAX)
		return -ERANGE;
	xpon->apd_dac = (u8)code;
	return xpon_bosa_write(xpon, EN7571_APD_CTRL, &xpon->apd_dac, 1);
}

static int xpon_en7571_txsd_level_set(struct airoha_xpon *xpon,
				       const struct firmware *firmware)
{
	u32 bob = get_unaligned_le32(firmware->data + 0x04);
	u8 saved_mode, mode, txsd;
	u8 word_data[2];
	u16 word;
	s32 first, second, reference, value;
	int restore_ret, ret;

	if (!xpon->pwradc_valid || bob == U32_MAX)
		return -ENODATA;
	ret = xpon_bosa_read(xpon, 0x0000, &saved_mode, 1);
	if (ret)
		return ret;
	mode = (saved_mode & 0xf1) | 8;
	ret = xpon_bosa_write(xpon, 0x0000, &mode, 1);
	if (ret)
		return ret;
	ret = xpon_bosa_read(xpon, EN7571_TXSD_CTRL, &txsd, 1);
	if (ret)
		goto restore_mode;
	txsd |= BIT(7);
	ret = xpon_bosa_write(xpon, EN7571_TXSD_CTRL, &txsd, 1);
	if (ret)
		goto restore_mode;
	ret = xpon_bosa_read(xpon, EN7571_TXSD_SAMPLE, word_data, 2);
	if (ret)
		goto restore_mode;
	first = (get_unaligned_le16(word_data) & 0x3ff) -
		(xpon->pwradc_offset >> 6);

	mode = (saved_mode & 0xf1) | 2;
	ret = xpon_bosa_write(xpon, 0x0000, &mode, 1);
	if (ret)
		goto restore_mode;
	ret = xpon_bosa_read(xpon, EN7571_TXSD_LEVEL, word_data, 2);
	if (ret)
		goto restore_mode;
	word = (get_unaligned_le16(word_data) >> 8 & 0xfe) << 8;
	put_unaligned_le16(word, word_data);
	ret = xpon_bosa_write(xpon, EN7571_TXSD_LEVEL, word_data, 2);
	if (ret)
		goto restore_mode;
	ret = xpon_bosa_read(xpon, EN7571_TXSD_CTRL, &txsd, 1);
	if (ret)
		goto restore_mode;
	txsd |= BIT(7);
	ret = xpon_bosa_write(xpon, EN7571_TXSD_CTRL, &txsd, 1);
	if (ret)
		goto restore_mode;
	ret = xpon_bosa_read(xpon, EN7571_TXSD_SAMPLE, word_data, 2);
	if (ret)
		goto restore_mode;
	second = (get_unaligned_le16(word_data) & 0x3ff) -
		 (xpon->pwradc_offset >> 6);
	reference = ((bob & 0x0fff0000) >> 18) -
		    (xpon->pwradc_offset >> 6);
	value = div_s64((s64)reference * 7 + (s64)(first - second) * 70 +
			 270, 45);
	if (value < 0 || value > 0x1ff) {
		ret = -ERANGE;
		goto restore_mode;
	}
	put_unaligned_le16(value & 0x1ff, word_data);
	ret = xpon_bosa_write(xpon, EN7571_TXSD_LEVEL, word_data, 2);
restore_mode:
	restore_ret = xpon_bosa_write(xpon, 0x0000, &saved_mode, 1);
	if (!ret)
		ret = restore_ret;
	return ret;
}

static int xpon_en7571_restore_tgen(struct airoha_xpon *xpon,
				    const struct firmware *firmware)
{
	u32 saved = get_unaligned_le32(firmware->data + 0x0c);
	u8 timing[4];
	u32 value;
	int ret;

	/* en7571_TGEN measures T0C/T1C by deliberately enabling a test pattern
	 * and burst output, then replaces the measured values with flash offset
	 * 0x0c when it exists.  Running that destructive calibration during a
	 * fail-closed OpenWrt boot would create an uncontrolled optical burst.
	 * The per-device BOB already contains the two values selected by stock:
	 * bits 16..23 become register byte 2 (T0C), bits 24..31 byte 1 (T1C).
	 * Restore the exact final GPON register state without the test-pattern
	 * transient; retain the stock three-stage latch/commit tail and reject an
	 * absent or malformed per-device value.  BEN remains closed throughout. */
	if (saved == U32_MAX || ((saved >> 16) & 0x80) ||
	    ((saved >> 24) & 0x80))
		return -EBADMSG;
	ret = xpon_bosa_read(xpon, EN7571_TGEN_TIMING, timing,
			     sizeof(timing));
	if (ret)
		return ret;
	timing[0] = 0xaa;
	timing[1] = saved >> 24;
	timing[2] = saved >> 16;
	timing[3] &= ~BIT(5);
	ret = xpon_bosa_write_window(xpon, EN7571_TGEN_TIMING, timing);
	if (ret)
		return ret;
	msleep(10);

	ret = xpon_bosa_read(xpon, EN7571_TGEN_TIMING, timing,
			     sizeof(timing));
	if (ret)
		return ret;
	timing[3] |= BIT(5);
	ret = xpon_bosa_write_window(xpon, EN7571_TGEN_TIMING, timing);
	if (ret)
		return ret;
	msleep(10);

	ret = xpon_bosa_read(xpon, EN7571_TGEN_TIMING, timing,
			     sizeof(timing));
	if (ret)
		return ret;
	timing[3] &= ~BIT(5);
	ret = xpon_bosa_write_window(xpon, EN7571_TGEN_TIMING, timing);
	if (ret)
		return ret;
	msleep(10);

	ret = xpon_bosa_read(xpon, EN7571_TGEN_TIMING, timing,
			     sizeof(timing));
	if (ret)
		return ret;
	timing[3] |= BIT(3);
	ret = xpon_bosa_write_window(xpon, EN7571_TGEN_TIMING, timing);
	if (ret)
		return ret;

	/* en7571_CDR(1): release the CDR disable gate after timing commits. */
	value = readl(xpon->phy + XPON_PHY_CDR_ENABLE);
	writel(value & ~XPON_PHY_CDR_DISABLE_BIT,
	       xpon->phy + XPON_PHY_CDR_ENABLE);
	return 0;
}

static int xpon_en7571_supply_voltage(struct airoha_xpon *xpon)
{
	u8 rssi, saved_mux, mux;
	u16 adc;
	s32 voltage_uv;
	s64 ddmi;
	int restore_ret, ret;

	ret = xpon_bosa_read(xpon, EN7571_RSSI_GAIN, &rssi, 1);
	if (ret)
		return ret;
	rssi |= BIT(4);
	ret = xpon_bosa_write(xpon, EN7571_RSSI_GAIN, &rssi, 1);
	if (ret)
		return ret;
	ret = xpon_bosa_read(xpon, EN7571_ADC_MUX, &saved_mux, 1);
	if (ret)
		goto clear_voltage;
	mux = saved_mux & 0xe1;
	ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &mux, 1);
	if (ret)
		goto clear_voltage;
	ret = xpon_en7571_svadc_get(xpon, &adc);
	restore_ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &saved_mux, 1);
	if (!ret)
		ret = restore_ret;
clear_voltage:
	restore_ret = xpon_bosa_read(xpon, EN7571_RSSI_GAIN, &rssi, 1);
	if (!restore_ret) {
		rssi &= ~BIT(4);
		restore_ret = xpon_bosa_write(xpon, EN7571_RSSI_GAIN, &rssi, 1);
	}
	if (!ret)
		ret = restore_ret;
	if (ret)
		return ret;
	ret = xpon_en7571_adc_to_uv(xpon, adc, &voltage_uv);
	if (ret)
		return ret;
	/* SFF-8472 supply voltage is represented in 100-uV units. */
	ddmi = div_s64((s64)voltage_uv * 2, 100);
	if (ddmi < 0 || ddmi > U16_MAX)
		return -ERANGE;
	xpon->ddmi_voltage = ddmi;
	xpon->ddmi_valid |= AIROHA_XPON_DDMI_VOLTAGE_VALID;
	return 0;
}

static int xpon_en7571_read_stable_12bit(struct airoha_xpon *xpon, u16 reg,
					  u16 *value)
{
	u8 first[4], sample[4];
	int ret;

	ret = xpon_bosa_read(xpon, reg, first, sizeof(first));
	if (ret)
		return ret;
	ret = xpon_bosa_read(xpon, reg, sample, sizeof(sample));
	if (ret)
		return ret;
	if (first[1] != sample[1]) {
		ret = xpon_bosa_read(xpon, reg, sample, sizeof(sample));
		if (ret)
			return ret;
	}
	*value = get_unaligned_le32(sample) & 0xfff;
	return 0;
}

static int xpon_en7571_bias_current(struct airoha_xpon *xpon)
{
	u16 raw;
	u32 cur;
	int ret;

	ret = xpon_en7571_read_stable_12bit(xpon, 0x013c, &raw);
	if (ret)
		return ret;
	/* Exact stock scale: raw * 0.02442 * 500 / 2. */
	cur = (u32)raw * 6105 / 1000;
	if (cur > U16_MAX)
		return -ERANGE;
	xpon->ddmi_bias_current = cur;
	xpon->ddmi_valid |= AIROHA_XPON_DDMI_BIAS_VALID;
	return 0;
}

static int xpon_en7571_tune_kt(struct airoha_xpon *xpon, u16 factor)
{
	u8 data[3];
	int ret;

	if (factor > 0x3ff)
		return -ERANGE;
	ret = xpon_bosa_read(xpon, EN7571_KT_CTRL, data, sizeof(data));
	if (ret)
		return ret;
	data[0] |= BIT(0);
	data[1] = factor;
	data[2] = (data[2] & 0xfc) | (factor >> 8);
	return xpon_bosa_write(xpon, EN7571_KT_CTRL, data, sizeof(data));
}

static int xpon_en7571_adaptive_kt(struct airoha_xpon *xpon)
{
	u16 actual, factor;
	int ret;

	ret = xpon_en7571_read_stable_12bit(xpon, EN7571_IAV_MONITOR,
					   &actual);
	if (ret)
		return ret;
	if (!xpon->kt_base_iav)
		return -ENODATA;
	factor = actual < xpon->kt_base_iav ? xpon->kt_factor_low :
		 xpon->kt_factor_high;
	return xpon_en7571_tune_kt(xpon, factor);
}

static int xpon_en7571_pwradc_get(struct airoha_xpon *xpon, u16 *sample)
{
	u8 data[4];
	u32 raw;
	int cleanup_ret, ret;
	bool started = false;

	if (!sample)
		return -EINVAL;
	if (!xpon->pwradc_valid)
		return -ENODATA;
	/* Pattern mode is never enabled by this driver.  The remaining stock
	 * predicate is the PON link bit, represented by O5 in the clean-room
	 * state machine.  Outside O5 stock returns the calibrated offset without
	 * starting a conversion. */
	if (xpon->state != AIROHA_XPON_O5) {
		*sample = xpon->pwradc_offset;
		return 0;
	}

	ret = xpon_bosa_read(xpon, EN7571_PWRADC_VALUE, data, sizeof(data));
	if (ret)
		return ret;
	data[3] |= GENMASK(2, 0);
	ret = xpon_bosa_write_window(xpon, EN7571_PWRADC_VALUE, data);
	if (ret)
		return ret;
	started = true;
	ret = xpon_bosa_read(xpon, EN7571_PWRADC_VALUE, data, sizeof(data));
	if (ret)
		goto out_cleanup;
	data[3] |= BIT(7);
	ret = xpon_bosa_write_window(xpon, EN7571_PWRADC_VALUE, data);
	if (ret)
		goto out_cleanup;
	xpon_en7571_sample_settle();
	ret = xpon_bosa_read(xpon, EN7571_PWRADC_VALUE, data, sizeof(data));
	if (ret)
		goto out_cleanup;
	if (!(data[2] & BIT(4))) {
		ret = -ETIMEDOUT;
		goto out_cleanup;
	}
	ret = xpon_bosa_read(xpon, EN7571_PWRADC_VALUE, data, sizeof(data));
	if (ret)
		goto out_cleanup;
	raw = (((u32)data[2] & 0x0f) << 16) |
	      ((u32)data[1] << 8) | data[0];
	raw >>= 4;
	if (raw > U16_MAX) {
		ret = -ERANGE;
		goto out_cleanup;
	}
	*sample = max_t(u16, raw, xpon->pwradc_offset);

out_cleanup:
	if (!started)
		return ret;
	cleanup_ret = xpon_bosa_read(xpon, EN7571_PWRADC_VALUE, data,
				     sizeof(data));
	if (!cleanup_ret) {
		data[3] &= ~GENMASK(2, 0);
		cleanup_ret = xpon_bosa_write_window(xpon,
			EN7571_PWRADC_VALUE, data);
	}
	if (!ret)
		ret = cleanup_ret;
	return ret;
}

static int xpon_en7571_rssi_get(struct airoha_xpon *xpon, u32 *cur)
{
	static const u16 gain_factor[] = { 1, 4, 16, 64, 128, 256 };
	u8 saved_mux, mux, rssi[4], sample_data[4];
	u32 sample = 0;
	int gain, selected_gain = 0, ret, restore_ret;
	bool sample_ready = false;

	if (!cur)
		return -EINVAL;
	if (!xpon->rssi_cal_valid)
		return -ENODATA;
	ret = xpon_bosa_read(xpon, EN7571_ADC_MUX, &saved_mux, 1);
	if (ret)
		return ret;
	mux = (saved_mux & 0xe1) | 2;
	ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &mux, 1);
	if (ret)
		return ret;
	ret = xpon_bosa_read(xpon, EN7571_RSSI_SAMPLE, sample_data,
			     sizeof(sample_data));
	if (ret)
		goto restore_mux;
	sample_data[3] |= 0x70;
	ret = xpon_bosa_write_window(xpon, EN7571_RSSI_SAMPLE, sample_data);
	if (ret)
		goto restore_mux;

	for (gain = 5; gain >= 0; gain--) {
		selected_gain = gain;
		ret = xpon_bosa_read(xpon, EN7571_RSSI_GAIN, rssi,
				     sizeof(rssi));
		if (ret)
			goto cleanup_sample;
		rssi[EN7571_RSSI_GAIN_BYTE] =
			(rssi[EN7571_RSSI_GAIN_BYTE] & 0xf8) | gain;
		ret = xpon_bosa_write_window(xpon, EN7571_RSSI_GAIN, rssi);
		if (ret)
			goto cleanup_sample;
		ret = xpon_bosa_read(xpon, EN7571_RSSI_SAMPLE, sample_data,
				     sizeof(sample_data));
		if (ret)
			goto cleanup_sample;
		sample_data[3] |= BIT(7);
		ret = xpon_bosa_write_window(xpon, EN7571_RSSI_SAMPLE,
					     sample_data);
		if (ret)
			goto cleanup_sample;
		xpon_en7571_sample_settle();
		ret = xpon_bosa_read(xpon, EN7571_RSSI_SAMPLE, sample_data,
				     sizeof(sample_data));
		if (ret)
			goto cleanup_sample;
		if (sample_data[2] & BIT(7)) {
			ret = xpon_bosa_read(xpon, EN7571_RSSI_SAMPLE,
					     sample_data, sizeof(sample_data));
			if (ret)
				goto cleanup_sample;
			sample = ((((u32)sample_data[2] & 0x0f) << 16) |
				  ((u32)sample_data[1] << 8) | sample_data[0]) >> 10;
			sample_ready = true;
		}
		if (sample_ready && xpon->rssi_vref >= 0x32 &&
		    sample < xpon->rssi_vref - 0x32)
			break;
	}
	if (!sample_ready) {
		ret = -ETIMEDOUT;
		goto cleanup_sample;
	}
	if (sample > xpon->rssi_vref)
		*cur = 0;
	else
		*cur = (u32)gain_factor[selected_gain] *
			   (xpon->rssi_vref - sample);

cleanup_sample:
	restore_ret = xpon_bosa_read(xpon, EN7571_RSSI_SAMPLE, sample_data,
				     sizeof(sample_data));
	if (!restore_ret) {
		sample_data[3] &= 0x8f;
		restore_ret = xpon_bosa_write_window(xpon, EN7571_RSSI_SAMPLE,
					       sample_data);
	}
	if (!ret)
		ret = restore_ret;
	restore_ret = xpon_bosa_read(xpon, EN7571_RSSI_GAIN, rssi,
				     sizeof(rssi));
	if (!restore_ret) {
		rssi[EN7571_RSSI_GAIN_BYTE] =
			(rssi[EN7571_RSSI_GAIN_BYTE] & 0xf8) | 5;
		restore_ret = xpon_bosa_write_window(xpon, EN7571_RSSI_GAIN,
					       rssi);
	}
	if (!ret)
		ret = restore_ret;
restore_mux:
	restore_ret = xpon_bosa_write(xpon, EN7571_ADC_MUX, &saved_mux, 1);
	if (!ret)
		ret = restore_ret;
	return ret;
}

static int xpon_en7571_tx_power(struct airoha_xpon *xpon)
{
	u16 sample;
	u64 scaled10, value;
	u32 denominator;
	int ret;

	ret = xpon_en7571_pwradc_get(xpon, &sample);
	if (ret)
		return ret;
	if (xpon->tx_power_adc_cal <= xpon->pwradc_offset)
		return -ERANGE;
	denominator = xpon->tx_power_adc_cal - xpon->pwradc_offset;
	/* Preserve the two stock truncation edges: int(P * 10), then /0.1. */
	scaled10 = div_u64((u64)(sample - xpon->pwradc_offset) *
			     xpon->tx_power_cal * 10, denominator);
	value = scaled10 * 10;
	if (value > U16_MAX)
		return -ERANGE;
	xpon->ddmi_tx_power = value;
	xpon->ddmi_valid |= AIROHA_XPON_DDMI_TX_POWER_VALID;
	return 0;
}

static int xpon_en7571_rx_power(struct airoha_xpon *xpon)
{
	u32 sample;
	u64 power;
	u32 x0, x1, x2, p0, p1, p2;
	int ret;

	ret = xpon_en7571_rssi_get(xpon, &sample);
	if (ret)
		return ret;
	x0 = xpon->rx_rssi_cal[0];
	x1 = xpon->rx_rssi_cal[1];
	x2 = xpon->rx_rssi_cal[2];
	p0 = xpon->rx_power_cal[0];
	p1 = xpon->rx_power_cal[1];
	p2 = xpon->rx_power_cal[2];
	if (sample <= x2) {
		/* The lowest segment interpolates the origin to (x2, p2).  The BOB
		 * validator only enforces x2 < x1 < x0, so a degenerate curve with
		 * x2 == 0 would divide by zero here on a dark (sample == 0) reading.
		 * At sample == x2 == 0 the calibration-defined power is exactly p2;
		 * for every valid BOB (x2 > 0) this is byte-identical to the divide. */
		power = x2 ? div_u64((u64)sample * p2, x2) : p2;
	} else if (sample < x1) {
		power = p2 + div_u64((u64)(sample - x2) * (p1 - p2),
					 x1 - x2);
	} else {
		power = p1 + div_u64((u64)(sample - x1) * (p0 - p1),
					 x0 - x1);
	}
	power = div_u64(power, 10);
	if (power > U16_MAX)
		return -ERANGE;
	xpon->ddmi_rx_power = power;
	xpon->ddmi_valid |= AIROHA_XPON_DDMI_RX_POWER_VALID;
	return 0;
}

static void xpon_en7571_update_alarms(struct airoha_xpon *xpon)
{
	u8 alarm = 0;

	if (xpon->ddmi_valid & AIROHA_XPON_DDMI_TX_POWER_VALID) {
		if (xpon->ddmi_tx_power >= EN7571_TX_POWER_HIGH_LIMIT)
			alarm |= EN7571_ALARM_TX_POWER_HIGH;
		if (xpon->ddmi_tx_power < EN7571_TX_POWER_LOW_LIMIT)
			alarm |= EN7571_ALARM_TX_POWER_LOW;
	}
	if (xpon->ddmi_valid & AIROHA_XPON_DDMI_BIAS_VALID) {
		if (xpon->ddmi_bias_current >= EN7571_BIAS_HIGH_LIMIT)
			alarm |= EN7571_ALARM_BIAS_HIGH;
		if (xpon->ddmi_bias_current < EN7571_BIAS_LOW_LIMIT)
			alarm |= EN7571_ALARM_BIAS_LOW;
	}
	if (xpon->ddmi_valid & AIROHA_XPON_DDMI_RX_POWER_VALID) {
		if (xpon->ddmi_rx_power >= EN7571_RX_POWER_HIGH_LIMIT)
			alarm |= EN7571_ALARM_RX_POWER_HIGH;
		if (xpon->ddmi_rx_power < EN7571_RX_POWER_LOW_LIMIT)
			alarm |= EN7571_ALARM_RX_POWER_LOW;
	}
	xpon->ddmi_alarm = alarm;
}

static int xpon_en7571_watchdog(struct airoha_xpon *xpon)
{
	u16 raw;
	u32 current_ma;
	int ret;

	/* GW040-NS stock sys_mode is one and this port never enables its optical
	 * test pattern.  The watchdog is therefore active only while the PON link
	 * is down; it is an average-cur guard, not a temperature watchdog. */
	if (xpon->state == AIROHA_XPON_O5)
		return 0;
	ret = xpon_en7571_read_stable_12bit(xpon, EN7571_IAV_MONITOR, &raw);
	if (ret)
		return ret;
	current_ma = (u32)raw * EN7571_IAV_SCALE_NUM /
		     EN7571_IAV_SCALE_DEN;
	if (current_ma <= EN7571_WATCHDOG_IAV_MA)
		return 0;
	spin_lock(&xpon->stats_lock);
	xpon->stats.optical_watchdog_resets++;
	spin_unlock(&xpon->stats_lock);

	/* Stock calls full en7571_init().  Re-run the same bounded preparation
	 * with BEN closed, then invalidate the incomplete activation and return
	 * to O1.  This is intentionally stronger than silently retaining an O2/O4
	 * MAC state across a BOSA/SerDes reset. */
	xpon_set_ben(xpon, false);
	ret = xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					  BIT(0), 0);
	if (ret)
		return ret;
	ret = xpon_en7571_prepare(xpon);
	if (ret)
		return ret;
	return xpon_restart_activation(xpon);
}

static void xpon_optical_fault_locked(struct airoha_xpon *xpon, int error)
{
	xpon_set_ben(xpon, false);
	if (xpon->laser)
		xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					     BIT(0), 0);
	xpon->optical_monitor_enabled = false;
	xpon->optical_fault = true;
	xpon->ddmi_valid = 0;
	xpon->ddmi_alarm = 0;
	xpon->calibration_valid = false;
	xpon->service_fenced = true;
	xpon->reconcile_required = true;
	xpon->active = false;
	xpon_update_carrier_locked(xpon);
	xpon_set_state(xpon, AIROHA_XPON_FAULT);
	dev_err_ratelimited(xpon->dev,
			    "EN7571 control loop failed: %d; optical path inhibited\n",
			    error);
}

static void xpon_optical_work(struct work_struct *work)
{
	struct airoha_xpon *xpon = container_of(to_delayed_work(work),
						 struct airoha_xpon, optical_work);
	u32 phase;
	int ret = 0;

	/* STOP/reset may synchronously cancel this work while holding the same
	 * mutex.  Never block on it: a contended tick is simply retried one second
	 * later, and a disabled loop exits without rearming itself. */
	if (!mutex_trylock(&xpon->lock)) {
		if (READ_ONCE(xpon->optical_monitor_enabled))
			mod_delayed_work(system_freezable_wq, &xpon->optical_work,
					 XPON_OPTICAL_INTERVAL);
		return;
	}
	if (!xpon->optical_monitor_enabled || !xpon->active ||
	    !xpon->laser_initialized)
		goto out_unlock;

	phase = xpon->optical_tick % 10;
	if (xpon->internal_ddmi) {
		if (xpon->temperature_cal_valid &&
		    xpon->optical_tick % xpon->apd_period ==
		    xpon->apd_period - 1) {
			ret = xpon_en7571_temperature_get(xpon);
			if (!ret)
				ret = xpon_en7571_apd_control(xpon);
		}
		if (!ret && phase == 0 && xpon->adc_cal_valid)
			ret = xpon_en7571_supply_voltage(xpon);
		if (!ret && phase == 2)
			ret = xpon_en7571_bias_current(xpon);
		if (!ret && phase == 4 && xpon->temperature_cal_valid)
			ret = xpon_en7571_temperature_get(xpon);
		if (!ret && phase == 6 && xpon->pwradc_valid &&
		    xpon->tx_power_cal_valid) {
			ret = xpon_en7571_tx_power(xpon);
			if (!ret)
				xpon_en7571_update_alarms(xpon);
		}
		if (!ret && phase == 8 && xpon->rssi_cal_valid &&
		    xpon->rx_power_cal_valid) {
			ret = xpon_en7571_rx_power(xpon);
			if (!ret)
				xpon_en7571_update_alarms(xpon);
		}
		if (!ret && phase == 9)
			ret = xpon_en7571_watchdog(xpon);
	}
	if (!ret && xpon->kt_base_iav)
		ret = xpon_en7571_adaptive_kt(xpon);
	if (ret) {
		/* A single EN7571 I2C transient must not tear down an established
		 * link.  Primary TX safety (LOS/rogue PHY IRQ and the down-link Iav
		 * watchdog) is independent of this 1 Hz control/telemetry loop, so
		 * retry the same phase next tick and only fail closed once the error
		 * is persistent.  The tick is not advanced on a skipped sample, so a
		 * genuinely stuck operation still reaches the tolerance and faults. */
		if (++xpon->optical_consec_faults >= XPON_OPTICAL_FAULT_TOLERANCE) {
			xpon_optical_fault_locked(xpon, ret);
			goto out_unlock;
		}
		dev_warn_ratelimited(xpon->dev,
			"EN7571 optical loop transient error %d (%u/%u); retrying\n",
			ret, (unsigned int)xpon->optical_consec_faults,
			(unsigned int)XPON_OPTICAL_FAULT_TOLERANCE);
		mod_delayed_work(system_freezable_wq, &xpon->optical_work,
				 XPON_OPTICAL_INTERVAL);
		goto out_unlock;
	}
	xpon->optical_consec_faults = 0;
	xpon_phy_sample_fec(xpon);
	xpon->optical_tick++;
	mod_delayed_work(system_freezable_wq, &xpon->optical_work,
			 XPON_OPTICAL_INTERVAL);
out_unlock:
	mutex_unlock(&xpon->lock);
}

static void xpon_optical_monitor_stop_locked(struct airoha_xpon *xpon)
{
	WRITE_ONCE(xpon->optical_monitor_enabled, false);
	cancel_delayed_work_sync(&xpon->optical_work);
	xpon->ddmi_valid = 0;
	xpon->ddmi_alarm = 0;
}

static int xpon_en7571_reg_init(struct airoha_xpon *xpon)
{
	static const u8 imax[] = { 0x00, 0x00, 0xff, 0x0f };
	int ret;

	/* These are EN7571 operating limits and loop defaults.  Per-unit cur
	 * settings are loaded afterwards from the private BOB calibration. */
	ret = xpon_bosa_update_window_byte(xpon, 0x0220, 3, 0x0f, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0220, 2, 0xff, 0x80);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0224, 3, 0x0f, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0224, 2, 0xff, 0x32);
	if (ret)
		return ret;
	ret = xpon_bosa_write_window(xpon, 0x0240, imax);
	if (ret)
		return ret;
	ret = xpon_bosa_write_window(xpon, 0x0244, imax);
	if (ret)
		return ret;

	ret = xpon_bosa_update_window_byte(xpon, 0x024c, 3, 0x0f, 0x02);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x024c, 2, 0xff, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x024c, 1, 0x0f, 0x03);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x024c, 0, 0xff, 0);
	if (ret)
		return ret;

	ret = xpon_bosa_update_window_byte(xpon, 0x0234, 0, GENMASK(1, 0), 0x02);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0234, 3, 0x3f, 0x3f);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0234, 2, 0x3f, 0x25);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0234, 1, 0x3f, 0x3f);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0238, 2, 0x3f, 0x25);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0238, 1, 0x3f, 0x3f);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0238, 0, 0x3f, 0x25);
	if (ret)
		return ret;

	ret = xpon_bosa_update_window_byte(xpon, 0x0248, 3, GENMASK(2, 0), BIT(0));
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0248, 1, 0xff, 0x02);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0248, 0, 0xff, 0x04);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0258, 3, GENMASK(1, 0), 0x03);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x023c, 1, GENMASK(1, 0), 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x023c, 0, 0xff, 0x07);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x022c, 3, 0x3f, 0x02);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x022c, 0, GENMASK(2, 0), 0x07);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0260, 3, GENMASK(2, 0), 0x03);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0254, 3, 0xff, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0254, 2, 0xff, 0);
	if (ret)
		return ret;
	return xpon_bosa_update_window_byte(xpon, 0x0250, 2, 0x7f, 0);
}

static int xpon_en7571_setup_monitors(struct airoha_xpon *xpon,
				      const struct firmware *firmware)
{
	u32 los_thresholds;
	int ret;

	ret = xpon_bosa_update_window_byte(xpon, EN7571_RSSI_GAIN, 3,
					   GENMASK(2, 0), 0x05);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, EN7571_LOS_CTRL1, 0,
					   BIT(0), BIT(0));
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, EN7571_LOS_CTRL1, 1,
					   GENMASK(4, 0), GENMASK(4, 0));
	if (ret)
		return ret;
	/* BOB offset 0x20 carries the per-unit LOS comparator thresholds.  Bit 7
	 * in the BOSA registers is control state and must be retained. */
	los_thresholds = get_unaligned_le32(firmware->data + 0x20);
	if (los_thresholds != ~0U) {
		ret = xpon_bosa_update_window_byte(xpon, EN7571_LOS_CTRL1, 3,
						   0x7f, (u8)los_thresholds);
		if (ret)
			return ret;
		ret = xpon_bosa_update_window_byte(xpon, EN7571_LOS_CTRL1, 2,
						   0x7f, (u8)(los_thresholds >> 16));
		if (ret)
			return ret;
	}
	ret = xpon_bosa_update_window_byte(xpon, 0x0024, 3, BIT(2), BIT(2));
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0024, 2, BIT(6), BIT(6));
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, EN7571_LOS_CTRL2, 1,
					   GENMASK(4, 0), GENMASK(4, 0));
	if (ret)
		return ret;
	return xpon_bosa_update_window_byte(xpon, EN7571_LOS_CTRL2, 0, 0x7f, 0x05);
}

static int xpon_en7571_link_setup(struct airoha_xpon *xpon)
{
	int ret;

	ret = xpon_bosa_update_window_byte(xpon, 0x0234, 2, 0x3f, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0238, 2, 0x3f, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0238, 0, 0x3f, 0);
	if (ret)
		return ret;
	ret = xpon_bosa_update_window_byte(xpon, 0x0008, 0, 0x0f, 0);
	if (ret)
		return ret;
	return xpon_bosa_update_window_byte(xpon, EN7571_BURST_CTRL,
					    EN7571_BURST_CTRL_BYTE,
					    BIT(2), BIT(2));
}

static void xpon_phy_clear_bip(struct airoha_xpon *xpon)
{
	/* The PHY counter command register is write-command based.  Stock uses
	 * command 0x8 to clear the destructive BIP interval counter. */
	writel(BIT(3), xpon->phy + XPON_PHY_COUNTER_CTRL);
}

static void xpon_phy_counters_enable(struct airoha_xpon *xpon)
{
	u32 value = readl(xpon->phy + XPON_PHY_COUNTER_ENABLE);

	/* phy_cnt_enable(1, 1, 1) delays one microsecond before publishing the
	 * FEC, BIP and RX-frame enables in the low three bits. */
	udelay(1);
	writel((value & ~GENMASK(2, 0)) | GENMASK(2, 0),
	       xpon->phy + XPON_PHY_COUNTER_ENABLE);
}

static void xpon_phy_counters_reset(struct airoha_xpon *xpon)
{
	/* phy_reset_counter() clears all five stock counter groups.  The PLOu
	 * and frame commands are not consumed by the BER cache, but retaining
	 * them prevents a stale baseline after block reset.  Runtime status uses
	 * cached software totals and never reads destructive BIP directly. */
	writel(BIT(1), xpon->phy + XPON_PHY_COUNTER_CTRL);
	xpon_phy_clear_bip(xpon);
	writel(BIT(5), xpon->phy + XPON_PHY_COUNTER_CTRL);
	writel(readl(xpon->phy + XPON_PHY_PLOU_COUNTER_CTRL) | BIT(2),
	       xpon->phy + XPON_PHY_PLOU_COUNTER_CTRL);
	writel(BIT(4), xpon->phy + XPON_PHY_FRAME_COUNTER_CTRL);
	memset(xpon->fec_last, 0, sizeof(xpon->fec_last));
	xpon->fec_last_valid = true;
}

static void xpon_phy_counters_start(struct airoha_xpon *xpon)
{
	xpon_phy_counters_enable(xpon);
	xpon_phy_counters_reset(xpon);
}

static u32 xpon_phy_take_bip_interval(struct airoha_xpon *xpon)
{
	u32 bip;

	/* Exact stock ownership sequence: latch, read once, then clear. */
	writel(BIT(2), xpon->phy + XPON_PHY_COUNTER_CTRL);
	bip = readl(xpon->phy + XPON_PHY_BIP_COUNTER);
	xpon_phy_clear_bip(xpon);
	return bip;
}

static void xpon_phy_sample_fec(struct airoha_xpon *xpon)
{
	static const u32 registers[] = {
		XPON_PHY_FEC_CORRECTED_BYTES,
		XPON_PHY_FEC_CORRECTED_CODEWORDS,
		XPON_PHY_FEC_UNCORRECTABLE_CODEWORDS,
		XPON_PHY_FEC_TOTAL_CODEWORDS,
		XPON_PHY_FEC_SECONDS,
	};
	u32 cur[ARRAY_SIZE(registers)];
	u32 delta[ARRAY_SIZE(registers)];
	unsigned long flags;
	unsigned int index;

	/* Snapshot is non-destructive.  Convert the five wrapping u32 hardware
	 * counters into cached u64 totals so no status/PM reader races the PHY. */
	writel(BIT(0), xpon->phy + XPON_PHY_COUNTER_CTRL);
	for (index = 0; index < ARRAY_SIZE(registers); index++) {
		cur[index] = readl(xpon->phy + registers[index]);
		delta[index] = xpon->fec_last_valid ?
			cur[index] - xpon->fec_last[index] : cur[index];
		xpon->fec_last[index] = cur[index];
	}
	xpon->fec_last_valid = true;
	spin_lock_irqsave(&xpon->stats_lock, flags);
	xpon->stats.fec_corrected_bytes += delta[0];
	xpon->stats.fec_corrected_codewords += delta[1];
	xpon->stats.fec_uncorrectable_codewords += delta[2];
	xpon->stats.fec_total_codewords += delta[3];
	xpon->stats.fec_seconds += delta[4];
	spin_unlock_irqrestore(&xpon->stats_lock, flags);
}

static void xpon_set_state(struct airoha_xpon *xpon,
			   enum airoha_xpon_state state)
{
	enum airoha_xpon_state old_state = xpon->state;
	u32 value;

	if (old_state == state)
		return;
	if (state >= AIROHA_XPON_O1 && state <= AIROHA_XPON_O7) {
		value = readl(xpon->mac + XPON_MAC_STATE);
		writel((value & ~GENMASK(2, 0)) |
		       (state - AIROHA_XPON_O1 + 1),
		       xpon->mac + XPON_MAC_STATE);
	}
	xpon->state = state;
	if (state == AIROHA_XPON_O5) {
		xpon->to1_expiries = 0;
		/* Stock clears the BIP baseline on every O5 entry.  A BER interval is
		 * accepted only while already in O5, so there is nothing to rearm here. */
		xpon_phy_clear_bip(xpon);
	} else if (old_state == AIROHA_XPON_O5) {
		/* Do not retain a stale OLT timer across LOS/O6/deactivation. */
		xpon->ber_interval_ms = 0;
		cancel_delayed_work(&xpon->ber_work);
	}
	if (state == AIROHA_XPON_O3 || state == AIROHA_XPON_O4)
		mod_delayed_work(system_wq, &xpon->to1_work,
				 XPON_TO1_INTERVAL);
	else
		cancel_delayed_work(&xpon->to1_work);
	if (state == AIROHA_XPON_O6)
		mod_delayed_work(system_wq, &xpon->to2_work,
				 XPON_TO2_INTERVAL);
	else
		cancel_delayed_work(&xpon->to2_work);
	xpon->stats.state_transitions++;
	xpon_update_carrier_locked(xpon);
	/* Keep this line payload-free: it is safe to retain in field logs while
	 * still identifying the exact activation boundary that stopped moving. */
	dev_info(xpon->dev,
		 "xpon-state: %s -> %s epoch=%llu active=%u phy_ready=%u los=%s lof=%u omcc=%u fenced=%u reconcile=%u\n",
		 xpon_state_name(old_state), xpon_state_name(state),
		 (unsigned long long)xpon->activation_epoch, xpon->active,
		 xpon->phy_ready,
		 xpon->los_known ? (xpon->los_asserted ? "asserted" : "clear") :
				   "unknown",
		 xpon->lof_asserted, xpon->omci_gem_valid,
		 xpon->service_fenced, xpon->reconcile_required);
	xpon_emit_event(xpon, AIROHA_XPON_EVENT_STATE_CHANGE,
			old_state, state);
}

static void xpon_to1_work(struct work_struct *work)
{
	struct airoha_xpon *xpon = container_of(to_delayed_work(work),
						 struct airoha_xpon,
						 to1_work);
	int ret;

	mutex_lock(&xpon->lock);
	if (!xpon->active ||
	    (xpon->state != AIROHA_XPON_O3 &&
	     xpon->state != AIROHA_XPON_O4))
		goto out;
	xpon->to1_expiries++;
	dev_warn(xpon->dev,
		 "xpon-timer: TO1 expired state=%s count=%u/%u epoch=%llu\n",
		 xpon_state_name(xpon->state), xpon->to1_expiries,
		 XPON_TO1_RESET_COUNT,
		 (unsigned long long)xpon->activation_epoch);
	xpon_set_ben(xpon, false);
	if (xpon->to1_expiries < XPON_TO1_RESET_COUNT) {
		xpon_clear_onu_id(xpon);
		xpon->onu_id = 0xff;
		xpon->eqd_reference = 0;
		xpon->eqd_valid = false;
		writel(readl(xpon->mac + XPON_MAC_GLOBAL_CFG) & ~BIT(16),
		       xpon->mac + XPON_MAC_GLOBAL_CFG);
		xpon_set_state(xpon, AIROHA_XPON_O2);
		goto out;
	}
	/* Stock resets the complete MAC+PHY connection after twenty TO1
	 * expiries.  Reuse the bounded STOP/START sequences so BEN is closed
	 * before reset and a new activation epoch invalidates stale graphs. */
	xpon->to1_expiries = 0;
	ret = xpon_stop_locked(xpon);
	if (!ret)
		ret = xpon_start_locked(xpon);
	if (ret)
		xpon_set_state(xpon, AIROHA_XPON_FAULT);
out:
	mutex_unlock(&xpon->lock);
}

static void xpon_to2_work(struct work_struct *work)
{
	struct airoha_xpon *xpon = container_of(to_delayed_work(work),
						 struct airoha_xpon,
						 to2_work);
	int ret;

	mutex_lock(&xpon->lock);
	if (!xpon->active || xpon->state != AIROHA_XPON_O6)
		goto out;
	dev_warn(xpon->dev, "xpon-timer: TO2 expired state=O6 epoch=%llu\n",
		 (unsigned long long)xpon->activation_epoch);
	/* O6 timeout returns to O1 with data fenced and all OLT-owned
	 * T-CONT/GEM state invalidated. */
	xpon_set_ben(xpon, false);
	ret = xpon_restart_activation(xpon);
	if (ret) {
		xpon->active = false;
		xpon_set_state(xpon, AIROHA_XPON_FAULT);
	}
out:
	mutex_unlock(&xpon->lock);
}

/* Stock turns O1 into O2 from PHY event 5.  The event is latched in legacy
 * status bit 5 and acknowledged through the separate W1C register.  A PON-ID
 * message is only informational and must never substitute for this event. */
static void xpon_handle_phy_ready_locked(struct airoha_xpon *xpon, u32 status)
{
	if (!(status & XPON_PHY_INT_READY))
		return;

	if ((status & (XPON_PHY_INT_LOS | XPON_PHY_INT_ILLEGAL)) ==
	    (XPON_PHY_INT_LOS | XPON_PHY_INT_ILLEGAL))
		return;

	xpon->phy_ready = true;
	xpon->lof_asserted = false;
	dev_info(xpon->dev,
		 "xpon-phy: ready event state=%s epoch=%llu status=0x%08x\n",
		 xpon_state_name(xpon->state),
		 (unsigned long long)xpon->activation_epoch, status);
	if (xpon->active && xpon->state == AIROHA_XPON_O1)
		xpon_set_state(xpon, AIROHA_XPON_O2);
}

/* LOS is a PHY status bit, not a PLOAM state.  Poll it only after the PHY
 * block has been enabled and serialize it with STOP/remove, so an inactive
 * device never causes a speculative MMIO read or a stale event. */
static void xpon_los_work(struct work_struct *work)
{
	struct airoha_xpon *xpon = container_of(to_delayed_work(work),
						 struct airoha_xpon, los_work);
	u32 phy_status;
	bool rogue;
	int ret;
	bool asserted;
	bool notify = false;
	enum airoha_xpon_event event = AIROHA_XPON_EVENT_UNSPEC;

	mutex_lock(&xpon->lock);
	if (!xpon->active || !xpon->blocks_enabled) {
		xpon->los_known = false;
		goto out_unlock;
	}
	spin_lock_irq(&xpon->phy_irq_lock);
	phy_status = xpon->phy_irq_status;
	rogue = xpon->rogue_latched;
	xpon->phy_irq_status = 0;
	xpon->rogue_latched = false;
	spin_unlock_irq(&xpon->phy_irq_lock);
	if (!phy_status) {
		/* A masked ready event can latch while calibration is finishing.
		 * Acknowledge only READY here; the IRQ top half remains the normal
		 * owner of complete status snapshots once the source is enabled. */
		phy_status = readl(xpon->phy + XPON_PHY_INT_STATUS);
		if (phy_status & XPON_PHY_INT_READY)
			writel(XPON_PHY_INT_READY,
			       xpon->phy + XPON_PHY_INT_CLEAR);
		else
			phy_status = 0;
	}
	xpon_handle_phy_ready_locked(xpon, phy_status);
	if (phy_status & XPON_PHY_INT_LOF)
		xpon->lof_asserted = true;
	asserted = !!(readl(xpon->phy + XPON_PHY_LOS_STATUS) & BIT(0));
	if (!xpon->los_known) {
		xpon->los_known = true;
		xpon->los_asserted = asserted;
		/* An initial asserted LOS is useful to the supervisor; an initial
		 * clear state is represented by GET_STATUS without an event storm. */
		notify = asserted;
	} else if (xpon->los_asserted != asserted) {
		xpon->los_asserted = asserted;
		xpon->stats.los_transitions++;
		notify = true;
	}
	if (notify) {
		event = asserted ? AIROHA_XPON_EVENT_LOS_ASSERTED :
			AIROHA_XPON_EVENT_LOS_CLEARED;
		dev_info(xpon->dev,
			 "xpon-phy: LOS=%s LOF=%u state=%s epoch=%llu irq_status=0x%08x\n",
			 asserted ? "asserted" : "clear", xpon->lof_asserted,
			 xpon_state_name(xpon->state),
			 (unsigned long long)xpon->activation_epoch, phy_status);
		xpon_emit_los_event(xpon, event, asserted);
	}
	if (rogue || asserted || (phy_status & XPON_PHY_INT_FAULTS)) {
		/* The IRQ top half already closes BEN for hardware faults.  Repeat
		 * idempotently before the sleeping I2C operation for the polled LOS
		 * fallback and to keep the ordering obvious. */
		xpon_set_ben(xpon, false);
		if (xpon->laser)
			xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					     BIT(0), 0);
		/* Stock resets PHY error counters on LOS.  Preserve software u64
		 * totals while resetting the raw baseline owned by this driver. */
		xpon_phy_counters_start(xpon);
		xpon->phy_ready = false;
		if (rogue) {
			xpon->active = false;
			xpon_emit_event(xpon, AIROHA_XPON_EVENT_ROGUE_DETECTED,
					xpon->state, AIROHA_XPON_FAULT);
			xpon_set_state(xpon, AIROHA_XPON_FAULT);
		} else if (xpon->state == AIROHA_XPON_O5) {
			/* LOS from O5 enters Type-B POP state.  Preserve the
			 * committed graph as the replay target, but never let it
			 * regain carrier until MAC/QDMA state has been reconciled. */
			xpon->service_fenced = true;
			xpon->reconcile_required = true;
			xpon_set_state(xpon, AIROHA_XPON_O6);
			ret = xpon_typeb_reset_and_restore(xpon);
			if (ret) {
				xpon->active = false;
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
			}
		} else if (xpon->state == AIROHA_XPON_O2 ||
			   xpon->state == AIROHA_XPON_O3 ||
			   xpon->state == AIROHA_XPON_O4) {
			ret = xpon_restart_activation(xpon);
			if (ret) {
				xpon->active = false;
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
			}
		}
	}
	/* Re-arm the PHY fault interrupts the top half masked to break a
	 * level-triggered storm.  While LOS stays asserted (e.g. no fibre) keep
	 * only LOS masked and let this 250 ms poller cover it; re-enable the rest
	 * (LOF/rogue/etc.) so a genuine event after this point still interrupts. */
	if (xpon->active && xpon->blocks_enabled) {
		u32 want = 0x63;
		u32 mask = readl(xpon->phy + XPON_PHY_INT_ENABLE) & ~GENMASK(7, 0);

		if (asserted)
			want &= ~XPON_PHY_INT_LOS;
		writel(mask | want, xpon->phy + XPON_PHY_INT_ENABLE);
	}
	schedule_delayed_work(&xpon->los_work, XPON_LOS_POLL_INTERVAL);
out_unlock:
	mutex_unlock(&xpon->lock);
}

static void xpon_los_monitor_stop_locked(struct airoha_xpon *xpon)
{
	/* Non-synchronous cancellation is required while xpon->lock is held:
	 * the worker takes that same lock before touching MMIO.  remove() performs
	 * the final synchronous drain after dropping the mutex. */
	cancel_delayed_work(&xpon->los_work);
	xpon->los_known = false;
}

/* The EN7523 splits the equalisation delay into a byte delay in the PON MAC
 * and a three-bit residual delay in the PON PHY.  Writing only the MAC half
 * makes a ranged ONU transmit off its assigned bit boundary. */
static void xpon_program_eqd(struct airoha_xpon *xpon, u32 eqd)
{
	u32 bit_delay = eqd & GENMASK(2, 0);
	u32 value;

	writel(eqd & ~GENMASK(2, 0), xpon->mac + XPON_MAC_EQD);
	value = readl(xpon->phy + XPON_PHY_BIT_DELAY);
	writel((value & 0xffffff00) | bit_delay,
	       xpon->phy + XPON_PHY_BIT_DELAY);
	xpon->eqd_byte_delay = eqd & ~GENMASK(2, 0);
	xpon->eqd_bit_delay = bit_delay;
}

static int xpon_adjust_eqd(struct airoha_xpon *xpon, bool subtract, u32 delta)
{
	u64 target;

	if (!xpon->eqd_valid)
		return -EAGAIN;
	if (subtract) {
		if (delta > xpon->eqd_reference)
			return -ERANGE;
		target = xpon->eqd_reference - delta;
	} else {
		target = (u64)xpon->eqd_reference + delta;
		if (target > (u64)~0U)
			return -ERANGE;
	}
	xpon->eqd_reference = target;
	xpon_program_eqd(xpon, target);
	return 0;
}

/* The broadcast Upstream_Overhead PLOAM is the one point at which the OLT
 * supplies the PLOu preamble, delimiter and pre-assigned delay.  EN7523
 * requires the values in both the PHY and PON MAC before the ONU enters O3.
 * Keep this parser local to the fixed 12-byte PLOAM layout; arbitrary user
 * space must never be able to program these optical timing registers. */
static void xpon_program_upstream_overhead(struct airoha_xpon *xpon,
					  const u8 message[12])
{
	u32 value;

	/* PHY: guard, type-1/type-2 preamble lengths and type-3 pattern. */
	writel((u32)message[5] << 24 | (u32)message[3] << 16 |
	       (u32)message[4] << 8 | XPON_TX_GUARD_BITS,
	       xpon->phy + XPON_PHY_GPON_PREAMBLE);
	/* PHY delimiter is three bytes; the high byte is the burst-enable pattern. */
	writel((u32)XPON_TX_GUARD_PATTERN << 24 | (u32)message[6] << 16 |
	       (u32)message[7] << 8 | message[8],
	       xpon->phy + XPON_PHY_GPON_DELIMITER_GUARD);

	value = readl(xpon->mac + XPON_MAC_PLOU_GUARD_BITS);
	writel((value & 0xffffff00) | XPON_TX_GUARD_BITS,
	       xpon->mac + XPON_MAC_PLOU_GUARD_BITS);
	value = readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE12);
	writel((value & 0xffff0000) | (u32)message[3] |
	       (u32)message[4] << 8,
	       xpon->mac + XPON_MAC_PLOU_PREAMBLE12);
	/* Delay mode is carried in bit 5 of byte 9; bytes 10--11 are the
	 * pre-assigned delay.  The other MAC-owned bits must survive. */
	value = readl(xpon->mac + XPON_MAC_PREASSIGNED_DELAY);
	value = (value & 0x7fff0000) |
		((u32)((message[9] & 0x3f) >> 5) << 31) |
		(u32)message[10] << 8 | message[11];
	writel(value, xpon->mac + XPON_MAC_PREASSIGNED_DELAY);
}

static int xpon_program_extended_burst(struct airoha_xpon *xpon,
				       const u8 message[12])
{
	u32 guard, preamble12, delimiter, overhead, available;
	u32 phy, mac, expected_phy, expected_mac;
	u8 o3_o4, o5;

	/* Exact stock budget: guard + type-1 + type-2 + delimiter bits, then
	 * convert to bytes.  The GW040-NS O3/O4 offset is zero; no board-generic
	 * or guessed compensation is applied here.
	 */
	guard = readl(xpon->mac + XPON_MAC_PLOU_GUARD_BITS);
	preamble12 = readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE12);
	delimiter = readl(xpon->mac + XPON_MAC_PLOU_DELIMITER);
	overhead = ((guard & 0xff) + (preamble12 & 0xff) +
		    ((preamble12 >> 8) & 0xff) + (delimiter & 0xff)) >> 3;
	available = overhead < 0x80 ? 0x80 - overhead : 0;
	o3_o4 = min_t(u32, message[2], available);
	o5 = min_t(u32, message[3], available);

	phy = readl(xpon->phy + XPON_PHY_GPON_EXTENDED_PREAMBLE);
	expected_phy = (phy & ~(GENMASK(18, 16) | GENMASK(15, 0))) |
		       (u32)o3_o4 | (u32)o5 << 8 | BIT(16) | 2U << 17;
	writel(expected_phy, xpon->phy + XPON_PHY_GPON_EXTENDED_PREAMBLE);

	mac = readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE3);
	expected_mac = (mac & ~(BIT(24) | GENMASK(15, 0))) | BIT(24) |
		       (u32)o5 << 8 | o3_o4;
	writel(expected_mac, xpon->mac + XPON_MAC_PLOU_PREAMBLE3);

	if ((readl(xpon->phy + XPON_PHY_GPON_EXTENDED_PREAMBLE) &
	     (GENMASK(18, 16) | GENMASK(15, 0))) !=
	    (expected_phy & (GENMASK(18, 16) | GENMASK(15, 0))) ||
	    (readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE3) &
	     (BIT(24) | GENMASK(15, 0))) !=
	    (expected_mac & (BIT(24) | GENMASK(15, 0))))
		return -EIO;
	return 0;
}

static void xpon_set_ben(struct airoha_xpon *xpon, bool enabled)
{
	unsigned long flags;
	u32 value;

	/* Exact board wiring resolves stock LED control ID 42 to the active-high
	 * TX-disable GPIO.  Enable order is board gate first, then BEN; disable
	 * order is BEN first, then board gate.  Probe rejects a sleeping GPIO so
	 * this remains safe in the PHY and dying-gasp hard-IRQ paths. */
	spin_lock_irqsave(&xpon->optical_lock, flags);
	value = readl(xpon->phy + XPON_PHY_BEN);
	if (enabled) {
		gpiod_set_value(xpon->tx_disable, 0);
		writel(value | 0x30000000, xpon->phy + XPON_PHY_BEN);
		goto out_unlock;
	}
	writel((value & 0x0fffffff) | 0x10000000,
	       xpon->phy + XPON_PHY_BEN);
	writel(value & 0x0fffffff, xpon->phy + XPON_PHY_BEN);
	gpiod_set_value(xpon->tx_disable, 1);
out_unlock:
	spin_unlock_irqrestore(&xpon->optical_lock, flags);
}

/* Close upstream before doing an operation which can sleep or wait for DMA.
 * BEN is the proven immediate hardware gate.  DCL is the EN7571 control-loop
 * latch which stock also clears on shutdown; stock initialisation starts DCL
 * in O1 while BEN remains closed, so it is not treated as the sole TX gate.
 * Neither a stuck descriptor nor a failed graph retirement may leave BEN open
 * during a full deactivation.
 */
static int xpon_inhibit_upstream_locked(struct airoha_xpon *xpon,
					 bool disable_serial)
{
	int ret = 0;

	xpon->service_fenced = true;
	xpon_update_carrier_locked(xpon);
	if (!xpon->blocks_enabled)
		return 0;

	xpon_set_ben(xpon, false);
	writel(readl(xpon->mac + XPON_MAC_GLOBAL_CFG) & ~BIT(16),
	       xpon->mac + XPON_MAC_GLOBAL_CFG);
	if (disable_serial)
		xpon_set_serial_message(xpon, false);
	if (xpon->laser)
		ret = xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
						    BIT(0), 0);

	return ret;
}

static irqreturn_t xpon_phy_irq(int irq, void *data)
{
	struct airoha_xpon *xpon = data;
	unsigned long flags;
	u32 pma_status, rogue_ctrl, status;
	bool rogue = false;

	status = readl(xpon->phy + XPON_PHY_INT_STATUS);
	pma_status = readl(xpon->phy + XPON_PHY_PMA_INT_STATUS);
	if (!status && !pma_status)
		return IRQ_NONE;

	/* Stock acknowledges the exact snapshots before dispatch. */
	if (status)
		writel(status, xpon->phy + XPON_PHY_INT_CLEAR);
	if (pma_status)
		writel(pma_status, xpon->phy + XPON_PHY_PMA_INT_CLEAR);

	if (pma_status & XPON_PHY_PMA_ROGUE) {
		rogue_ctrl = readl(xpon->phy + XPON_PHY_PMA_ROGUE_CTRL);
		rogue = !!(rogue_ctrl & XPON_PHY_PMA_ROGUE_ENABLE);
		if (rogue)
			writel(rogue_ctrl & ~XPON_PHY_PMA_ROGUE_ENABLE,
			       xpon->phy + XPON_PHY_PMA_ROGUE_CTRL);
	}

	/* Match the synchronous vendor event path: no operation which can sleep
	 * may precede removal of burst-enable after a physical fault. */
	if (rogue || (status & XPON_PHY_INT_FAULTS))
		xpon_set_ben(xpon, false);

	/* A persistent LEVEL source (e.g. LOS with no fibre) re-asserts the shared
	 * PHY IRQ line immediately after INT_CLEAR and storms the CPU into a silent
	 * watchdog reset.  Mask the low bits that just fired at the PHY so the line
	 * de-asserts; xpon_los_work() re-arms them once handled / once the condition
	 * clears (it keeps LOS masked while LOS stays asserted and polls it). */
	if (status & GENMASK(7, 0)) {
		u32 mask = readl(xpon->phy + XPON_PHY_INT_ENABLE);

		writel(mask & ~(status & GENMASK(7, 0)),
		       xpon->phy + XPON_PHY_INT_ENABLE);
	}

	spin_lock_irqsave(&xpon->phy_irq_lock, flags);
	xpon->phy_irq_status |= status;
	xpon->rogue_latched |= rogue;
	spin_unlock_irqrestore(&xpon->phy_irq_lock, flags);
	mod_delayed_work(system_wq, &xpon->los_work, 0);

	return IRQ_HANDLED;
}

static irqreturn_t xpon_dying_gasp_irq(int irq, void *data)
{
	struct airoha_xpon *xpon = data;
	u8 message[12] = { 0 };
	unsigned long flags;

	spin_lock_irqsave(&xpon->stats_lock, flags);
	xpon->stats.dying_gasp_irqs++;
	spin_unlock_irqrestore(&xpon->stats_lock, flags);
	disable_irq_nosync(irq);
	WRITE_ONCE(xpon->dying_gasp_irq_enabled, false);
	if (READ_ONCE(xpon->active) &&
	    READ_ONCE(xpon->state) == AIROHA_XPON_O5 &&
	    READ_ONCE(xpon->blocks_enabled)) {
		message[0] = READ_ONCE(xpon->onu_id);
		message[1] = XPON_PLOAMU_DYING_GASP;
		/* A single three-word FIFO write is bounded and contains no wait or
		 * I2C transaction.  The MAC register is configured for three
		 * one-by-one attempts, matching the stock production default. */
		writel(get_unaligned_be32(message),
		       xpon->mac + XPON_MAC_PLOAM_TX);
		writel(get_unaligned_be32(message + 4),
		       xpon->mac + XPON_MAC_PLOAM_TX);
		writel(get_unaligned_be32(message + 8),
		       xpon->mac + XPON_MAC_PLOAM_TX);
		spin_lock_irqsave(&xpon->stats_lock, flags);
		xpon->stats.ploamu_tx++;
		xpon->stats.dying_gasp_tx++;
		spin_unlock_irqrestore(&xpon->stats_lock, flags);
	}
	/* No packet may enter QDMA after the power-fail indication, even if the
	 * PLOAM FIFO was unavailable. */
	WRITE_ONCE(xpon->service_fenced, true);
	WRITE_ONCE(xpon->dying_gasp_pending, true);
	xpon_set_ben(xpon, false);
	netif_tx_stop_all_queues(xpon->pon_dev);
	schedule_work(&xpon->datapath_work);
	return IRQ_HANDLED;
}

static void xpon_dying_gasp_enable_locked(struct airoha_xpon *xpon)
{
	u32 value;

	if (xpon->dying_gasp_irq_enabled)
		return;
	value = readl(xpon->mac + XPON_MAC_DYING_GASP);
	value &= ~(BIT(8) | GENMASK(27, 24) | GENMASK(23, 17));
	value |= BIT(8) | FIELD_PREP(GENMASK(27, 24), 3) |
		 FIELD_PREP(GENMASK(23, 17), 3);
	writel(value, xpon->mac + XPON_MAC_DYING_GASP);
	enable_irq(xpon->dying_gasp_irq);
	xpon->dying_gasp_irq_enabled = true;
}

static void xpon_dying_gasp_disable_locked(struct airoha_xpon *xpon)
{
	if (!xpon->dying_gasp_irq_enabled)
		return;
	disable_irq(xpon->dying_gasp_irq);
	xpon->dying_gasp_irq_enabled = false;
	xpon->dying_gasp_pending = false;
}

static void xpon_phy_events_clear(struct airoha_xpon *xpon)
{
	unsigned long flags;

	spin_lock_irqsave(&xpon->phy_irq_lock, flags);
	xpon->phy_irq_status = 0;
	xpon->rogue_latched = false;
	spin_unlock_irqrestore(&xpon->phy_irq_lock, flags);
	xpon->lof_asserted = false;
}

static void xpon_phy_irq_enable_locked(struct airoha_xpon *xpon)
{
	u32 value;

	if (xpon->phy_irq_enabled)
		return;

	xpon_phy_events_clear(xpon);
	value = readl(xpon->phy + XPON_PHY_INT_STATUS);
	if (value)
		writel(value, xpon->phy + XPON_PHY_INT_CLEAR);
	value = readl(xpon->phy + XPON_PHY_PMA_INT_STATUS);
	if (value)
		writel(value, xpon->phy + XPON_PHY_PMA_INT_CLEAR);
	value = readl(xpon->phy + XPON_PHY_INT_ENABLE);
	writel((value & ~GENMASK(7, 0)) | 0x63,
	       xpon->phy + XPON_PHY_INT_ENABLE);
	value = readl(xpon->phy + XPON_PHY_PMA_INT_ENABLE);
	writel(value & ~GENMASK(7, 0),
	       xpon->phy + XPON_PHY_PMA_INT_ENABLE);
	value = readl(xpon->phy + XPON_PHY_PMA_ROGUE_CTRL);
	writel(value & ~XPON_PHY_PMA_ROGUE_ENABLE,
	       xpon->phy + XPON_PHY_PMA_ROGUE_CTRL);
	enable_irq(xpon->phy_irq);
	xpon->phy_irq_enabled = true;
}

static void xpon_phy_irq_disable_locked(struct airoha_xpon *xpon)
{
	u32 value;

	if (!xpon->phy_irq_enabled)
		return;

	value = readl(xpon->phy + XPON_PHY_INT_ENABLE);
	writel(value & ~GENMASK(7, 0), xpon->phy + XPON_PHY_INT_ENABLE);
	value = readl(xpon->phy + XPON_PHY_PMA_INT_ENABLE);
	writel(value & ~GENMASK(7, 0),
	       xpon->phy + XPON_PHY_PMA_INT_ENABLE);
	value = readl(xpon->phy + XPON_PHY_PMA_ROGUE_CTRL);
	writel(value & ~XPON_PHY_PMA_ROGUE_ENABLE,
	       xpon->phy + XPON_PHY_PMA_ROGUE_CTRL);
	disable_irq(xpon->phy_irq);
	xpon->phy_irq_enabled = false;
	xpon_phy_events_clear(xpon);
}

static void xpon_program_serial(struct airoha_xpon *xpon)
{
	u32 first = (u32)xpon->serial[0] << 24 |
		    (u32)xpon->serial[1] << 16 |
		    (u32)xpon->serial[2] << 8 |
		    xpon->serial[3];
	u32 second = (u32)xpon->serial[4] << 24 |
		     (u32)xpon->serial[5] << 16 |
		     (u32)xpon->serial[6] << 8 |
		     xpon->serial[7];

	writel(first, xpon->mac + XPON_MAC_SERIAL0);
	writel(second, xpon->mac + XPON_MAC_SERIAL1);
	/* PON MAC serial-number message enable.  The MAC emits the O3 serial
	 * PLOAM from these registers; merely writing the eight serial bytes is
	 * insufficient on EN7523. */
	writel(readl(xpon->mac + XPON_MAC_SN_MESSAGE) | BIT(17),
	       xpon->mac + XPON_MAC_SN_MESSAGE);
}

static void xpon_set_serial_message(struct airoha_xpon *xpon, bool enabled)
{
	u32 value = readl(xpon->mac + XPON_MAC_SN_MESSAGE);

	if (enabled)
		value |= BIT(17);
	else
		value &= ~BIT(17);
	writel(value, xpon->mac + XPON_MAC_SN_MESSAGE);
}

static void xpon_clear_onu_id(struct airoha_xpon *xpon)
{
	/* Bit 15 validates the ONU-ID.  Preserve the other control bits and use
	 * the inactive ONU-ID value expected by the MAC activation logic. */
	writel((readl(xpon->mac + XPON_MAC_ONU_ID) & 0xffff7f00) | 0xff,
		       xpon->mac + XPON_MAC_ONU_ID);
}

static int xpon_set_dba_block_size(struct airoha_xpon *xpon, u16 block_size)
{
	u8 encoded = 0;
	u16 quotient, remainder;
	u8 rounded;
	int bit;
	u32 value;

	if (!block_size)
		return -EINVAL;
	if (block_size >= 2048) {
		encoded = 0x80;
	} else {
		quotient = 2048 / block_size;
		remainder = 2048 % block_size;
		rounded = (quotient +
			(remainder >= (block_size >> 1))) & 0xff;
		for (bit = 0; bit < 8; bit++)
			if (rounded & BIT(bit))
				encoded |= BIT(7 - bit);
	}
	value = readl(xpon->mac + XPON_MAC_GLOBAL_CFG);
	writel((value & ~GENMASK(7, 0)) | encoded,
	       xpon->mac + XPON_MAC_GLOBAL_CFG);
	return 0;
}

static int xpon_wait_indirect(void __iomem *address)
{
	int retries;

	for (retries = 0; retries < 3000; retries++) {
		if (readl(address) & BIT(31))
			return 0;
		udelay(1);
	}
	return -ETIMEDOUT;
}

static int xpon_set_tcont(struct airoha_xpon *xpon, u8 index, bool valid,
			   u16 alloc_id)
{
	u32 value;
	void __iomem *reg;
	int ret;

	if (index >= XPON_MAX_TCONTS || alloc_id > 0x0fff)
		return -EINVAL;

	if (index < 16) {
		reg = xpon->mac + XPON_MAC_TCONT_BASE + (index / 2) * sizeof(u32);
		value = readl(reg);
		if (index & 1) {
			value &= 0x7000ffff;
			value |= (u32)valid << 31 | (u32)alloc_id << 16;
		} else {
			value &= 0xffff7000;
			value |= (u32)valid << 15 | alloc_id;
		}
		writel(value, reg);
		value = readl(reg);
		if (index & 1) {
			if (!!(value & BIT(31)) != valid ||
			    FIELD_GET(GENMASK(27, 16), value) != alloc_id)
				return -EIO;
		} else if (!!(value & BIT(15)) != valid ||
			   FIELD_GET(GENMASK(11, 0), value) != alloc_id) {
			return -EIO;
		}
	} else {
		writel((u32)valid << 27 | BIT(31) |
		       (u32)(index - 16) << 16 | alloc_id,
		       xpon->mac + XPON_MAC_TCONT_IND_CMD);
		ret = xpon_wait_indirect(xpon->mac + XPON_MAC_TCONT_IND_DATA);
		if (ret)
			return ret;
	}

	xpon->tcont[index].valid = valid;
	xpon->tcont[index].alloc_id = alloc_id;
	return 0;
}

static int xpon_set_gem(struct airoha_xpon *xpon, u16 port, bool valid,
			bool encrypted)
{
	u32 command;
	int ret;

	if (port >= XPON_MAX_GEM_PORTS)
		return -EINVAL;
	if (valid && encrypted && !xpon->aes_key_valid)
		return -EKEYREJECTED;

	command = BIT(31) | (u32)valid << 16 | (u32)encrypted << 17 | port;
	writel(command, xpon->mac + XPON_MAC_GEM_CMD);
	ret = xpon_wait_indirect(xpon->mac + XPON_MAC_GEM_DATA);
	if (ret)
		return ret;

	xpon->gem[port].valid = valid;
	xpon->gem[port].encrypted = encrypted;
	return 0;
}

/* OMCI uses the dedicated OMCC GEM selector rather than the generic data
 * GEM route.  The selector must be invalidated on every activation reset so
 * a stale OLT service can never receive a later ONU's control traffic. */
static int xpon_set_omci_gem(struct airoha_xpon *xpon, u16 port, bool valid)
{
	u32 value;

	if (port >= XPON_MAX_GEM_PORTS)
		return -EINVAL;

	value = readl(xpon->mac + XPON_MAC_OMCI_GEM);
	if (valid)
		value = (value & 0xfffff000) | BIT(16) | port;
	else
		value &= 0xfffef000;
	writel(value, xpon->mac + XPON_MAC_OMCI_GEM);
	xpon->omci_gem_port = valid ? port : 0;
	xpon->omci_gem_valid = valid;
	xpon_update_carrier_locked(xpon);
	return 0;
}

static int xpon_typeb_wait_ack(struct airoha_xpon *xpon, u32 request,
			       u32 acknowledge)
{
	int retries;
	u32 value;

	value = readl(xpon->mac + XPON_MAC_TYPE_B_CTRL);
	writel(value | request, xpon->mac + XPON_MAC_TYPE_B_CTRL);
	for (retries = 0; retries < 3000; retries++) {
		if (readl(xpon->mac + XPON_MAC_TYPE_B_CTRL) & acknowledge)
			return 0;
		udelay(1);
	}
	return -ETIMEDOUT;
}

static int xpon_typeb_release_upstream(struct airoha_xpon *xpon)
{
	u32 value;

	/* gpon_recv_ploam_ranging_time() clears MAC +0x4160 bit 4 only
	 * after GLOBAL_CFG bit 16 has been restored and the activation state has
	 * reached O5.  Type-B reset deliberately leaves this stop bit asserted;
	 * failing to release it makes the software state look operational while
	 * the upstream burst manager is still stopped. */
	value = readl(xpon->mac + XPON_MAC_TYPE_B_CTRL);
	writel(value & ~BIT(4), xpon->mac + XPON_MAC_TYPE_B_CTRL);
	if (readl(xpon->mac + XPON_MAC_TYPE_B_CTRL) & BIT(4))
		return -EIO;

	return 0;
}

static int xpon_typeb_reset_and_restore(struct airoha_xpon *xpon)
{
	struct airoha_xpon_service_graph *graph;
	struct {
		u32 guard;
		u32 preamble12;
		u32 preamble3;
		u32 delimiter;
		u32 preassigned_delay;
		u32 extension;
		struct airoha_xpon_tcont tcont[XPON_MAX_TCONTS];
		u16 omci_port;
		bool omci_valid;
	} saved;
	unsigned long flags;
	u32 value;
	u16 port;
	u8 index;
	int ret;

	saved.guard = readl(xpon->mac + XPON_MAC_PLOU_GUARD_BITS);
	saved.preamble12 = readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE12);
	saved.preamble3 = readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE3);
	saved.delimiter = readl(xpon->mac + XPON_MAC_PLOU_DELIMITER);
	saved.preassigned_delay =
		readl(xpon->mac + XPON_MAC_PREASSIGNED_DELAY);
	saved.extension = readl(xpon->mac + XPON_MAC_PLOU_EXT) & 0xffff;
	memcpy(saved.tcont, xpon->tcont, sizeof(saved.tcont));
	saved.omci_valid = xpon->omci_gem_valid;
	saved.omci_port = xpon->omci_gem_port;
	if (xpon->aes_switch_scheduled) {
		u32 cur = readl(xpon->mac + XPON_MAC_SUPERFRAME) &
			GENMASK(29, 0);
		u32 delta = (cur - xpon->aes_switch_counter) &
			GENMASK(29, 0);

		/* Thirty-bit serial arithmetic: a delta in the lower half means
		 * the scheduled switch has already occurred.  If it is still in
		 * the future, the active pre-switch key is no longer available in
		 * software and Type-B recovery must fail closed. */
		if (delta < BIT(29)) {
			xpon->aes_switch_scheduled = false;
			xpon->aes_key_active = true;
		}
	}
	ret = xpon_quiesce_data_locked(xpon);
	if (ret)
		return ret;
	xpon_preserve_graph_for_reconcile_locked(xpon);

	value = readl(xpon->mac + XPON_MAC_TYPE_B_CTRL);
	writel(value | BIT(4), xpon->mac + XPON_MAC_TYPE_B_CTRL);
	ret = xpon_typeb_wait_ack(xpon, BIT(16), BIT(30));
	if (ret)
		goto clear_handshake;
	ret = xpon_typeb_wait_ack(xpon, BIT(0), BIT(1));
	if (ret)
		goto clear_handshake;
	ret = xpon_typeb_wait_ack(xpon, BIT(8), BIT(9));
	if (ret)
		goto clear_handshake;
	ret = xpon_typeb_wait_ack(xpon, BIT(24), BIT(31));
	if (ret)
		goto clear_handshake;

	/* gponDevSwReset toggles MAC +0x43a0 bit 0 under an IRQ-safe lock.
	 * It is not the SoC reset-controller and must not be substituted with
	 * reset_control_assert().  Preserve the stock architecture-delay pulse. */
	spin_lock_irqsave(&xpon->optical_lock, flags);
	value = readl(xpon->mac + XPON_MAC_SW_RESET);
	writel(value & ~BIT(0), xpon->mac + XPON_MAC_SW_RESET);
	__delay(0x1a36e);
	writel(value | BIT(0), xpon->mac + XPON_MAC_SW_RESET);
	spin_unlock_irqrestore(&xpon->optical_lock, flags);

clear_handshake:
	value = readl(xpon->mac + XPON_MAC_TYPE_B_CTRL);
	value &= ~BIT(24);
	writel(value, xpon->mac + XPON_MAC_TYPE_B_CTRL);
	value &= ~BIT(8);
	writel(value, xpon->mac + XPON_MAC_TYPE_B_CTRL);
	value &= ~BIT(0);
	writel(value, xpon->mac + XPON_MAC_TYPE_B_CTRL);
	value &= ~BIT(16);
	writel(value, xpon->mac + XPON_MAC_TYPE_B_CTRL);
	if (ret)
		return ret;

	/* Exact stock Type-B restore fields.  Data GEMs remain fenced while the
	 * PON side is replayed only from the committed generation.  QDMA service
	 * carrier remains fenced until RECONCILE also restores QoS/classifiers. */
	value = readl(xpon->mac + XPON_MAC_ONU_ID);
	writel((value & ~GENMASK(7, 0)) | BIT(15) | xpon->onu_id,
	       xpon->mac + XPON_MAC_ONU_ID);
	value = readl(xpon->mac + XPON_MAC_GLOBAL_CFG);
	writel(value & ~BIT(16), xpon->mac + XPON_MAC_GLOBAL_CFG);
	writel(saved.guard, xpon->mac + XPON_MAC_PLOU_GUARD_BITS);
	writel(saved.preamble12, xpon->mac + XPON_MAC_PLOU_PREAMBLE12);
	writel(saved.preamble3, xpon->mac + XPON_MAC_PLOU_PREAMBLE3);
	writel(saved.delimiter, xpon->mac + XPON_MAC_PLOU_DELIMITER);
	writel(saved.preassigned_delay,
	       xpon->mac + XPON_MAC_PREASSIGNED_DELAY);
	writel(saved.extension, xpon->mac + XPON_MAC_PLOU_EXT);
	xpon_program_serial(xpon);
	if (readl(xpon->mac + XPON_MAC_PLOU_GUARD_BITS) != saved.guard ||
	    readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE12) != saved.preamble12 ||
	    readl(xpon->mac + XPON_MAC_PLOU_PREAMBLE3) != saved.preamble3 ||
	    readl(xpon->mac + XPON_MAC_PLOU_DELIMITER) != saved.delimiter ||
	    readl(xpon->mac + XPON_MAC_PREASSIGNED_DELAY) !=
		saved.preassigned_delay ||
	    readl(xpon->mac + XPON_MAC_PLOU_EXT) != saved.extension ||
	    readl(xpon->mac + XPON_MAC_SERIAL0) !=
		get_unaligned_be32(xpon->serial) ||
	    readl(xpon->mac + XPON_MAC_SERIAL1) !=
		get_unaligned_be32(xpon->serial + sizeof(u32)))
		return -EIO;
	writel(0xffffffff, xpon->mac + XPON_MAC_INT_STATUS);
	writel(XPON_INT_RUNTIME, xpon->mac + XPON_MAC_INT_ENABLE);
	ret = xpon_set_dba_block_size(xpon, XPON_DBA_BLOCK_SIZE);
	if (ret)
		return ret;
	if ((readl(xpon->mac + XPON_MAC_GLOBAL_CFG) & GENMASK(7, 0)) !=
	    0xd4)
		return -EIO;

	memset(xpon->tcont, 0, sizeof(xpon->tcont));
	for (index = 0; index < XPON_MAX_TCONTS; index++) {
		if (!saved.tcont[index].valid)
			continue;
		ret = xpon_set_tcont(xpon, index, true,
				    saved.tcont[index].alloc_id);
		if (ret)
			return ret;
	}
	for (port = 0; port < XPON_MAX_GEM_PORTS; port++) {
		xpon->gem[port].valid = false;
		xpon->gem[port].encrypted = false;
	}
	xpon->omci_gem_valid = false;
	xpon->omci_gem_port = 0;
	if (saved.omci_valid) {
		ret = xpon_set_gem(xpon, saved.omci_port, true,
			xpon->gem[saved.omci_port].encryption_requested);
		if (ret)
			return ret;
		ret = xpon_set_omci_gem(xpon, saved.omci_port, true);
		if (ret)
			return ret;
	}
	graph = rcu_dereference_protected(xpon->graph,
					 lockdep_is_held(&xpon->lock));
	if (graph) {
		for (port = 0; port < graph->gem_count; port++) {
			u16 gem_port = graph->gem[port].port_id;

			ret = xpon_set_gem(xpon, gem_port, true,
				xpon->gem[gem_port].encryption_requested);
			if (ret)
				return ret;
		}
	}
	xpon_emit_event(xpon, AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
			xpon->state, xpon->state);
	return 0;
}

static void xpon_clear_aes_key(struct airoha_xpon *xpon)
{
	memzero_explicit(xpon->aes_key, sizeof(xpon->aes_key));
	xpon->aes_key_index = 0;
	xpon->aes_key_valid = false;
	xpon->aes_key_active = false;
	xpon->aes_switch_scheduled = false;
	xpon->aes_switch_counter = 0;
	if (!xpon->blocks_enabled)
		return;
	writel(0, xpon->mac + XPON_MAC_AES_SHADOW_KEY0);
	writel(0, xpon->mac + XPON_MAC_AES_SHADOW_KEY0 + 4);
	writel(0, xpon->mac + XPON_MAC_AES_SHADOW_KEY0 + 8);
	writel(0, xpon->mac + XPON_MAC_AES_SHADOW_KEY0 + 12);
}

static int xpon_reset_tables(struct airoha_xpon *xpon)
{
	u8 index;
	u16 port;
	int ret;

	for (index = 0; index < XPON_MAX_TCONTS; index++) {
		ret = xpon_set_tcont(xpon, index, false, 0x00ff);
		if (ret)
			return ret;
	}

	/* The PON MAC has no global GEM-table clear.  Its documented protocol is
	 * an invalidate transaction for every 12-bit GEM id.  This also makes a
	 * second START after STOP deterministic.  Use the same bounded 3000-poll
	 * completion contract as stock gponDevSetGemInfo(); a three-microsecond
	 * shortcut can falsely fail a healthy indirect transaction. */
	for (port = 0; port < XPON_MAX_GEM_PORTS; port++) {
		ret = xpon_set_gem(xpon, port, false, false);
		if (ret)
			return ret;
	}
	memset(xpon->gem, 0, sizeof(*xpon->gem) * XPON_MAX_GEM_PORTS);
	xpon_clear_aes_key(xpon);
	return xpon_set_omci_gem(xpon, 0, false);
}

static int
xpon_restore_config_port_locked(struct airoha_xpon *xpon, u16 port,
				const struct airoha_xpon_tcont *tcont,
				const struct airoha_xpon_gem *gem,
				u16 omci_port, bool omci_valid)
{
	int first_error = 0;
	int ret;

	/* Remove the candidate selector first, then restore its dependencies and
	 * finally republish the old selector.  Preserve the first undo failure but
	 * attempt every step so the caller can decide whether a full reset is
	 * required. */
	ret = xpon_set_omci_gem(xpon, 0, false);
	if (ret && !first_error)
		first_error = ret;
	ret = xpon_set_gem(xpon, port, gem->valid, gem->encrypted);
	if (ret && !first_error)
		first_error = ret;
	xpon->gem[port].encryption_requested = gem->encryption_requested;
	ret = xpon_set_tcont(xpon, 0, tcont->valid, tcont->alloc_id);
	if (ret && !first_error)
		first_error = ret;
	if (omci_valid) {
		ret = xpon_set_omci_gem(xpon, omci_port, true);
		if (ret && !first_error)
			first_error = ret;
	}

	return first_error;
}

static void xpon_ploam_table_fault_locked(struct airoha_xpon *xpon, int error)
{
	int reset_ret;

	xpon_optical_monitor_stop_locked(xpon);
	xpon_inhibit_upstream_locked(xpon, true);
	reset_ret = xpon_reset_tables(xpon);
	if (reset_ret) {
		/* Hardware is no longer authoritative after a failed reset.  Clear
		 * every software-valid bit and keep the datapath fenced; recovery must
		 * start from a complete STOP/START rather than replaying stale mirrors. */
		memset(xpon->tcont, 0, sizeof(xpon->tcont));
		memset(xpon->gem, 0,
		       sizeof(*xpon->gem) * XPON_MAX_GEM_PORTS);
		xpon->omci_gem_port = 0;
		xpon->omci_gem_valid = false;
	}
	xpon->service_fenced = true;
	xpon->reconcile_required = true;
	xpon_los_monitor_stop_locked(xpon);
	xpon->active = false;
	xpon_update_carrier_locked(xpon);
	xpon_set_state(xpon, AIROHA_XPON_FAULT);
	dev_err_ratelimited(xpon->dev,
			    "PLOAM table rollback failed: %d (reset %d)\n",
			    error, reset_ret);
}

static int xpon_restart_activation(struct airoha_xpon *xpon)
{
	int inhibit_ret, ret;

	/* A deactivate request returns the ONU to O1, not to a usable O5 state.
	 * Clear the valid ONU-ID, equalisation enable and every OLT-owned table
	 * before accepting a new activation sequence. */
	inhibit_ret = xpon_inhibit_upstream_locked(xpon, true);
	xpon_clear_onu_id(xpon);
	xpon->ber_interval_ms = 0;
	cancel_delayed_work(&xpon->ber_work);
	xpon->onu_id = 0xff;
	xpon->eqd_reference = 0;
	xpon->eqd_valid = false;
	xpon_program_eqd(xpon, 0);
	ret = xpon_graph_reset_locked(xpon);
	if (ret) {
		xpon->service_fenced = true;
		xpon_update_carrier_locked(xpon);
		return ret;
	}
	if (inhibit_ret) {
		xpon->service_fenced = true;
		xpon_update_carrier_locked(xpon);
		return inhibit_ret;
	}
	xpon->activation_epoch++;
	if (!xpon->activation_epoch)
		xpon->activation_epoch++;
	xpon->last_ploam_valid = false;
	xpon->last_ploam_response_sent = false;
	xpon->service_fenced = true;
	xpon->reconcile_required = true;
	xpon->lof_asserted = false;
	ret = xpon_reset_tables(xpon);
	if (ret)
		return ret;
	/* The serial-number generator is needed again in O3, but BEN and DCL
	 * remain closed until a fresh Upstream_Overhead message is accepted. */
	xpon_set_serial_message(xpon, true);
	xpon_set_state(xpon, AIROHA_XPON_O1);
	return 0;
}

static bool xpon_is_o5(const struct airoha_xpon *xpon)
{
	return xpon->active && xpon->state == AIROHA_XPON_O5;
}

static struct airoha_xpon *xpon_from_netdev(struct net_device *dev)
{
	struct airoha_xpon_service_priv *priv = netdev_priv(dev);

	return priv->xpon;
}

static u32 xpon_endpoint_from_netdev(struct net_device *dev)
{
	struct airoha_xpon_service_priv *priv = netdev_priv(dev);

	return priv->endpoint_id;
}

static bool xpon_omci_wire_valid(const struct sk_buff *skb)
{
	const u8 *data = skb->data;
	u16 payload;

	if (skb->len < 4)
		return false;
	if (data[3] == XPON_OMCI_DEVICE_BASELINE)
		return skb->len == XPON_OMCI_BASELINE_LENGTH;
	if (data[3] != XPON_OMCI_DEVICE_EXTENDED ||
	    skb->len < XPON_OMCI_EXTENDED_HEADER)
		return false;
	payload = get_unaligned_be16(data + 8);
	return skb->len == XPON_OMCI_EXTENDED_HEADER + payload;
}

struct xpon_frame_key {
	struct {
		u16 vid;
		u8 pbit;
		u8 dei;
		__be16 proto;
	} tag[2];
	__be16 ethertype;
	u8 tag_count;
	u8 dscp;
	u8 dscp_valid;
};

static int xpon_frame_key(const struct sk_buff *skb, struct xpon_frame_key *key)
{
	unsigned int offset = offsetof(struct ethhdr, h_proto);
	__be16 protocol;
	u8 index = 0;

	memset(key, 0, sizeof(*key));
	if (skb->len < ETH_HLEN)
		return -EINVAL;
	if (skb_vlan_tag_present(skb)) {
		u16 tci = skb_vlan_tag_get(skb);

		key->tag[index].proto = skb->vlan_proto;
		key->tag[index].vid = tci & VLAN_VID_MASK;
		key->tag[index].pbit =
			(tci & VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT;
		key->tag[index].dei = !!(tci & VLAN_CFI_MASK);
		index++;
	}
	if (skb_copy_bits(skb, offset, &protocol, sizeof(protocol)))
		return -EINVAL;
	while (eth_type_vlan(protocol) && index < ARRAY_SIZE(key->tag)) {
		struct vlan_hdr header;

		if (skb_copy_bits(skb, offset + sizeof(protocol), &header,
				  sizeof(header)))
			return -EINVAL;
		key->tag[index].proto = protocol;
		key->tag[index].vid =
			ntohs(header.h_vlan_TCI) & VLAN_VID_MASK;
		key->tag[index].pbit =
			(ntohs(header.h_vlan_TCI) & VLAN_PRIO_MASK) >>
			VLAN_PRIO_SHIFT;
		key->tag[index].dei =
			!!(ntohs(header.h_vlan_TCI) & VLAN_CFI_MASK);
		protocol = header.h_vlan_encapsulated_proto;
		offset += VLAN_HLEN;
		index++;
	}
	/* More than two tags are outside the v4 contract and are never treated
	 * as a two-tag match by truncation. */
	if (eth_type_vlan(protocol))
		return -E2BIG;
	key->tag_count = index;
	key->ethertype = protocol;
	if (protocol == htons(ETH_P_IP)) {
		u8 ip[2];

		if (!skb_copy_bits(skb, offset + sizeof(protocol), ip,
				   sizeof(ip)) && (ip[0] >> 4) == 4) {
			key->dscp = ip[1] >> 2;
			key->dscp_valid = 1;
		}
	} else if (protocol == htons(ETH_P_IPV6)) {
		u8 ip[2];

		if (!skb_copy_bits(skb, offset + sizeof(protocol), ip,
				   sizeof(ip)) && (ip[0] >> 4) == 6) {
			key->dscp = ((ip[0] & 0x0f) << 2) | (ip[1] >> 6);
			key->dscp_valid = 1;
		}
	} else if (protocol == htons(ETH_P_PPP_SES)) {
		/* PPPoE session header (6), two-byte PPP protocol and the first two
		 * IP octets.  DSCP mapping must remain useful after a VEIP is handed
		 * to pppd; discovery/control frames deliberately have no DSCP key. */
		u8 session[10];
		u16 ppp_protocol;

		if (!skb_copy_bits(skb, offset + sizeof(protocol), session,
				   sizeof(session)) &&
		    (session[0] >> 4) == 1 && (session[0] & 0x0f) == 1 &&
		    session[1] == 0 && get_unaligned_be16(session + 4) >= 4) {
			ppp_protocol = get_unaligned_be16(session + 6);
			if (ppp_protocol == 0x0021 && (session[8] >> 4) == 4) {
				key->dscp = session[9] >> 2;
				key->dscp_valid = 1;
			} else if (ppp_protocol == 0x0057 &&
				   (session[8] >> 4) == 6) {
				key->dscp = ((session[8] & 0x0f) << 2) |
					(session[9] >> 6);
				key->dscp_valid = 1;
			}
		}
	}
	return 0;
}

static bool xpon_tag_matches(const struct airoha_xpon_vlan_tag *match,
			     const struct xpon_frame_key *key, u8 index)
{
	const typeof(key->tag[0]) *tag = &key->tag[index];

	if (match->vid != AIROHA_XPON_VID_ANY && match->vid != tag->vid)
		return false;
	if (match->pbit != XPON_V4_PBIT_ANY &&
	    match->pbit != tag->pbit)
		return false;
	if (match->dei <= 1 && match->dei != tag->dei)
		return false;
	switch (match->tpid_mode) {
	case AIROHA_XPON_TPID_DONT_CARE:
	case AIROHA_XPON_TPID_INPUT:
		break;
	case AIROHA_XPON_TPID_8100:
		if (tag->proto != htons(ETH_P_8021Q))
			return false;
		break;
	case AIROHA_XPON_TPID_INPUT_DEI_0:
		if (tag->dei)
			return false;
		break;
	case AIROHA_XPON_TPID_INPUT_DEI_1:
		if (!tag->dei)
			return false;
		break;
	default:
		return false;
	}
	return true;
}

static bool xpon_extended_matches(const struct sk_buff *skb,
				  const struct xpon_frame_key *key, u8 criteria)
{
	unsigned int payload_tags = key->tag_count -
		(skb_vlan_tag_present(skb) ? 1 : 0);
	unsigned int offset = ETH_HLEN + payload_tags * VLAN_HLEN;
	__be16 ports[2];
	u8 header[40];

	if (!criteria)
		return true;
	if (criteria == 1 && key->ethertype == htons(ETH_P_IP)) {
		unsigned int ihl;

		if (skb_copy_bits(skb, offset, header, 20) ||
		    (header[0] >> 4) != 4 || header[9] != IPPROTO_UDP)
			return false;
		ihl = (header[0] & 0x0f) * 4;
		if (ihl < 20 || skb_copy_bits(skb, offset + ihl, ports,
					      sizeof(ports)))
			return false;
		return (ntohs(ports[0]) == 67 && ntohs(ports[1]) == 68) ||
		       (ntohs(ports[0]) == 68 && ntohs(ports[1]) == 67);
	}
	if (criteria == 2 && key->ethertype == htons(ETH_P_IPV6)) {
		if (skb_copy_bits(skb, offset, header, sizeof(header)) ||
		    (header[0] >> 4) != 6 || header[6] != IPPROTO_UDP ||
		    skb_copy_bits(skb, offset + sizeof(header), ports,
				  sizeof(ports)))
			return false;
		return (ntohs(ports[0]) == 546 && ntohs(ports[1]) == 547) ||
		       (ntohs(ports[0]) == 547 && ntohs(ports[1]) == 546);
	}
	return false;
}

static bool xpon_rule_matches(const struct airoha_xpon_service_rule *rule,
			      const struct sk_buff *skb,
			      const struct xpon_frame_key *key)
{
	const struct airoha_xpon_match *match = &rule->match;

	if (match->tag_count != AIROHA_XPON_TAGS_ANY &&
	    match->tag_count != key->tag_count)
		return false;
	if (match->ethertype &&
	    match->ethertype != ntohs(key->ethertype))
		return false;
	if (match->dscp_mask &&
	    (!key->dscp_valid || !(match->dscp_mask & BIT_ULL(key->dscp))))
		return false;
	if (match->dscp_non_ip && key->dscp_valid)
		return false;
	if (!xpon_extended_matches(skb, key, match->extended_criteria))
		return false;
	if (match->tag_count == AIROHA_XPON_TAGS_ANY)
		return true;
	if (key->tag_count == 1 &&
	    !xpon_tag_matches(&match->inner, key, 0))
		return false;
	if (key->tag_count > 1 &&
	    !xpon_tag_matches(&match->outer, key, 0))
		return false;
	if (key->tag_count && rule->transform.input_tpid &&
	    (key->tag_count == 1 ? match->inner.tpid_mode :
	     match->outer.tpid_mode) >= AIROHA_XPON_TPID_INPUT &&
	    (key->tag_count == 1 ? match->inner.tpid_mode :
	     match->outer.tpid_mode) <= AIROHA_XPON_TPID_INPUT_DEI_1 &&
	    key->tag[0].proto != htons(rule->transform.input_tpid))
		return false;
	if (key->tag_count > 1 &&
	    !xpon_tag_matches(&match->inner, key, 1))
		return false;
	if (key->tag_count > 1 && rule->transform.input_tpid &&
	    match->inner.tpid_mode >= AIROHA_XPON_TPID_INPUT &&
	    match->inner.tpid_mode <= AIROHA_XPON_TPID_INPUT_DEI_1 &&
	    key->tag[1].proto != htons(rule->transform.input_tpid))
		return false;
	return true;
}

static const struct airoha_xpon_service_rule *
xpon_lookup_upstream(const struct airoha_xpon_service_graph *graph,
		     u32 endpoint_id, const struct sk_buff *skb,
		     const struct xpon_frame_key *key)
{
	const struct airoha_xpon_service_rule *best = NULL;
	u16 index;

	if (!graph)
		return NULL;
	for (index = 0; index < graph->rule_count; index++) {
		const struct airoha_xpon_service_rule *rule = &graph->rule[index];

		if (!(rule->direction & AIROHA_XPON_SERVICE_UPSTREAM) ||
		    rule->endpoint_id != endpoint_id ||
		    !xpon_rule_matches(rule, skb, key))
			continue;
		if (!best || rule->match.precedence < best->match.precedence)
			best = rule;
		else if (rule->match.precedence == best->match.precedence)
			return NULL;
	}
	return best;
}

static const struct airoha_xpon_service_endpoint *
xpon_graph_find_endpoint_const(const struct airoha_xpon_service_graph *graph,
			       u32 id)
{
	u16 index;

	if (!graph)
		return NULL;
	for (index = 0; index < graph->endpoint_count; index++)
		if (graph->endpoint[index].id == id)
			return &graph->endpoint[index];
	return NULL;
}

static const struct airoha_xpon_vlan_tag *
xpon_match_tag_at(const struct airoha_xpon_match *match, u8 index)
{
	if (match->tag_count == AIROHA_XPON_TAGS_SINGLE)
		return index ? NULL : &match->inner;
	if (match->tag_count != AIROHA_XPON_TAGS_DOUBLE)
		return NULL;
	return index ? &match->inner : &match->outer;
}

#define XPON_DS_MATCH_VID	BIT(0)
#define XPON_DS_MATCH_PBIT	BIT(1)
#define XPON_DS_MATCH_DEI	BIT(2)
#define XPON_DS_MATCH_TPID	BIT(3)
#define XPON_DS_MATCH_ALL	(XPON_DS_MATCH_VID | XPON_DS_MATCH_PBIT | \
				 XPON_DS_MATCH_DEI | XPON_DS_MATCH_TPID)

static u8 xpon_downstream_match_mask(u8 mode)
{
	switch (mode) {
	case AIROHA_XPON_DOWNSTREAM_INVERSE:
		return XPON_DS_MATCH_ALL;
	case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_PBIT_FORWARD:
	case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_PBIT_DISCARD:
		return XPON_DS_MATCH_VID | XPON_DS_MATCH_PBIT;
	case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_FORWARD:
	case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_DISCARD:
		return XPON_DS_MATCH_VID;
	case AIROHA_XPON_DOWNSTREAM_INVERSE_PBIT_FORWARD:
	case AIROHA_XPON_DOWNSTREAM_INVERSE_PBIT_DISCARD:
		return XPON_DS_MATCH_PBIT;
	default:
		return 0;
	}
}

static bool
xpon_tag_matches_downstream(const struct airoha_xpon_vlan_tag *match,
			    const struct xpon_frame_key *wire, u8 index,
			    u8 mask)
{
	const typeof(wire->tag[0]) *tag = &wire->tag[index];

	if ((mask & XPON_DS_MATCH_VID) &&
	    match->vid != AIROHA_XPON_VID_ANY && match->vid != tag->vid)
		return false;
	if ((mask & XPON_DS_MATCH_PBIT) &&
	    match->pbit != XPON_V4_PBIT_ANY && match->pbit != tag->pbit)
		return false;
	if ((mask & XPON_DS_MATCH_DEI) &&
	    match->dei <= 1 && match->dei != tag->dei)
		return false;
	if (!(mask & XPON_DS_MATCH_TPID))
		return true;
	switch (match->tpid_mode) {
	case AIROHA_XPON_TPID_DONT_CARE:
	case AIROHA_XPON_TPID_INPUT:
		return true;
	case AIROHA_XPON_TPID_8100:
		return tag->proto == htons(ETH_P_8021Q);
	case AIROHA_XPON_TPID_INPUT_DEI_0:
		return !tag->dei;
	case AIROHA_XPON_TPID_INPUT_DEI_1:
		return tag->dei;
	default:
		return false;
	}
}

static bool
xpon_added_tag_matches(const struct airoha_xpon_vlan_tag *tag,
		       const struct airoha_xpon_transform *transform,
		       const struct xpon_frame_key *wire, u8 index, u8 mask)
{
	const typeof(wire->tag[0]) *actual = &wire->tag[index];

	/* COPY/FROM-DSCP values depend on the removed subscriber-side tag and
	 * cannot narrow the downstream wire classifier.  Concrete values do. */
	if ((mask & XPON_DS_MATCH_VID) &&
	    tag->vid <= VLAN_VID_MASK && tag->vid != actual->vid)
		return false;
	if ((mask & XPON_DS_MATCH_PBIT) &&
	    tag->pbit <= 7 && tag->pbit != actual->pbit)
		return false;
	if ((mask & XPON_DS_MATCH_DEI) &&
	    tag->dei <= 1 && tag->dei != actual->dei)
		return false;
	if (!(mask & XPON_DS_MATCH_TPID))
		return true;
	if (transform->output_tpid &&
	    actual->proto != htons(transform->output_tpid))
		return false;
	if (!transform->output_tpid &&
	    tag->tpid_mode == AIROHA_XPON_TPID_8100 &&
	    actual->proto != htons(ETH_P_8021Q))
		return false;
	return true;
}

static bool
xpon_downstream_rule_matches(const struct airoha_xpon_service_rule *rule,
			     const struct sk_buff *skb,
			     const struct xpon_frame_key *wire)
{
	const struct airoha_xpon_transform *transform = &rule->transform;
	const struct airoha_xpon_match *match = &rule->match;
	u8 mask = xpon_downstream_match_mask(transform->downstream_mode);
	u8 expected, input_index, wire_index = 0;

	if (!mask)
		return transform->downstream_mode ==
			AIROHA_XPON_DOWNSTREAM_TRANSPARENT ||
		       transform->downstream_mode ==
			AIROHA_XPON_DOWNSTREAM_STRIP_OUTER;
	if (match->tag_count == AIROHA_XPON_TAGS_ANY)
		return true;
	expected = match->tag_count - transform->remove_tags +
		   transform->add_tags;
	if (wire->tag_count != expected ||
	    (match->ethertype &&
	     match->ethertype != ntohs(wire->ethertype)) ||
	    !xpon_extended_matches(skb, wire, match->extended_criteria))
		return false;
	if (transform->add_tags == 2 &&
	    !xpon_added_tag_matches(&transform->outer, transform, wire,
				    wire_index++, mask))
		return false;
	if (transform->add_tags &&
	    !xpon_added_tag_matches(&transform->inner, transform, wire,
				    wire_index++, mask))
		return false;
	for (input_index = transform->remove_tags;
	     input_index < match->tag_count; input_index++, wire_index++) {
		const struct airoha_xpon_vlan_tag *tag =
			xpon_match_tag_at(match, input_index);

		if (!tag || !xpon_tag_matches_downstream(tag, wire, wire_index,
							 mask))
			return false;
	}
	return true;
}

static const struct airoha_xpon_service_rule *
xpon_lookup_downstream(const struct airoha_xpon_service_graph *graph, u16 gem,
		       const struct sk_buff *skb,
		       const struct xpon_frame_key *key, bool *matched)
{
	const struct airoha_xpon_service_rule *best = NULL;
	const struct airoha_xpon_service_rule *fallback = NULL;
	u16 index;

	*matched = false;
	if (!graph)
		return NULL;
	for (index = 0; index < graph->rule_count; index++) {
		const struct airoha_xpon_service_rule *rule = &graph->rule[index];

		if (!(rule->direction & AIROHA_XPON_SERVICE_DOWNSTREAM) ||
		    rule->gem_port != gem)
			continue;
		if (rule->transform.flags & XPON_TRANSFORM_FLAG_DEFAULT) {
			/* A default row is an explicit class-84 unmatched policy,
			 * never another best-effort classifier.  Validation rejects
			 * duplicates, but keep runtime lookup fail-closed as well.
			 */
			if (fallback)
				return NULL;
			fallback = rule;
			continue;
		}
		if (!xpon_downstream_rule_matches(rule, skb, key))
			continue;
		if (!best || rule->match.precedence < best->match.precedence)
			best = rule;
		else if (rule->match.precedence == best->match.precedence)
			return NULL;
	}
	if (best) {
		*matched = true;
		return best;
	}
	if (!fallback)
		return NULL;
	if (fallback->transform.flags & XPON_TRANSFORM_FLAG_DISCARD)
		return fallback;
	switch (fallback->transform.downstream_mode) {
	case AIROHA_XPON_DOWNSTREAM_TRANSPARENT:
	case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_PBIT_FORWARD:
	case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_FORWARD:
	case AIROHA_XPON_DOWNSTREAM_INVERSE_PBIT_FORWARD:
	case AIROHA_XPON_DOWNSTREAM_STRIP_OUTER:
		return fallback;
	default:
		return NULL;
	}
}

static int xpon_materialize_vlan(struct sk_buff **pskb)
{
	struct sk_buff *skb = *pskb;

	if (!skb_vlan_tag_present(skb))
		return 0;
	skb = __vlan_hwaccel_push_inside(skb);
	if (!skb) {
		*pskb = NULL;
		return -ENOMEM;
	}
	*pskb = skb;
	return 0;
}

static u16 xpon_resolve_vid(u16 requested, const struct xpon_frame_key *input)
{
	if (requested == AIROHA_XPON_VID_COPY_OUTER && input->tag_count)
		return input->tag[0].vid;
	if (requested == AIROHA_XPON_VID_COPY_INNER && input->tag_count)
		return input->tag[input->tag_count - 1].vid;
	return requested;
}

static u8 xpon_resolve_pbit(u8 requested, const struct xpon_frame_key *input)
{
	if (requested == AIROHA_XPON_PBIT_COPY_OUTER && input->tag_count)
		return input->tag[0].pbit;
	if (requested == AIROHA_XPON_PBIT_COPY_INNER && input->tag_count)
		return input->tag[input->tag_count - 1].pbit;
	return requested;
}

static int xpon_push_tag(struct sk_buff *skb,
			 const struct airoha_xpon_vlan_tag *tag,
			 const struct xpon_frame_key *input, __be16 default_tpid)
{
	u16 vid = xpon_resolve_vid(tag->vid, input);
	u8 pbit = xpon_resolve_pbit(tag->pbit, input);
	__be16 tpid = default_tpid;
	u16 tci;
	u8 dei = tag->dei <= 1 ? tag->dei : 0;

	if (vid >= VLAN_N_VID || pbit > 7)
		return -EOPNOTSUPP;
	if (!tpid)
		tpid = htons(ETH_P_8021Q);
	if (tag->tpid_mode == AIROHA_XPON_TPID_8100)
		tpid = htons(ETH_P_8021Q);
	else if (tag->tpid_mode >= AIROHA_XPON_TPID_INPUT &&
		 tag->tpid_mode <= AIROHA_XPON_TPID_INPUT_DEI_1 &&
		 input->tag_count)
		tpid = input->tag[0].proto;
	else if (tag->tpid_mode == AIROHA_XPON_TPID_COPY_OUTER &&
		 input->tag_count)
		tpid = input->tag[0].proto;
	else if (tag->tpid_mode == AIROHA_XPON_TPID_COPY_INNER &&
		 input->tag_count)
		tpid = input->tag[input->tag_count - 1].proto;
	else if (tag->tpid_mode == 10 && input->tag_count)
		tpid = input->tag[input->tag_count - 1].proto;
	else if (tag->tpid_mode == 11 && input->tag_count)
		tpid = input->tag[0].proto;
	if ((tag->tpid_mode == 10 || tag->tpid_mode == 11) &&
	    input->tag_count) {
		u8 source = tag->tpid_mode == 10 ?
			input->tag_count - 1 : 0;

		if (input->tag_count > source)
			dei = input->tag[source].dei;
	} else if (tag->tpid_mode == 14) {
		dei = 0;
	} else if (tag->tpid_mode == 15) {
		dei = 1;
	} else if (tag->dei == 2 && input->tag_count) {
		u8 source = (tag->vid == AIROHA_XPON_VID_COPY_INNER ||
			     tag->pbit == AIROHA_XPON_PBIT_COPY_INNER) ?
			input->tag_count - 1 : 0;

		if (input->tag_count > source)
			dei = input->tag[source].dei;
	}
	tci = vid | (pbit << VLAN_PRIO_SHIFT) |
		(dei ? VLAN_CFI_MASK : 0);
	return skb_vlan_push(skb, tpid, tci);
}

static int xpon_apply_forward_transform(struct sk_buff **pskb,
	const struct airoha_xpon_service_rule *rule,
	const struct xpon_frame_key *input)
{
	const struct airoha_xpon_transform *transform = &rule->transform;
	struct sk_buff *skb = *pskb;
	int index, ret;
	__be16 tpid;

	if (transform->flags & XPON_TRANSFORM_FLAG_DISCARD)
		return -EPERM;
	ret = xpon_materialize_vlan(&skb);
	if (ret) {
		*pskb = skb;
		return ret;
	}
	*pskb = skb;
	for (index = 0; index < transform->remove_tags; index++) {
		ret = skb_vlan_pop(skb);
		if (ret)
			return ret;
	}
	tpid = transform->output_tpid ? htons(transform->output_tpid) :
		htons(ETH_P_8021Q);
	if (transform->add_tags == 2) {
		ret = xpon_push_tag(skb, &transform->inner, input, tpid);
		if (ret)
			return ret;
		ret = xpon_push_tag(skb, &transform->outer, input, tpid);
		if (ret)
			return ret;
	} else if (transform->add_tags == 1) {
		ret = xpon_push_tag(skb, &transform->inner, input, tpid);
		if (ret)
			return ret;
	}
	ret = xpon_materialize_vlan(&skb);
	if (ret) {
		*pskb = skb;
		return ret;
	}
	*pskb = skb;
	return 0;
}

static int xpon_apply_inverse_transform(struct sk_buff **pskb,
	const struct airoha_xpon_service_rule *rule,
	const struct xpon_frame_key *wire, bool matched)
{
	const struct airoha_xpon_transform *transform = &rule->transform;
	struct sk_buff *skb = *pskb;
	int index, ret;
	__be16 tpid;

	if (transform->flags & XPON_TRANSFORM_FLAG_DISCARD)
		return -EPERM;
	if (!matched) {
		switch (transform->downstream_mode) {
		case AIROHA_XPON_DOWNSTREAM_TRANSPARENT:
		case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_PBIT_FORWARD:
		case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_FORWARD:
		case AIROHA_XPON_DOWNSTREAM_INVERSE_PBIT_FORWARD:
			return 0;
		case AIROHA_XPON_DOWNSTREAM_STRIP_OUTER:
			break;
		default:
			return -EPERM;
		}
	}
	switch (transform->downstream_mode) {
	case AIROHA_XPON_DOWNSTREAM_TRANSPARENT:
		return 0;
	case AIROHA_XPON_DOWNSTREAM_DISCARD:
		return -EPERM;
	case AIROHA_XPON_DOWNSTREAM_STRIP_OUTER:
		if (!wire->tag_count)
			return 0;
		ret = xpon_materialize_vlan(&skb);
		*pskb = skb;
		if (ret)
			return ret;
		ret = skb_vlan_pop(skb);
		if (!ret)
			*pskb = skb;
		return ret;
	default:
		break;
	}
	ret = xpon_materialize_vlan(&skb);
	if (ret) {
		*pskb = skb;
		return ret;
	}
	*pskb = skb;
	for (index = 0; index < transform->add_tags; index++) {
		ret = skb_vlan_pop(skb);
		if (ret)
			goto inverse_failed;
	}
	tpid = transform->input_tpid ? htons(transform->input_tpid) :
		htons(ETH_P_8021Q);
	/* Upstream removes outer tags.  The tags which remained on the frame
	 * are already present after removing the OLT-side additions; restore
	 * only the removed prefix, in reverse push order. */
	for (index = transform->remove_tags - 1; index >= 0; index--) {
		const struct airoha_xpon_vlan_tag *tag =
			xpon_match_tag_at(&rule->match, index);

		if (!tag) {
			ret = -EINVAL;
			goto inverse_failed;
		}
		ret = xpon_push_tag(skb, tag, wire, tpid);
		if (ret)
			goto inverse_failed;
	}
	ret = xpon_materialize_vlan(&skb);
	if (ret)
		goto inverse_failed;
	*pskb = skb;
	return 0;

inverse_failed:
	/* Never forward a partially transformed frame.  Modes 2--4 are accepted
	 * only for transforms which need no removed-tag reconstruction, so an
	 * error here denotes a malformed wire frame and is fail-closed. */
	*pskb = skb;
	return ret;
}

static netdev_tx_t xpon_omci_xmit(struct sk_buff *skb,
				  struct net_device *dev)
{
	struct airoha_xpon *xpon = xpon_from_netdev(dev);
	struct airoha_xpon_qdma_tx metadata = {
		.channel = 0,
		.queue = 0,
		.meter = AIROHA_XPON_QDMA_METER_NONE,
		.omci = true,
	};
	u16 gem;
	netdev_tx_t ret;

	if (unlikely(!READ_ONCE(xpon->active) ||
		     READ_ONCE(xpon->state) != AIROHA_XPON_O5 ||
		     READ_ONCE(xpon->qdma_fault) ||
		     !READ_ONCE(xpon->omci_gem_valid) ||
		     !xpon_omci_wire_valid(skb)))
		goto drop;
	gem = READ_ONCE(xpon->omci_gem_port);
	metadata.gem_port = gem;
	skb_set_queue_mapping(skb, 0);
	ret = airoha_xpon_qdma_xmit(xpon->qdma, skb, &metadata);
	if (ret == NETDEV_TX_OK) {
		spin_lock(&xpon->stats_lock);
		xpon->stats.omci_tx_packets++;
		spin_unlock(&xpon->stats_lock);
	}
	return ret;
drop:
	spin_lock(&xpon->stats_lock);
	xpon->stats.tx_drops++;
	spin_unlock(&xpon->stats_lock);
	if (skb)
		dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static netdev_tx_t xpon_data_xmit(struct sk_buff *skb,
				  struct net_device *dev)
{
	struct airoha_xpon *xpon = xpon_from_netdev(dev);
	struct sk_buff *tx_skb = NULL;
	const struct airoha_xpon_service_endpoint *endpoint;
	const struct airoha_xpon_service_rule *rule;
	struct airoha_xpon_service_rule selected;
	struct airoha_xpon_qdma_tx metadata;
	const struct airoha_xpon_service_graph *graph;
	struct xpon_frame_key key;
	u32 endpoint_id = xpon_endpoint_from_netdev(dev);
	int err;
	netdev_tx_t ret;

	if (unlikely(!READ_ONCE(xpon->active) ||
		     READ_ONCE(xpon->state) != AIROHA_XPON_O5 ||
		     READ_ONCE(xpon->service_fenced) ||
		     READ_ONCE(xpon->qdma_fault) ||
		     READ_ONCE(xpon->reconcile_required)))
		goto drop;
	err = xpon_frame_key(skb, &key);
	if (err)
		goto drop;
	rcu_read_lock();
	/* Pair with xpon_quiesce_data_locked(): a transmitter which entered
	 * before the fence remains inside this read-side section until its QDMA
	 * descriptor is published, while a later transmitter observes the fence
	 * here and cannot enqueue against an obsolete graph.
	 */
	if (unlikely(READ_ONCE(xpon->service_fenced) ||
		     READ_ONCE(xpon->qdma_fault) ||
		     READ_ONCE(xpon->reconcile_required)))
		goto out_unlock_drop;
	graph = rcu_dereference(xpon->graph);
	/* The aggregate "pon" device has no owner and is intentionally unable
	 * to transmit data.  Only an endpoint service netdev can select a GEM. */
	endpoint = endpoint_id ?
		xpon_graph_find_endpoint_const(graph, endpoint_id) : NULL;
	/* Carrier state is advisory, not an authorization boundary.  Enforce the
	 * OMCI administrative lock in the TX classifier itself so a raw/stale
	 * caller cannot bypass a locked PPTP or VEIP endpoint. */
	if (!endpoint || READ_ONCE(endpoint->administrative_state))
		goto out_unlock_drop;
	rule = endpoint_id ?
		xpon_lookup_upstream(graph, endpoint_id, skb, &key) : NULL;
	if (!rule || !READ_ONCE(xpon->gem[rule->gem_port].valid) ||
	    rule->channel >= XPON_MAX_TCONTS ||
	    !READ_ONCE(xpon->tcont[rule->channel].valid) ||
	    READ_ONCE(xpon->tcont[rule->channel].alloc_id) != rule->alloc_id) {
		rcu_read_unlock();
		goto drop;
	}
	selected = *rule;
	metadata.gem_port = selected.gem_port;
	metadata.channel = selected.channel;
	metadata.queue = selected.queue;
	metadata.meter = selected.meter;
	metadata.omci = false;
	/* ndo_start_xmit() must leave the caller-owned skb byte-for-byte intact
	 * when QDMA returns NETDEV_TX_BUSY.  VLAN materialization/pop/push can
	 * reallocate or consume its input, so perform the wire transform on a
	 * private working skb and give QDMA ownership only after it can enqueue.
	 */
	tx_skb = skb_copy(skb, GFP_ATOMIC);
	if (!tx_skb)
		goto out_unlock_drop;
	skb_set_queue_mapping(tx_skb, selected.queue);
	err = xpon_apply_forward_transform(&tx_skb, &selected, &key);
	if (err)
		goto out_unlock_drop;
	ret = airoha_xpon_qdma_xmit(xpon->qdma, tx_skb, &metadata);
	rcu_read_unlock();
	if (ret == NETDEV_TX_BUSY) {
		/* QDMA did not consume tx_skb.  Drop only the private transformed
		 * copy; the networking core will retry the untouched original skb. */
		dev_kfree_skb_any(tx_skb);
		return NETDEV_TX_BUSY;
	}
	/* NETDEV_TX_OK means QDMA either queued or consumed tx_skb on a terminal
	 * error.  In both cases the original is now ours to consume exactly once. */
	dev_kfree_skb_any(skb);
	if (ret == NETDEV_TX_OK) {
		spin_lock(&xpon->stats_lock);
		xpon->stats.pon_tx_packets++;
		spin_unlock(&xpon->stats_lock);
	}
	return ret;
out_unlock_drop:
	rcu_read_unlock();
	if (tx_skb)
		dev_kfree_skb_any(tx_skb);
drop:
	spin_lock(&xpon->stats_lock);
	xpon->stats.tx_drops++;
	spin_unlock(&xpon->stats_lock);
	if (skb)
		dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static int xpon_netdev_open(struct net_device *dev)
{
	struct airoha_xpon *xpon = xpon_from_netdev(dev);
	int ret;

	ret = airoha_xpon_qdma_enable(xpon->qdma);
	if (ret)
		return ret;
	netif_start_queue(dev);
	return 0;
}

static int xpon_netdev_stop(struct net_device *dev)
{
	struct airoha_xpon *xpon = xpon_from_netdev(dev);

	netif_stop_queue(dev);
	airoha_xpon_qdma_disable(xpon->qdma);
	return 0;
}

static const struct net_device_ops xpon_omci_netdev_ops = {
	.ndo_open = xpon_netdev_open,
	.ndo_stop = xpon_netdev_stop,
	.ndo_start_xmit = xpon_omci_xmit,
};

static const struct net_device_ops xpon_data_netdev_ops = {
	.ndo_open = xpon_netdev_open,
	.ndo_stop = xpon_netdev_stop,
	.ndo_start_xmit = xpon_data_xmit,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};

static struct airoha_xpon_service_endpoint *
xpon_graph_find_endpoint(struct airoha_xpon_service_graph *graph, u32 id)
{
	u16 index;

	for (index = 0; index < graph->endpoint_count; index++)
		if (graph->endpoint[index].id == id)
			return &graph->endpoint[index];
	return NULL;
}

static int
xpon_endpoint_register(struct airoha_xpon *xpon,
		       struct airoha_xpon_service_endpoint *endpoint)
{
	struct airoha_xpon_service_priv *priv;
	struct net_device *dev;
	int ret;

	dev = alloc_etherdev_mqs(sizeof(*priv), 8, 1);
	if (!dev)
		return -ENOMEM;
	priv = netdev_priv(dev);
	priv->xpon = xpon;
	priv->endpoint_id = endpoint->id;
	snprintf(dev->name, IFNAMSIZ, "xps%08x", endpoint->id);
	dev->netdev_ops = &xpon_data_netdev_ops;
	dev->min_mtu = ETH_MIN_MTU;
	dev->max_mtu = 2000;
	dev->mtu = 2000;
	SET_NETDEV_DEV(dev, xpon->dev);
	eth_hw_addr_set(dev, xpon->pon_dev->dev_addr);
	netif_carrier_off(dev);
	ret = register_netdev(dev);
	if (ret) {
		free_netdev(dev);
		return ret;
	}
	endpoint->dev = dev;
	endpoint->registered = true;
	return 0;
}

static void
xpon_endpoint_unregister(struct airoha_xpon_service_endpoint *endpoint)
{
	if (!endpoint->registered || endpoint->reused || !endpoint->dev)
		return;
	unregister_netdev(endpoint->dev);
	free_netdev(endpoint->dev);
	endpoint->dev = NULL;
	endpoint->registered = false;
}

static int
xpon_graph_prepare_endpoints(struct airoha_xpon *xpon,
	const struct airoha_xpon_service_graph *old,
	struct airoha_xpon_service_graph *new)
{
	u16 index;
	int ret;

	for (index = 0; index < new->endpoint_count; index++) {
		struct airoha_xpon_service_endpoint *endpoint =
			&new->endpoint[index];
		const struct airoha_xpon_service_endpoint *previous =
			xpon_graph_find_endpoint_const(old, endpoint->id);

		if (previous) {
			if (previous->type != endpoint->type ||
			    previous->entity_id != endpoint->entity_id ||
			    previous->bridge_id != endpoint->bridge_id ||
			    previous->ani_bridge_port !=
				endpoint->ani_bridge_port ||
			    previous->uni_bridge_port !=
				endpoint->uni_bridge_port ||
			    previous->port_number != endpoint->port_number ||
			    previous->handoff_type != endpoint->handoff_type ||
			    previous->local_slot != endpoint->local_slot) {
				ret = -EEXIST;
				goto rollback;
			}
			endpoint->dev = previous->dev;
			endpoint->registered = previous->registered;
			endpoint->reused = true;
			continue;
		}
		ret = xpon_endpoint_register(xpon, endpoint);
		if (ret)
			goto rollback;
	}
	return 0;

rollback:
	while (index--)
		xpon_endpoint_unregister(&new->endpoint[index]);
	return ret;
}

static void
xpon_graph_unprepare_endpoints(struct airoha_xpon_service_graph *graph)
{
	u16 index;

	if (!graph)
		return;
	for (index = 0; index < graph->endpoint_count; index++)
		xpon_endpoint_unregister(&graph->endpoint[index]);
}

static void
xpon_graph_retire_endpoints(struct airoha_xpon_service_graph *old,
			    const struct airoha_xpon_service_graph *new)
{
	u16 index;

	if (!old)
		return;
	for (index = 0; index < old->endpoint_count; index++) {
		struct airoha_xpon_service_endpoint *endpoint =
			&old->endpoint[index];

		if (xpon_graph_find_endpoint_const(new, endpoint->id)) {
			endpoint->reused = true;
			continue;
		}
		xpon_endpoint_unregister(endpoint);
	}
}

static enum airoha_xpon_qdma_rx_result
xpon_qdma_rx(void *priv, struct sk_buff **pskb, u32 msg0, u32 msg1)
{
	struct airoha_xpon *xpon = priv;
	struct sk_buff *skb = *pskb;
	const struct airoha_xpon_service_graph *graph;
	const struct airoha_xpon_service_endpoint *endpoint;
	const struct airoha_xpon_service_rule *rule;
	struct airoha_xpon_service_rule selected;
	struct xpon_frame_key key;
	struct net_device *target;
	u16 gem = FIELD_GET(XPON_QDMA_GEM_MASK, msg0);
	bool matched;
	int ret;

	(void)msg1;
	if (unlikely(!READ_ONCE(xpon->active) ||
		     READ_ONCE(xpon->state) != AIROHA_XPON_O5))
		goto drop;
	if (msg0 & XPON_QDMA_OMCI) {
		if (!READ_ONCE(xpon->omci_gem_valid) ||
		    gem != READ_ONCE(xpon->omci_gem_port) ||
		    !xpon_omci_wire_valid(skb))
			goto drop;
		skb->dev = xpon->omci_dev;
		skb->protocol = 0;
		skb_reset_mac_header(skb);
		skb_reset_network_header(skb);
		spin_lock(&xpon->stats_lock);
		xpon->stats.omci_rx_packets++;
		spin_unlock(&xpon->stats_lock);
		return AIROHA_XPON_QDMA_RX_DELIVER;
	}
	if (unlikely(READ_ONCE(xpon->service_fenced) ||
		     READ_ONCE(xpon->qdma_fault) ||
		     READ_ONCE(xpon->reconcile_required)))
		goto drop;
	ret = xpon_frame_key(skb, &key);
	if (ret)
		goto drop;
	rcu_read_lock();
	graph = rcu_dereference(xpon->graph);
	rule = xpon_lookup_downstream(graph, gem, skb, &key, &matched);
	if (!rule)
		goto out_unlock_drop;
	endpoint = xpon_graph_find_endpoint_const(graph, rule->endpoint_id);
	if (!endpoint || !endpoint->dev ||
	    READ_ONCE(endpoint->administrative_state))
		goto out_unlock_drop;
	selected = *rule;
	target = endpoint->dev;
	rcu_read_unlock();
	if (!READ_ONCE(xpon->gem[gem].valid))
		goto drop;
	ret = xpon_apply_inverse_transform(&skb, &selected, &key, matched);
	/* VLAN materialisation follows skb_unshare() ownership semantics: it may
	 * replace the skb, or consume it and return NULL on failure.  Return the
	 * authoritative pointer to QDMA before it delivers or drops the frame. */
	*pskb = skb;
	if (ret)
		goto drop;
	skb->dev = target;
	skb->protocol = eth_type_trans(skb, target);
	spin_lock(&xpon->stats_lock);
	xpon->stats.pon_rx_packets++;
	spin_unlock(&xpon->stats_lock);
	return AIROHA_XPON_QDMA_RX_DELIVER;
out_unlock_drop:
	rcu_read_unlock();
drop:
	spin_lock(&xpon->stats_lock);
	xpon->stats.rx_drops++;
	spin_unlock(&xpon->stats_lock);
	return AIROHA_XPON_QDMA_RX_DROP;
}

static void xpon_datapath_work(struct work_struct *work)
{
	struct airoha_xpon *xpon = container_of(work, struct airoha_xpon,
						datapath_work);

	mutex_lock(&xpon->lock);
	if (READ_ONCE(xpon->reset_reconcile_pending)) {
		WRITE_ONCE(xpon->reset_reconcile_pending, false);
		xpon_preserve_graph_for_reconcile_locked(xpon);
	}
	if (xpon->dying_gasp_pending) {
		xpon->dying_gasp_pending = false;
		xpon->service_fenced = true;
		xpon_update_carrier_locked(xpon);
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_DATAPATH_FAULT,
				xpon->state, xpon->state);
	}
	if (xpon->qdma_fault) {
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_QDMA_RESET,
				xpon->state, xpon->state);
		xpon->reconcile_required = true;
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
				xpon->state, xpon->state);
	}
	mutex_unlock(&xpon->lock);
}

static void xpon_qdma_reset(void *priv)
{
	struct airoha_xpon *xpon = priv;
	const struct airoha_xpon_service_graph *graph;
	u16 index;

	WRITE_ONCE(xpon->qdma_fault, true);
	WRITE_ONCE(xpon->service_fenced, true);
	WRITE_ONCE(xpon->reset_reconcile_pending, true);
	netif_carrier_off(xpon->pon_dev);
	netif_carrier_off(xpon->omci_dev);
	netif_tx_stop_all_queues(xpon->pon_dev);
	netif_tx_stop_all_queues(xpon->omci_dev);
	rcu_read_lock();
	graph = rcu_dereference(xpon->graph);
	if (graph)
		for (index = 0; index < graph->endpoint_count; index++) {
			struct net_device *dev = graph->endpoint[index].dev;

			if (!dev)
				continue;
			netif_carrier_off(dev);
			netif_tx_stop_all_queues(dev);
		}
	rcu_read_unlock();
	spin_lock(&xpon->stats_lock);
	xpon->stats.qdma_resets++;
	spin_unlock(&xpon->stats_lock);
	schedule_work(&xpon->datapath_work);
}

static void xpon_qdma_tx_wake(void *priv, u8 queue)
{
	struct airoha_xpon *xpon = priv;
	const struct airoha_xpon_service_graph *graph;
	u16 index;

	(void)queue;
	if (READ_ONCE(xpon->qdma_fault))
		return;
	if (netif_running(xpon->omci_dev) &&
	    netif_carrier_ok(xpon->omci_dev))
		netif_tx_wake_all_queues(xpon->omci_dev);
	if (!READ_ONCE(xpon->service_fenced) &&
	    netif_running(xpon->pon_dev) &&
	    netif_carrier_ok(xpon->pon_dev))
		netif_tx_wake_all_queues(xpon->pon_dev);
	rcu_read_lock();
	graph = rcu_dereference(xpon->graph);
	if (!READ_ONCE(xpon->service_fenced) && graph)
		for (index = 0; index < graph->endpoint_count; index++) {
			struct net_device *dev = graph->endpoint[index].dev;

			if (dev && netif_running(dev) && netif_carrier_ok(dev))
				netif_tx_wake_all_queues(dev);
		}
	rcu_read_unlock();
}

static const struct airoha_xpon_qdma_ops xpon_qdma_ops = {
	.rx = xpon_qdma_rx,
	.tx_wake = xpon_qdma_tx_wake,
	.reset = xpon_qdma_reset,
};

static void xpon_update_carrier_locked(struct airoha_xpon *xpon)
{
	const struct airoha_xpon_service_graph *graph;
	bool control_up, data_up;

	if (!xpon->pon_dev || !xpon->omci_dev)
		return;
	control_up = xpon_is_o5(xpon) && xpon->omci_gem_valid &&
		!xpon->qdma_fault;
	graph = rcu_dereference_protected(xpon->graph,
					 lockdep_is_held(&xpon->lock));
	data_up = control_up && !xpon->service_fenced &&
		xpon_graph_ready_locked(xpon, graph);
	if (control_up) {
		netif_carrier_on(xpon->omci_dev);
		if (netif_running(xpon->omci_dev))
			netif_tx_wake_all_queues(xpon->omci_dev);
	} else {
		netif_carrier_off(xpon->omci_dev);
	}
	if (data_up) {
		netif_carrier_on(xpon->pon_dev);
		if (netif_running(xpon->pon_dev))
			netif_tx_wake_all_queues(xpon->pon_dev);
	} else {
		netif_carrier_off(xpon->pon_dev);
	}
	if (graph) {
		u16 index;

		for (index = 0; index < graph->endpoint_count; index++) {
			const struct airoha_xpon_service_endpoint *endpoint =
				&graph->endpoint[index];
			bool endpoint_up = data_up &&
				!endpoint->administrative_state;

			if (!endpoint->dev)
				continue;
			if (endpoint_up) {
				netif_carrier_on(endpoint->dev);
				if (netif_running(endpoint->dev))
					netif_tx_wake_all_queues(endpoint->dev);
			} else {
				netif_carrier_off(endpoint->dev);
			}
		}
	}
}

static int xpon_register_netdevs(struct platform_device *pdev,
				 struct airoha_xpon *xpon)
{
	struct device_node *node;
	struct net_device *pon, *omci;
	int ret;

	node = of_parse_phandle(pdev->dev.of_node, "ethernet", 0);
	if (!node)
		return dev_err_probe(&pdev->dev, -EINVAL,
				     "missing ethernet phandle\n");
	xpon->backend = of_find_net_device_by_node(node);
	of_node_put(node);
	if (!xpon->backend)
		return dev_err_probe(&pdev->dev, -EPROBE_DEFER,
				     "GDM2 backend netdev unavailable\n");

	pon = alloc_etherdev_mqs(sizeof(struct airoha_xpon_service_priv), 8, 1);
	omci = alloc_etherdev_mqs(sizeof(struct airoha_xpon_service_priv), 1, 1);
	if (!pon || !omci) {
		ret = -ENOMEM;
		goto out_free;
	}
	xpon->pon_dev = pon;
	xpon->omci_dev = omci;
	((struct airoha_xpon_service_priv *)netdev_priv(pon))->xpon = xpon;
	((struct airoha_xpon_service_priv *)netdev_priv(omci))->xpon = xpon;
	strscpy(pon->name, "pon", IFNAMSIZ);
	strscpy(omci->name, "omci", IFNAMSIZ);
	pon->netdev_ops = &xpon_data_netdev_ops;
	omci->netdev_ops = &xpon_omci_netdev_ops;
	pon->min_mtu = ETH_MIN_MTU;
	pon->max_mtu = 2000;
	omci->min_mtu = XPON_OMCI_BASELINE_LENGTH;
	omci->max_mtu = 2000;
	pon->mtu = 2000;
	omci->mtu = 2000;
	omci->flags |= IFF_NOARP;
	omci->priv_flags |= IFF_LIVE_ADDR_CHANGE;
	SET_NETDEV_DEV(pon, &pdev->dev);
	SET_NETDEV_DEV(omci, &pdev->dev);
	if (is_valid_ether_addr(xpon->backend->dev_addr)) {
		eth_hw_addr_set(pon, xpon->backend->dev_addr);
		eth_hw_addr_set(omci, xpon->backend->dev_addr);
	} else {
		eth_hw_addr_random(pon);
		eth_hw_addr_set(omci, pon->dev_addr);
	}
	netif_carrier_off(pon);
	netif_carrier_off(omci);

	xpon->qdma = airoha_xpon_qdma_register(xpon->backend,
						&xpon_qdma_ops, xpon, 2000);
	if (IS_ERR(xpon->qdma)) {
		ret = PTR_ERR(xpon->qdma);
		xpon->qdma = NULL;
		goto out_free;
	}
	ret = register_netdev(omci);
	if (ret)
		goto out_qdma;
	ret = register_netdev(pon);
	if (ret)
		goto out_omci;
	return 0;

out_omci:
	unregister_netdev(omci);
out_qdma:
	airoha_xpon_qdma_unregister(xpon->qdma);
	xpon->qdma = NULL;
out_free:
	if (pon)
		free_netdev(pon);
	if (omci)
		free_netdev(omci);
	xpon->pon_dev = NULL;
	xpon->omci_dev = NULL;
	dev_put(xpon->backend);
	xpon->backend = NULL;
	return ret;
}

static void xpon_unregister_netdevs(struct airoha_xpon *xpon)
{
	if (!xpon->qdma)
		return;
	unregister_netdev(xpon->pon_dev);
	unregister_netdev(xpon->omci_dev);
	airoha_xpon_qdma_unregister(xpon->qdma);
	xpon->qdma = NULL;
	free_netdev(xpon->pon_dev);
	free_netdev(xpon->omci_dev);
	xpon->pon_dev = NULL;
	xpon->omci_dev = NULL;
	dev_put(xpon->backend);
	xpon->backend = NULL;
}

static int xpon_load_tx_calibration(struct airoha_xpon *xpon,
				    const struct firmware *firmware)
{
	u32 value;
	u8 bytes[4];
	int ret;

	/* EN7571 fields are little-endian in the per-unit BOB matrix. */
	value = get_unaligned_le32(firmware->data);
	if (value != U32_MAX) {
		bytes[0] = value >> 16;
		bytes[1] = value >> 24;
		bytes[2] = value;
		bytes[3] = value >> 8;
		ret = xpon_bosa_write(xpon, 0x24c, bytes, sizeof(bytes));
		if (ret)
			return ret;
		ret = xpon_bosa_write(xpon, 0x27c, bytes, sizeof(bytes));
		if (ret)
			return ret;
	}

	value = get_unaligned_le32(firmware->data + 4);
	if (value != U32_MAX) {
		bytes[0] = value >> 16;
		bytes[1] = value >> 24;
		bytes[2] = value;
		bytes[3] = value >> 8;
		ret = xpon_bosa_write(xpon, 0x25c, bytes, sizeof(bytes));
		if (ret)
			return ret;
		bytes[0] = value;
		bytes[1] = value >> 8;
		bytes[2] = value >> 16;
		bytes[3] = value >> 24;
		ret = xpon_bosa_write(xpon, 0x280, bytes, sizeof(bytes));
		if (ret)
			return ret;
	}

	value = get_unaligned_le32(firmware->data + 8);
	if (value == U32_MAX)
		return 0;
	bytes[0] = value >> 16;
	bytes[1] = (value >> 24) & 0x0f;
	ret = xpon_bosa_write(xpon, 0x138, bytes, 2);
	if (ret)
		return ret;
	bytes[0] = value;
	bytes[1] = (value >> 12) & 0x0f;
	return xpon_bosa_write(xpon, 0x148, bytes, 2);
}

static int xpon_prepare_phy_bus(struct airoha_xpon *xpon)
{
	u32 value;
	int ret;

	/* pon_phy_scu_reset_init() in the exact GW040-NS phy.ko pulses
	 * PHYSET3[31,27] for 1000 us after Mode_Config_7523(), restores the full
	 * saved word, and only then clears the digital-PHY deglitch/share bit.
	 * This is an internal PHY restart pulse, not the SCU_RST_RG reset owned by
	 * pon_pcs.  Omitting it left the clean lifecycle observably shorter than
	 * stock even though all Mode_Config register values matched.
	 *
	 * The PON pinmux itself is represented by the device's default pinctrl
	 * state.  WAN_CONF and SCU_RST_RG deliberately remain owned by pon_pcs;
	 * claiming those resets here would make the two drivers race and
	 * previously failed probe with -EBUSY.
	 */
	value = readl(xpon->phy + XPON_PHY_CSR_PHYSET3);
	writel(value | XPON_PHY_RESTART_PULSE,
	       xpon->phy + XPON_PHY_CSR_PHYSET3);
	udelay(1000);
	writel(value, xpon->phy + XPON_PHY_CSR_PHYSET3);

	value = readl(xpon->phy + XPON_PHY_CSR_PHYSET3);
	writel(value & ~XPON_PHY_SQUELCH_DEGLITCH,
	       xpon->phy + XPON_PHY_CSR_PHYSET3);

	ret = regmap_update_bits(xpon->scu, EN7523_SCU_RST_ACC_CHK_BMAP,
				 EN7523_SCU_RST_ACC_CHK_PON_PBUS, 0);
	if (ret)
		return ret;

	ret = regmap_update_bits(xpon->scu, EN7523_SCU_GPIO_SSR,
				 EN7523_SCU_GPIO_SSR_PON_SHARE, 0);
	if (ret)
		return ret;

	/* Exact post-reset defaults from pon_phy_scu_reset_init().  The TDC
	 * value is a_tdc_setting=0x2d in this image's .data; XPON setting 0x10f
	 * is the EN7571 model default.  Program these before BOSA detection and
	 * leave the OLT-supplied Upstream_Overhead free to replace the delimiter
	 * before BEN is ever opened. */
	xpon_phy_counters_enable(xpon);
	writel(XPON_PHY_DEFAULT_DELIMITER,
	       xpon->phy + XPON_PHY_GPON_DELIMITER_GUARD);
	xpon_phy_counters_reset(xpon);
	writel(XPON_PHY_DEFAULT_TDC_SETTING,
	       xpon->phy + XPON_PHY_TDC_SETTING);
	writel(XPON_PHY_DEFAULT_XPON_SETTING,
	       xpon->phy + XPON_PHY_XPON_SETTING);
	writel(readl(xpon->phy + XPON_PHY_SERDES_8) & ~BIT(29),
	       xpon->phy + XPON_PHY_SERDES_8);
	writel(readl(xpon->phy + XPON_PHY_SERDES_3) & ~BIT(24),
	       xpon->phy + XPON_PHY_SERDES_3);

	return 0;
}

/*
 * Re-pulse the XPON-PHY reset (SCU RST_CTRL2 bit 0) so the digital PHY
 * re-latches its operating mode now that WAN_CONF selects GPON.
 *
 * The digital-PHY block samples the WAN_CONF mode strap on the *rising edge*
 * of its reset release.  pon_pcs deasserts this reset once at probe, while
 * WAN_CONF is still in HSGMII (the PCS default), so the low digital-PHY
 * aperture (0x1faf00xx) comes up unclocked and every access bus-times-out ->
 * external abort -> silent SoC reset on OpenWrt.  Merely writing WAN_CONF=GPON
 * afterwards does not re-latch the mode; a fresh reset release is required.
 * Stock pon_phy_scu_reset_init() re-pulses SCU_RST_RG bit 0 for exactly this
 * reason, immediately before Mode_Config_7523() touches the low block.
 *
 * This resets only the digital PHY: the serdes/PMA analog (0x1faf4xxx) has a
 * separate clock-domain reset (SCU_RST_CFG, owned by pon_pcs), so the 2.5G
 * GDM2 link established earlier survives.  xpon_program_gpon_phy_mode() then
 * rebuilds the full digital + PMA register set (a faithful Mode_Config_7523),
 * so nothing pon_pcs configured is lost.
 */
static int xpon_pulse_phy_reset(struct airoha_xpon *xpon)
{
	int ret;

	ret = regmap_update_bits(xpon->scu, EN7523_SCU_RST_CTRL2,
				 EN7523_SCU_RST_CTRL2_XPON_PHY,
				 EN7523_SCU_RST_CTRL2_XPON_PHY);
	if (ret)
		return ret;
	/* Stock holds the assert for one const_udelay(0x1a36e) ~= 1 us. */
	udelay(2);
	ret = regmap_update_bits(xpon->scu, EN7523_SCU_RST_CTRL2,
				 EN7523_SCU_RST_CTRL2_XPON_PHY, 0);
	if (ret)
		return ret;
	/* Stock settles for one const_udelay(0x066665b0) ~= 1000 us before
	 * the first low-block access; give the PHY PLL the same window.  Use a
	 * busy delay to match the surrounding bring-up (program_gpon_phy_mode /
	 * prepare_phy_bus also udelay here) and stay context-agnostic. */
	udelay(1000);
	return 0;
}

static int xpon_program_gpon_phy_mode(struct airoha_xpon *xpon)
{
	u32 wan_conf;
	int ret;

	/* Mode_Config_7523(GPON) in the stock PHY driver runs immediately after
	 * the XPON-PHY reset and before EN7571 detection/initialisation.  The PCS
	 * owns the reset and WAN_CONF routing; reproduce the digital-PHY register
	 * sequence here, before any BOSA calibration depends on that mode.
	 *
	 * The low digital-PHY aperture can raise a PBUS timeout while WAN_CONF is
	 * still in SGMII/HSGMII mode.  Verify the PCS-owned selector before the
	 * first access so a missing/late phylink configuration fails with TX off
	 * instead of taking an external abort.
	 */
	ret = regmap_read(xpon->scu, EN7523_SCU_WAN_CONF, &wan_conf);
	if (ret)
		return ret;
	if (wan_conf & EN7523_SCU_WAN_CONF_MODE) {
		dev_err(xpon->dev,
			"PON PCS has not selected GPON mode (WAN_CONF=0x%08x)\n",
			wan_conf);
		return -EHOSTDOWN;
	}
	/* First const_udelay(0x1a36e) in Mode_Config_7523(GPON). */
	udelay(1);

	writel(0x18001722, xpon->phy + XPON_PHY_SERDES_CFG);
	writel(readl(xpon->phy + XPON_PHY_GPON_MODE) | BIT(31),
	       xpon->phy + XPON_PHY_GPON_MODE);
	udelay(1);
	writel(0x00fd0280, xpon->phy + XPON_PHY_SERDES_CTRL);
	writel(0x11c42012, xpon->phy + XPON_PHY_SERDES_0);
	writel(0x54101801, xpon->phy + XPON_PHY_SERDES_1);
	writel(0x00380013, xpon->phy + XPON_PHY_SERDES_2);
	writel(readl(xpon->phy + XPON_PHY_SERDES_3) | BIT(0),
	       xpon->phy + XPON_PHY_SERDES_3);
	writel((readl(xpon->phy + XPON_PHY_SERDES_4) & 0xffff0000) | 0x0b02,
	       xpon->phy + XPON_PHY_SERDES_4);
	writel((readl(xpon->phy + XPON_PHY_SERDES_5) & 0x0000ffff) | 0x03f00000,
	       xpon->phy + XPON_PHY_SERDES_5);
	writel(readl(xpon->phy + XPON_PHY_SERDES_6) | BIT(0),
	       xpon->phy + XPON_PHY_SERDES_6);
	writel(readl(xpon->phy + XPON_PHY_SERDES_7) | BIT(16),
	       xpon->phy + XPON_PHY_SERDES_7);
	writel(readl(xpon->phy + XPON_PHY_SERDES_8) & ~BIT(28),
	       xpon->phy + XPON_PHY_SERDES_8);
	writel(2, xpon->phy + XPON_PHY_SERDES_9);
	writel((readl(xpon->phy + XPON_PHY_SERDES_10) & 0xfffff000) | 0x0101,
	       xpon->phy + XPON_PHY_SERDES_10);
	writel(readl(xpon->phy + XPON_PHY_SERDES_8) | BIT(30),
	       xpon->phy + XPON_PHY_SERDES_8);
	writel((readl(xpon->phy + XPON_PHY_SERDES_11) & ~GENMASK(2, 0)) | 1,
	       xpon->phy + XPON_PHY_SERDES_11);
	writel(readl(xpon->phy + XPON_PHY_SERDES_12) | GENMASK(9, 8),
	       xpon->phy + XPON_PHY_SERDES_12);
	udelay(1);
	writel(readl(xpon->phy + XPON_PHY_SERDES_12) & ~BIT(9),
	       xpon->phy + XPON_PHY_SERDES_12);
	/* Stock lets the reset pulse settle for 1000 us before returning. */
	udelay(1000);
	return 0;
}

static int xpon_enable_blocks(struct airoha_xpon *xpon)
{
	int ret;

	if (xpon->blocks_enabled)
		return 0;
	/* Release the PHY first and close burst-enable before the PON MAC is
	 * released.  This removes the transient in which a retained BOSA state
	 * could transmit while the MAC is being brought out of reset. */
	if (xpon->phy_reset) {
		ret = reset_control_deassert(xpon->phy_reset);
		if (ret)
			return ret;
	}
	xpon_set_ben(xpon, false);
	if (xpon->mac_reset) {
		ret = reset_control_deassert(xpon->mac_reset);
		if (ret) {
			if (xpon->phy_reset)
				reset_control_assert(xpon->phy_reset);
			return ret;
		}
	}
	/* Enable PON PBUS access BEFORE the first low digital-PHY (0x1faf00xx)
	 * access.  Stock pon_phy_scu_reset_init() toggles the SCU PON controls
	 * before its first 0x1faf0108 read; with SCU_RST_ACC_CHK[PON_PBUS] still
	 * set, the low aperture raises a PBUS timeout -> external abort -> silent
	 * reset on OpenWrt.  These were previously cleared inside
	 * xpon_prepare_phy_bus(), i.e. AFTER xpon_program_gpon_phy_mode() had
	 * already read/written GPON_MODE (0x124) -> that access reset the SoC. */
	ret = regmap_update_bits(xpon->scu, EN7523_SCU_RST_ACC_CHK_BMAP,
				 EN7523_SCU_RST_ACC_CHK_PON_PBUS, 0);
	if (ret)
		return ret;
	ret = regmap_update_bits(xpon->scu, EN7523_SCU_GPIO_SSR,
				 EN7523_SCU_GPIO_SSR_PON_SHARE, 0);
	if (ret)
		return ret;
	{
		u32 wan_conf = 0xffffffff;

		regmap_read(xpon->scu, EN7523_SCU_WAN_CONF, &wan_conf);
		dev_info(xpon->dev,
			 "xpon: enable_blocks: PON PBUS access enabled, WAN_CONF=0x%08x GPON=%s\n",
			 wan_conf,
			 (wan_conf & EN7523_SCU_WAN_CONF_MODE) ? "NO" : "yes");
	}
	/* Stock pon_phy_scu_reset_init() orders these as reset pulse, GPON mode
	 * (Mode_Config_7523), then PHYSET3/SCU sharing.  WAN_CONF is owned by
	 * pon_pcs, but the XPON-PHY reset must be re-pulsed *here* — after GPON
	 * mode is selected — so the digital PHY re-latches GPON and clocks the low
	 * aperture.  Without this the first GPON_MODE (0x124) read bus-times-out
	 * and the SoC resets.  See xpon_pulse_phy_reset() for why this is a raw
	 * SCU write rather than a reset_control claim. */
	ret = xpon_pulse_phy_reset(xpon);
	if (ret) {
		if (xpon->mac_reset)
			reset_control_assert(xpon->mac_reset);
		if (xpon->phy_reset)
			reset_control_assert(xpon->phy_reset);
		return ret;
	}
	ret = xpon_program_gpon_phy_mode(xpon);
	if (ret) {
		if (xpon->mac_reset)
			reset_control_assert(xpon->mac_reset);
		if (xpon->phy_reset)
			reset_control_assert(xpon->phy_reset);
		return ret;
	}
	ret = xpon_prepare_phy_bus(xpon);
	if (ret) {
		if (xpon->mac_reset)
			reset_control_assert(xpon->mac_reset);
		if (xpon->phy_reset)
			reset_control_assert(xpon->phy_reset);
		return ret;
	}
	xpon->blocks_enabled = true;
	return 0;
}

static void xpon_disable_blocks(struct airoha_xpon *xpon)
{
	if (!xpon->blocks_enabled)
		return;
	xpon_set_ben(xpon, false);
	xpon_phy_irq_disable_locked(xpon);
	if (xpon->mac_reset)
		reset_control_assert(xpon->mac_reset);
	if (xpon->phy_reset)
		reset_control_assert(xpon->phy_reset);
	xpon->blocks_enabled = false;
}

static int xpon_en7571_prepare(struct airoha_xpon *xpon)
{
	const struct firmware *firmware;
	const char *stage = "BOB integrity";
	bool bosa_validated = false;
	u32 mode;
	int ret;

	ret = request_firmware_direct(&firmware, "airoha/g040ns-en7571-bob.bin",
				      xpon->dev);
	if (ret)
		return dev_err_probe(xpon->dev, ret, "missing EN7571 calibration\n");

	if (firmware->size != XPON_BOB_SIZE ||
	    xpon_crc32c(firmware->data, firmware->size) !=
		xpon->bob_crc32c) {
		ret = -EBADMSG;
		goto out_release;
	}
	stage = "BOB mode";
	mode = get_unaligned_le32(firmware->data + XPON_BOB_MODE_OFFSET);
	if (mode != XPON_BOB_MODE_EN7571_GPON) {
		ret = -ENODEV;
		goto out_release;
	}
	stage = "BOB parser";
	ret = xpon_parse_en7571_bob(xpon, firmware);
	if (ret)
		goto out_release;
	stage = "I2C hardware ID";
	ret = xpon_validate_en7571(xpon);
	if (ret)
		goto out_release;
	bosa_validated = true;

	/* Keep the optical path inhibited while resets and calibration are applied. */
	xpon->pwradc_valid = false;
	xpon->adc_cal_valid = false;
	xpon->rssi_cal_valid = false;
	xpon->efuse_temp_valid = false;
	xpon->temperature_cal_valid = false;
	xpon->ddmi_valid = 0;
	xpon->ddmi_alarm = 0;
	xpon_set_ben(xpon, false);
	/* en7571_sw_reset() performs a four-byte window RMW even though the
	 * reset selector itself is in byte zero.  Preserve that transaction
	 * width; this register is not one of the proven single-byte controls. */
	stage = "software reset";
	ret = xpon_bosa_update_window_byte(xpon, EN7571_SW_RESET, 0,
					    GENMASK(2, 0), BIT(0));
	if (ret)
		goto out_release;
	stage = "hardware reset";
	ret = xpon_en7571_hw_reset(xpon);
	if (ret)
		goto out_release;
	stage = "core enable";
	ret = xpon_en7571_enable_core(xpon);
	if (ret)
		goto out_release;
	stage = "power ADC calibration";
	ret = xpon_en7571_calibrate_pwradc(xpon);
	if (ret)
		goto out_release;
	if (xpon->pwradc_valid && xpon->tx_power_cal_valid &&
	    xpon->tx_power_adc_cal <= xpon->pwradc_offset) {
		xpon->tx_power_cal_valid = false;
		dev_warn(xpon->dev,
			 "EN7571 Tx-power calibration is degenerate; Tx-power DDMI disabled\n");
	}
	stage = "power ADC enable";
	ret = xpon_en7571_enable_pwradc(xpon);
	if (ret)
		goto out_release;
	stage = "ADC calibration";
	ret = xpon_en7571_adc_calibration(xpon);
	if (ret == -ENODATA || ret == -ERANGE) {
		dev_warn(xpon->dev,
			 "EN7571 ADC calibration unavailable (%d); voltage/temperature DDMI disabled\n",
			 ret);
		ret = 0;
	} else if (ret) {
		goto out_release;
	}
	stage = "RSSI calibration";
	ret = xpon_en7571_rssi_calibration(xpon);
	if (ret == -ENODATA || ret == -ERANGE) {
		dev_warn(xpon->dev,
			 "EN7571 RSSI calibration unavailable (%d); RX-power DDMI disabled\n",
			 ret);
		ret = 0;
	} else if (ret) {
		goto out_release;
	}
	stage = "temperature eFuse";
	ret = xpon_en7571_efuse_temperature(xpon);
	if (ret)
		goto out_release;

	stage = "TGEN restore";
	ret = xpon_en7571_restore_tgen(xpon, firmware);
	if (ret)
		goto out_release;
	stage = "temperature conversion";
	ret = xpon_en7571_temperature_get(xpon);
	if (ret == -ENODATA || ret == -ERANGE) {
		/* APD still needs a bounded initial target.  Stock continues after a
		 * failed derived temperature conversion; 25 C produces exactly the
		 * per-unit reference voltage without inventing compensation. */
		xpon->bosa_temp_mc = 25000;
		xpon->ddmi_valid &= ~AIROHA_XPON_DDMI_TEMPERATURE_VALID;
		dev_warn(xpon->dev,
			 "EN7571 temperature unavailable (%d); APD held at 25 C reference\n",
			 ret);
		ret = 0;
	} else if (ret) {
		goto out_release;
	} else {
		xpon->temperature_cal_valid = true;
	}
	stage = "APD initialization";
	ret = xpon_en7571_apd_initialization(xpon);
	if (ret)
		goto out_release;
	stage = "APD control";
	ret = xpon_en7571_apd_control(xpon);
	if (ret)
		goto out_release;
	stage = "EN7571 register initialization";
	ret = xpon_en7571_reg_init(xpon);
	if (ret)
		goto out_release;
	stage = "Tx calibration load";
	ret = xpon_load_tx_calibration(xpon, firmware);
	if (ret)
		goto out_release;
	stage = "TxSD calibration";
	ret = xpon_en7571_txsd_level_set(xpon, firmware);
	if (ret == -ENODATA || ret == -ERANGE) {
		dev_warn(xpon->dev,
			 "EN7571 TxSD calibration unavailable (%d); retaining hardware value\n",
			 ret);
		ret = 0;
	} else if (ret) {
		goto out_release;
	}
	stage = "LOS monitor setup";
	ret = xpon_en7571_setup_monitors(xpon, firmware);
	if (ret)
		goto out_release;
	stage = "rogue latch clear";
	ret = xpon_bosa_update8(xpon, EN7571_ROGUE_CLEAR, BIT(0), BIT(0));
	if (ret)
		goto out_release;
	stage = "safe-control enable";
	ret = xpon_bosa_update_window_byte(xpon, EN7571_SAFE_CTRL, 1,
					   BIT(6), BIT(6));
	if (ret)
		goto out_release;
	stage = "GPON link setup";
	ret = xpon_en7571_link_setup(xpon);
	if (ret)
		goto out_release;
	/* Match stock initialisation: DCL starts before O1.  BEN remains closed,
	 * and is the immediate TX inhibit until Upstream_Overhead is accepted. */
	stage = "DCL enable";
	ret = xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					   BIT(0), BIT(0));
	if (ret)
		goto out_release;
	xpon_phy_counters_start(xpon);
	writel(readl(xpon->phy + XPON_PHY_FW_READY) | BIT(0),
	       xpon->phy + XPON_PHY_FW_READY);

	xpon->calibration_valid = true;
	xpon->laser_initialized = true;
	xpon_set_state(xpon, AIROHA_XPON_PHY_READY);
	ret = 0;
out_release:
	if (ret)
		dev_err(xpon->dev, "EN7571 prepare failed at %s: %d\n",
			stage, ret);
	/* Do not turn a blob/schema rejection into an unsolicited I2C write.  Once
	 * the EN7571 ID has been confirmed, however, every later partial bring-up
	 * must make a best effort to close DCL before returning. */
	if (ret && bosa_validated)
		xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1, BIT(0), 0);
	release_firmware(firmware);
	return ret;
}

static void xpon_send_ploam(struct airoha_xpon *xpon, const u8 message[12])
{
	unsigned long flags;

	writel(get_unaligned_be32(message), xpon->mac + XPON_MAC_PLOAM_TX);
	writel(get_unaligned_be32(message + 4), xpon->mac + XPON_MAC_PLOAM_TX);
	writel(get_unaligned_be32(message + 8), xpon->mac + XPON_MAC_PLOAM_TX);
	spin_lock_irqsave(&xpon->stats_lock, flags);
	xpon->stats.ploamu_tx++;
	spin_unlock_irqrestore(&xpon->stats_lock, flags);
}

static void xpon_send_ploam_repeat(struct airoha_xpon *xpon,
				   const u8 message[12], u8 count)
{
	while (count--)
		xpon_send_ploam(xpon, message);
}

static void xpon_send_rei(struct airoha_xpon *xpon, u32 bip)
{
	unsigned long flags;
	u8 message[12] = { 0 };

	message[0] = xpon->onu_id;
	message[1] = XPON_PLOAMU_REI;
	put_unaligned_be32(bip, message + 2);
	message[6] = xpon->rei_sequence & 0x0f;
	/* Stock sends REI exactly once, unlike normal ACK/password/key replies. */
	xpon_send_ploam(xpon, message);
	xpon->rei_sequence = (xpon->rei_sequence + 1) & 0x0f;
	spin_lock_irqsave(&xpon->stats_lock, flags);
	xpon->stats.rei_tx++;
	spin_unlock_irqrestore(&xpon->stats_lock, flags);
}

static void xpon_ber_work(struct work_struct *work)
{
	struct airoha_xpon *xpon = container_of(to_delayed_work(work),
						 struct airoha_xpon, ber_work);
	unsigned long delay, flags;
	u32 bip;

	mutex_lock(&xpon->lock);
	if (!xpon->active || xpon->state != AIROHA_XPON_O5 ||
	    !xpon->ber_interval_ms)
		goto out_unlock;
	delay = max_t(unsigned long, 1,
			msecs_to_jiffies(xpon->ber_interval_ms));
	/* Rearm from the interval boundary as stock does; leaving O5 cancels it. */
	mod_delayed_work(system_wq, &xpon->ber_work, delay);
	bip = xpon_phy_take_bip_interval(xpon);
	spin_lock_irqsave(&xpon->stats_lock, flags);
	xpon->stats.ber_intervals++;
	xpon->stats.bip_errors += bip;
	spin_unlock_irqrestore(&xpon->stats_lock, flags);
	xpon_send_rei(xpon, bip);
out_unlock:
	mutex_unlock(&xpon->lock);
}

static void xpon_send_acknowledge(struct airoha_xpon *xpon,
				  const u8 downstream[12])
{
	u8 reply[12] = { 0 };

	reply[0] = xpon->onu_id;
	reply[1] = XPON_PLOAMU_ACKNOWLEDGE;
	reply[2] = downstream[1];
	memcpy(reply + 3, downstream, 9);
	/* Stock passes repeat=3 to gponDevSendPloamMsg for normal ACKs. */
	xpon_send_ploam_repeat(xpon, reply, 3);
}

static bool xpon_ploam_acknowledged_type(u8 type)
{
	switch (type) {
	case XPON_PLOAM_RANGING_ADJUSTMENT:
	case XPON_PLOAM_ENCRYPT_PORT:
	case XPON_PLOAM_ASSIGN_ALLOC:
	case XPON_PLOAM_CONFIG_PORT:
	case XPON_PLOAM_BER_INTERVAL:
	case XPON_PLOAM_KEY_SWITCH_TIME:
		return true;
	default:
		return false;
	}
}

enum xpon_ploam_duplicate_action {
	XPON_PLOAM_DISPATCH,
	XPON_PLOAM_SUPPRESS,
	XPON_PLOAM_REPLAY_RESPONSE,
};

static enum xpon_ploam_duplicate_action
xpon_ploam_duplicate_action(struct airoha_xpon *xpon, const u8 message[12])
{
	size_t length = message[1] == XPON_PLOAM_RANGING_TIME ? 7 : 12;

	if (!xpon->last_ploam_valid ||
	    xpon->last_ploam_epoch != xpon->activation_epoch ||
	    time_after_eq(jiffies, xpon->last_ploam_jiffies + HZ) ||
	    memcmp(message, xpon->last_ploam, length)) {
		memcpy(xpon->last_ploam, message, sizeof(xpon->last_ploam));
		xpon->last_ploam_epoch = xpon->activation_epoch;
		xpon->last_ploam_jiffies = jiffies;
		xpon->last_ploam_duplicates = 0;
		xpon->last_ploam_valid = true;
		xpon->last_ploam_response_sent = false;
		return XPON_PLOAM_DISPATCH;
	}

	xpon->last_ploam_jiffies = jiffies;
	if (++xpon->last_ploam_duplicates < 3)
		return XPON_PLOAM_SUPPRESS;
	xpon->last_ploam_duplicates = 0;
	return xpon->last_ploam_response_sent ?
		XPON_PLOAM_REPLAY_RESPONSE : XPON_PLOAM_DISPATCH;
}

static void xpon_mark_ploam_response(struct airoha_xpon *xpon,
				     const u8 message[12])
{
	if (!xpon->last_ploam_valid ||
	    memcmp(xpon->last_ploam, message, sizeof(xpon->last_ploam))) {
		memcpy(xpon->last_ploam, message, sizeof(xpon->last_ploam));
		xpon->last_ploam_epoch = xpon->activation_epoch;
		xpon->last_ploam_duplicates = 0;
		xpon->last_ploam_valid = true;
	}
	xpon->last_ploam_jiffies = jiffies;
	xpon->last_ploam_response_sent = true;
}

static void xpon_acknowledge_and_remember(struct airoha_xpon *xpon,
					  const u8 message[12])
{
	xpon_mark_ploam_response(xpon, message);
	xpon_send_acknowledge(xpon, message);
}

static void xpon_program_aes_shadow_key(struct airoha_xpon *xpon)
{
	/* The PON MAC stores the four 32-bit AES key words in reverse word order,
	 * with bytes in network order inside each word.  This is an EN7523 MAC
	 * register layout, not a representation exported to user space. */
	writel(get_unaligned_be32(xpon->aes_key + 12),
	       xpon->mac + XPON_MAC_AES_SHADOW_KEY0);
	writel(get_unaligned_be32(xpon->aes_key + 8),
	       xpon->mac + XPON_MAC_AES_SHADOW_KEY0 + 4);
	writel(get_unaligned_be32(xpon->aes_key + 4),
	       xpon->mac + XPON_MAC_AES_SHADOW_KEY0 + 8);
	writel(get_unaligned_be32(xpon->aes_key),
	       xpon->mac + XPON_MAC_AES_SHADOW_KEY0 + 12);
}

static int xpon_set_aes_switch_time(struct airoha_xpon *xpon, u32 counter)
{
	u32 value;
	int retries;

	if (counter) {
		value = readl(xpon->mac + XPON_MAC_AES_SWITCH_TIME);
		writel((value & 0xc0000000) | (counter & GENMASK(29, 0)),
		       xpon->mac + XPON_MAC_AES_SWITCH_TIME);
		return 0;
	}

	writel(BIT(0), xpon->mac + XPON_MAC_AES_SWITCH);
	for (retries = 0; retries < 3000; retries++) {
		if (readl(xpon->mac + XPON_MAC_AES_SWITCH) & BIT(31))
			return 0;
		udelay(1);
	}
	return -ETIMEDOUT;
}

static int xpon_restore_active_aes(struct airoha_xpon *xpon)
{
	int ret;

	if (!xpon->aes_key_valid)
		return 0;
	/* A Type-B reset can occur before a scheduled key switch.  Software no
	 * longer owns the old active key, so replaying the future shadow key as
	 * cur would corrupt every encrypted GEM; keep the session closed. */
	if (!xpon->aes_key_active)
		return -EKEYREJECTED;
	xpon_program_aes_shadow_key(xpon);
	ret = xpon_set_aes_switch_time(xpon, 0);
	if (ret)
		return ret;
	xpon->aes_switch_scheduled = false;
	xpon->aes_switch_counter = 0;
	return 0;
}

static void xpon_send_encryption_key(struct airoha_xpon *xpon)
{
	u8 reply[12] = { 0 };

	/* An upstream encryption key is carried in two eight-byte fragments. */
	reply[0] = xpon->onu_id;
	reply[1] = XPON_PLOAMU_ENCRYPTION_KEY;
	reply[2] = xpon->aes_key_index;
	reply[3] = 0;
	memcpy(reply + 4, xpon->aes_key, 8);
	/* Stock sends each of the two key fragments three times. */
	xpon_send_ploam_repeat(xpon, reply, 3);
	reply[3] = 1;
	memcpy(reply + 4, xpon->aes_key + 8, 8);
	xpon_send_ploam_repeat(xpon, reply, 3);
}

static void xpon_send_password(struct airoha_xpon *xpon)
{
	u8 reply[12] = { 0 };

	reply[0] = xpon->onu_id;
	reply[1] = XPON_PLOAMU_PASSWORD;
	memcpy(reply + 2, xpon->password, sizeof(xpon->password));
	/* Stock Request_Password uses gponDevSendPloamMsg(..., 3). */
	xpon_send_ploam_repeat(xpon, reply, 3);
}

static void xpon_request_new_aes_key(struct airoha_xpon *xpon)
{
	get_random_bytes(xpon->aes_key, sizeof(xpon->aes_key));
	xpon->aes_key_index ^= 1;
	xpon_program_aes_shadow_key(xpon);
	xpon->aes_key_valid = true;
	xpon->aes_key_active = false;
	xpon->aes_switch_scheduled = false;
	xpon->aes_switch_counter = 0;
	xpon_send_encryption_key(xpon);
}

static bool xpon_is_onu_destination(const struct airoha_xpon *xpon,
				    u8 destination)
{
	return destination == xpon->onu_id;
}

static bool xpon_is_onu_or_broadcast(const struct airoha_xpon *xpon,
				      u8 destination)
{
	return destination == 0xff || xpon_is_onu_destination(xpon, destination);
}

static int xpon_resume_optics_after_popup(struct airoha_xpon *xpon)
{
	int ret;

	if (!xpon->laser)
		return -ENODEV;
	ret = xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					   BIT(0), BIT(0));
	if (ret) {
		xpon_set_ben(xpon, false);
		return ret;
	}
	xpon_set_ben(xpon, true);
	return 0;
}

static int xpon_resume_o5_after_popup(struct airoha_xpon *xpon)
{
	u32 value;
	int ret;

	/*
	 * The stock direct/Swift POP paths only change the activation state.
	 * That happens to work when the vendor reset path preserves enough
	 * hardware state, but it is not a safe contract: the Type-B reset
	 * sequence explicitly clears the upstream selector and may reset the
	 * AES shadow registers.  Restore and verify every control-path item
	 * before exposing O5/OMCC carrier.  Service GEMs stay fenced until the
	 * committed graph has been replayed by RECONCILE.
	 */
	if (!xpon->active || xpon->state != AIROHA_XPON_O6 ||
	    !xpon->phy_ready || !xpon->los_known || xpon->los_asserted ||
	    xpon->lof_asserted || !xpon->omci_gem_valid)
		return -ENOLINK;

	value = readl(xpon->mac + XPON_MAC_ONU_ID);
	if (!(value & BIT(15)) || (value & GENMASK(7, 0)) != xpon->onu_id)
		return -EIO;
	value = readl(xpon->mac + XPON_MAC_OMCI_GEM);
	if (!(value & BIT(16)) ||
	    (value & GENMASK(11, 0)) != xpon->omci_gem_port)
		return -EIO;

	ret = xpon_restore_active_aes(xpon);
	if (ret)
		return ret;

	value = readl(xpon->mac + XPON_MAC_GLOBAL_CFG);
	writel(value | BIT(16), xpon->mac + XPON_MAC_GLOBAL_CFG);
	if (!(readl(xpon->mac + XPON_MAC_GLOBAL_CFG) & BIT(16)))
		return -EIO;
	ret = xpon_typeb_release_upstream(xpon);
	if (ret)
		goto inhibit_upstream;

	ret = xpon_resume_optics_after_popup(xpon);
	if (ret)
		goto inhibit_upstream;

	return 0;

inhibit_upstream:
	writel(readl(xpon->mac + XPON_MAC_GLOBAL_CFG) & ~BIT(16),
	       xpon->mac + XPON_MAC_GLOBAL_CFG);
	xpon_set_ben(xpon, false);
	if (xpon->laser)
		xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					     BIT(0), 0);
	return ret;
}

static void xpon_handle_ploam(struct airoha_xpon *xpon, const u8 message[12])
{
	struct airoha_xpon_tcont old_tcont;
	struct airoha_xpon_gem old_gem;
	enum xpon_ploam_duplicate_action duplicate;
	u16 old_omci_port;
	bool old_omci_valid;
	u8 type = message[1];
	u8 slot;
	u16 value;
	u32 counter, eqd;
	int ret;

	/* Stock suppresses the first two equal downstream PLOAM copies and
	 * dispatches every third.  Keep the suppression bounded to a one-second
	 * burst, and for an already-answered command replay its three-copy
	 * response without reapplying EqD/T-CONT/GEM/key mutations. */
	/* Request_Password is the deliberate stock exception to the common
	 * duplicate cadence: its handler clears the 12-byte last-PLOAM cache,
	 * so every correctly addressed copy is dispatched and answered three
	 * times.  Some OLTs rely on that extra redundancy during authentication.
	 */
	duplicate = type == XPON_PLOAM_REQUEST_PASSWORD ?
		XPON_PLOAM_DISPATCH :
		xpon_ploam_duplicate_action(xpon, message);
	if (duplicate == XPON_PLOAM_SUPPRESS)
		return;
	dev_info_ratelimited(xpon->dev,
		"xpon-ploam-rx: type=%s(%u) state=%s destination=%s action=%s epoch=%llu\n",
		xpon_ploam_name(type), type, xpon_state_name(xpon->state),
		message[0] == 0xff ? "broadcast" :
			xpon_is_onu_destination(xpon, message[0]) ? "assigned" :
								 "other",
		duplicate == XPON_PLOAM_REPLAY_RESPONSE ? "replay-response" :
							  "dispatch",
		(unsigned long long)xpon->activation_epoch);
	if (duplicate == XPON_PLOAM_REPLAY_RESPONSE) {
		/* BER_Interval is acknowledged for every valid activation address,
		 * even outside O5; only its timer mutation is O5-only. */
		if (type == XPON_PLOAM_BER_INTERVAL &&
		    xpon_is_onu_or_broadcast(xpon, message[0])) {
			xpon_send_acknowledge(xpon, message);
			return;
		}
		if (xpon->state != AIROHA_XPON_O5)
			return;
		if (type == XPON_PLOAM_REQUEST_PASSWORD &&
		    xpon_is_onu_destination(xpon, message[0]))
			xpon_send_password(xpon);
		else if (type == XPON_PLOAM_REQUEST_KEY &&
			 xpon_is_onu_destination(xpon, message[0]) &&
			 xpon->aes_key_valid)
			xpon_send_encryption_key(xpon);
		else if (xpon_ploam_acknowledged_type(type) &&
			 xpon_is_onu_or_broadcast(xpon, message[0]))
			xpon_send_acknowledge(xpon, message);
		return;
	}

	switch (type) {
	case XPON_PLOAM_PON_ID:
		/* Stock validates/logs broadcast PON-ID but does not change state.
		 * O1 -> O2 is exclusively driven by the PHY-ready event. */
		break;
	case XPON_PLOAM_UPSTREAM_OVERHEAD:
		if (message[0] == 0xff && xpon->state == AIROHA_XPON_O2 &&
		    xpon->los_known && !xpon->los_asserted) {
			xpon_program_upstream_overhead(xpon, message);
			/* Keep burst-enable closed in O1/O2.  It is opened only after
			 * the OLT-provided optical overhead has reached both blocks. */
			ret = xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
						   BIT(0), BIT(0));
			if (ret) {
				xpon_set_ben(xpon, false);
				xpon->active = false;
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
				break;
			}
			xpon_set_ben(xpon, true);
			xpon_set_state(xpon, AIROHA_XPON_O3);
		}
		break;
	case XPON_PLOAM_EXTENDED_BURST_LENGTH:
		/* Stock accepts Extended_Burst_Length only as a broadcast while
		 * ranging in O3.  It has no ACK; a readback failure is unsafe because
		 * the OLT-provided burst timing would then differ between PHY/MAC. */
		if (message[0] == 0xff && xpon->state == AIROHA_XPON_O3) {
			ret = xpon_program_extended_burst(xpon, message);
			if (ret) {
				xpon_set_ben(xpon, false);
				xpon_bosa_update_window_byte(xpon,
					EN7571_DCL_CTRL, 1, BIT(0), 0);
				xpon_los_monitor_stop_locked(xpon);
				xpon->active = false;
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
			}
		}
		break;
	case XPON_PLOAM_ASSIGN_ONU_ID:
		if (message[0] == 0xff && xpon->state == AIROHA_XPON_O3 &&
		    !memcmp(message + 3, xpon->serial, sizeof(xpon->serial))) {
			xpon->onu_id = message[2];
			writel((readl(xpon->mac + XPON_MAC_ONU_ID) & 0xffffff00) |
			       0x8000 | xpon->onu_id,
			       xpon->mac + XPON_MAC_ONU_ID);
			xpon_set_state(xpon, AIROHA_XPON_O4);
		}
		break;
	case XPON_PLOAM_RANGING_TIME:
		if (!xpon_is_onu_destination(xpon, message[0]) ||
		    (xpon->state != AIROHA_XPON_O4 &&
		     xpon->state != AIROHA_XPON_O5))
			break;
		/* Protection-path EqD is acknowledged by the stock state machine but
		 * is not programmed into the main-path register.  Its hardware register
		 * remains unproven, so retain the safe stock transition without inventing
		 * one.  Main-path updates are valid in both O4 and O5. */
		if (!(message[2] & BIT(0))) {
			eqd = get_unaligned_be32(message + 3);
			xpon->eqd_reference = eqd;
			xpon->eqd_valid = true;
			xpon_program_eqd(xpon, eqd);
		}
		if (xpon->state == AIROHA_XPON_O4) {
			writel(readl(xpon->mac + XPON_MAC_GLOBAL_CFG) | BIT(16),
			       xpon->mac + XPON_MAC_GLOBAL_CFG);
			xpon_set_state(xpon, AIROHA_XPON_O5);
			/* Exact stock O4 -> O5 tail: release the Type-B upstream stop
			 * after changing state.  This is also required for the initial
			 * ranging path because reset state is not assumed. */
			ret = xpon_typeb_release_upstream(xpon);
			if (!ret)
				/* In the stock Type-B Ranging_Time tail, encrypted GEMs
				 * reload the cur key immediately after bit 4 is
				 * released.  Without this replay an O4 recovery can reach
				 * O5 but all encrypted downstream/upstream data is lost. */
				ret = xpon_restore_active_aes(xpon);
			if (ret) {
				xpon_set_ben(xpon, false);
				if (xpon->laser)
					xpon_bosa_update_window_byte(xpon,
						EN7571_DCL_CTRL, 1, BIT(0), 0);
				xpon->service_fenced = true;
				xpon->reconcile_required = true;
				xpon->active = false;
				xpon_update_carrier_locked(xpon);
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
				dev_err_ratelimited(xpon->dev,
					"Type-B O5 control-path restore failed: %d\n",
					ret);
				break;
			}
			/* Both debug groups are W1C.  Stock clears them at the end of
			 * every successful O4 -> O5 Ranging_Time transaction; otherwise
			 * a stale ranging/FIFO indication can poison the first graph
			 * verification even though the new session is healthy. */
			writel(U32_MAX, xpon->mac + XPON_MAC_DEBUG_STATUS1);
			writel(U32_MAX, xpon->mac + XPON_MAC_DEBUG_STATUS2);
			if (xpon->reconcile_required)
				xpon_emit_event(xpon,
					AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
					xpon->state, xpon->state);
		}
		break;
	case XPON_PLOAM_RANGING_ADJUSTMENT:
		if (!xpon_is_onu_or_broadcast(xpon, message[0]) ||
		    xpon->state != AIROHA_XPON_O5)
			break;
		eqd = get_unaligned_be32(message + 3);
		if (!eqd)
			break;
		/* Bit 1 of the path selector carries the direction.  The vendor
		 * control path applies the magnitude to the cur main-path EqD. */
		if (!xpon_adjust_eqd(xpon, !!(message[2] & BIT(1)), eqd))
			xpon_acknowledge_and_remember(xpon, message);
		break;
	case XPON_PLOAM_BER_INTERVAL:
		if (!xpon_is_onu_or_broadcast(xpon, message[0]))
			break;
		/* The 32-bit wire value is expressed in units of 1/8 ms.  Stock
		 * shifts it by three and owns the destructive BIP latch in the timer.
		 * Unlike stock, interval zero cancels a pending timer to avoid its
		 * stale rearm/divide-by-zero bug. */
		if (xpon->state == AIROHA_XPON_O5) {
			xpon->ber_interval_ms =
				get_unaligned_be32(message + 2) >> 3;
			cancel_delayed_work(&xpon->ber_work);
			if (xpon->ber_interval_ms) {
				xpon_phy_clear_bip(xpon);
				mod_delayed_work(system_wq, &xpon->ber_work,
					max_t(unsigned long, 1,
					msecs_to_jiffies(xpon->ber_interval_ms)));
			}
		}
		xpon_acknowledge_and_remember(xpon, message);
		break;
	case XPON_PLOAM_DEACTIVATE_ONU:
		if (xpon_is_onu_or_broadcast(xpon, message[0]) &&
		    xpon->state >= AIROHA_XPON_O4 &&
		    xpon->state <= AIROHA_XPON_O6 &&
		    xpon_restart_activation(xpon)) {
			/* If the mandatory reset of OLT-owned state fails, leave both
			 * independent transmit gates closed.  A failed table transaction
			 * must never turn a deactivation into a stale, transmitting ONU. */
			xpon_set_ben(xpon, false);
			xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
						     BIT(0), 0);
			xpon_los_monitor_stop_locked(xpon);
			xpon->active = false;
			xpon_set_state(xpon, AIROHA_XPON_FAULT);
		}
		break;
	case XPON_PLOAM_POP_UP:
		/* Stock reads no payload bytes for POP_UP.  It requires a live
		 * PHY, an assigned/broadcast destination and O6. */
		if (!xpon->phy_ready || !xpon->los_known ||
		    xpon->los_asserted || xpon->lof_asserted ||
		    xpon->state != AIROHA_XPON_O6 ||
		    !xpon_is_onu_or_broadcast(xpon, message[0]))
			break;
		if (message[0] == 0xff)
			ret = xpon_resume_optics_after_popup(xpon);
		else
			ret = xpon_resume_o5_after_popup(xpon);
		if (ret) {
			xpon_set_ben(xpon, false);
			if (xpon->laser)
				xpon_bosa_update_window_byte(xpon,
					EN7571_DCL_CTRL, 1, BIT(0), 0);
			if (xpon_restart_activation(xpon)) {
				xpon->active = false;
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
			}
			break;
		}
		if (message[0] == 0xff) {
			xpon_set_state(xpon, AIROHA_XPON_O4);
		} else {
			xpon_set_state(xpon, AIROHA_XPON_O5);
			xpon_emit_event(xpon,
				AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
				xpon->state, xpon->state);
		}
		break;
	case XPON_PLOAM_SWIFT_POP_UP:
		/* Swift POP_UP is broadcast-only in stock and moves O6
		 * directly back to O5. */
		if (message[0] != 0xff || !xpon->phy_ready ||
		    !xpon->los_known || xpon->los_asserted ||
		    xpon->lof_asserted || xpon->state != AIROHA_XPON_O6)
			break;
		ret = xpon_resume_o5_after_popup(xpon);
		if (ret) {
			xpon_set_ben(xpon, false);
			if (xpon->laser)
				xpon_bosa_update_window_byte(xpon,
					EN7571_DCL_CTRL, 1, BIT(0), 0);
			if (xpon_restart_activation(xpon)) {
				xpon->active = false;
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
			}
			break;
		}
		xpon_set_state(xpon, AIROHA_XPON_O5);
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
				xpon->state, xpon->state);
		break;
	case XPON_PLOAM_DISABLE_SN:
		if (message[0] != 0xff)
			break;
		/* In O7, Participate-All (0x0f) or Participate (0x00) for this
		 * serial returns the ONU to O2.  Keep BEN closed until a fresh
		 * Upstream_Overhead message has reprogrammed burst timing. */
		if (xpon->state == AIROHA_XPON_O7 &&
		    (message[2] == 0x0f ||
		     (message[2] == 0x00 &&
		      !memcmp(message + 3, xpon->serial,
			      sizeof(xpon->serial))))) {
			xpon_set_serial_message(xpon, true);
			if (xpon->laser)
				xpon_bosa_update_window_byte(xpon,
					EN7571_DCL_CTRL, 1, BIT(0), BIT(0));
			xpon_set_ben(xpon, false);
			xpon_set_state(xpon, AIROHA_XPON_O2);
			break;
		}
		if (xpon->state != AIROHA_XPON_O1 &&
		    xpon->state != AIROHA_XPON_O7 &&
		    (message[2] == 0xf0 ||
		     (message[2] == 0xff &&
		      !memcmp(message + 3, xpon->serial,
			      sizeof(xpon->serial))))) {
			ret = xpon_inhibit_upstream_locked(xpon, true);
			if (xpon_graph_reset_locked(xpon) || ret) {
				xpon->service_fenced = true;
				xpon_update_carrier_locked(xpon);
				xpon->active = false;
				xpon_set_state(xpon, AIROHA_XPON_FAULT);
				break;
			}
			xpon->activation_epoch++;
			if (!xpon->activation_epoch)
				xpon->activation_epoch++;
			xpon->last_ploam_valid = false;
			xpon->last_ploam_response_sent = false;
			xpon_set_omci_gem(xpon, 0, false);
			xpon_clear_aes_key(xpon);
			xpon_set_state(xpon, AIROHA_XPON_O7);
		}
		break;
	case XPON_PLOAM_ENCRYPT_PORT:
		if (!xpon_is_onu_destination(xpon, message[0]))
			break;
		value = (u16)message[3] << 4 | message[4] >> 4;
		if (value >= XPON_MAX_GEM_PORTS)
			break;
		/* The OLT may declare encryption before the GEM is provisioned by
		 * OMCI.  Keep that pending state and apply it on GEM creation. */
		old_gem = xpon->gem[value];
		xpon->gem[value].encryption_requested =
			(message[2] & GENMASK(1, 0)) == GENMASK(1, 0);
		ret = 0;
		if (xpon->gem[value].valid)
			ret = xpon_set_gem(xpon, value, true,
					   xpon->gem[value].encryption_requested);
		if (ret) {
			int rollback;

			xpon->gem[value].encryption_requested =
				old_gem.encryption_requested;
			rollback = xpon_set_gem(xpon, value, old_gem.valid,
						 old_gem.encrypted);
			if (rollback)
				xpon_ploam_table_fault_locked(xpon, rollback);
		} else {
			xpon_acknowledge_and_remember(xpon, message);
		}
		break;
	case XPON_PLOAM_REQUEST_PASSWORD:
		if (xpon_is_onu_destination(xpon, message[0])) {
			if (xpon->state == AIROHA_XPON_O5)
				xpon_send_password(xpon);
			/* Match the stock handler's explicit cache clear, including the
			 * correctly addressed but non-O5 case. */
			xpon->last_ploam_valid = false;
			xpon->last_ploam_response_sent = false;
		}
		break;
	case XPON_PLOAM_ASSIGN_ALLOC:
		if (!xpon_is_onu_destination(xpon, message[0]) ||
		    xpon->state != AIROHA_XPON_O5)
			break;
		value = (u16)message[2] << 4 | message[3] >> 4;
		/* The Alloc-ID equal to ONU-ID belongs to the default T-CONT which
		 * Configure_Port-ID owns on physical channel zero.  Stock explicitly
		 * skips create/delete for that value but still acknowledges the PLOAM;
		 * duplicating it on a service channel would corrupt DBA selection. */
		if (value == xpon->onu_id) {
			xpon_acknowledge_and_remember(xpon, message);
			break;
		}
		ret = 0;
		if (message[4] == 1) {
			/* A retransmission must not allocate a second physical
			 * channel for the same Alloc-ID. */
			for (slot = 1; slot < XPON_MAX_TCONTS; slot++)
				if (xpon->tcont[slot].valid &&
				    xpon->tcont[slot].alloc_id == value)
					break;
			if (slot == XPON_MAX_TCONTS)
				for (slot = 1; slot < XPON_MAX_TCONTS; slot++)
					if (!xpon->tcont[slot].valid) {
						ret = xpon_set_tcont(xpon, slot, true,
								 value);
						break;
					}
			if (slot == XPON_MAX_TCONTS)
				ret = -ENOSPC;
		} else if (message[4] == 0xff) {
			for (slot = 1; slot < XPON_MAX_TCONTS; slot++)
				if (xpon->tcont[slot].valid &&
				    xpon->tcont[slot].alloc_id == value) {
					ret = xpon_set_tcont(xpon, slot, false,
							     0x00ff);
					break;
				}
		} else {
			ret = -EINVAL;
		}
		if (!ret)
			xpon_acknowledge_and_remember(xpon, message);
		break;
	case XPON_PLOAM_REQUEST_KEY:
		if (xpon_is_onu_destination(xpon, message[0]) &&
		    xpon->state == AIROHA_XPON_O5) {
			xpon_request_new_aes_key(xpon);
			xpon_mark_ploam_response(xpon, message);
		}
		break;
	case XPON_PLOAM_CONFIG_PORT:
		if (!xpon_is_onu_destination(xpon, message[0]) ||
		    xpon->state != AIROHA_XPON_O5)
			break;
		value = (u16)message[3] << 4 | message[4] >> 4;
		old_tcont = xpon->tcont[0];
		old_gem = xpon->gem[value];
		old_omci_port = xpon->omci_gem_port;
		old_omci_valid = xpon->omci_gem_valid;
		/* Configure_Port-ID provisions the OMCC, not a generic data GEM.
		 * It also creates the default T-CONT bound to this ONU-ID.  Later
		 * data GEM mappings belong to the OMCI MIB transaction path. */
		if (message[2] & BIT(0)) {
			/* Do not silently replace a different OMCC or steal a service GEM.
			 * The OLT must delete the old selector before creating another. */
			if ((old_omci_valid && old_omci_port != value) ||
			    (old_gem.valid &&
			     (!old_omci_valid || old_omci_port != value)))
				break;
			ret = xpon_set_tcont(xpon, 0, true, xpon->onu_id);
			if (!ret)
				ret = xpon_set_gem(xpon, value, true,
					   xpon->gem[value].encryption_requested);
			if (!ret)
				ret = xpon_set_omci_gem(xpon, value, true);
		} else if (xpon->omci_gem_valid &&
			   xpon->omci_gem_port == value) {
			ret = xpon_set_omci_gem(xpon, value, false);
			if (!ret)
				ret = xpon_set_gem(xpon, value, false, false);
			if (!ret)
				ret = xpon_set_tcont(xpon, 0, false, 0x00ff);
			if (!ret)
				xpon->gem[value].encryption_requested = false;
		} else if (!xpon->omci_gem_valid) {
			/* Idempotent deactivate: the first command already removed
			 * the OMCC selector and default T-CONT. */
			ret = 0;
		} else {
			ret = -ENOENT;
		}
		if (ret) {
			int rollback;

			rollback = xpon_restore_config_port_locked(xpon, value,
					&old_tcont, &old_gem, old_omci_port,
					old_omci_valid);
			if (rollback)
				xpon_ploam_table_fault_locked(xpon, rollback);
			break;
		}
		dev_info(xpon->dev,
			 "xpon-omcc: %s port-config state=%s epoch=%llu\n",
			 (message[2] & BIT(0)) ? "enabled" : "disabled",
			 xpon_state_name(xpon->state),
			 (unsigned long long)xpon->activation_epoch);
		xpon_acknowledge_and_remember(xpon, message);
		break;
	case XPON_PLOAM_KEY_SWITCH_TIME:
		if (!xpon_is_onu_destination(xpon, message[0]) ||
		    xpon->state != AIROHA_XPON_O5 || !xpon->aes_key_valid)
			break;
		counter = get_unaligned_be32(message + 2) & GENMASK(29, 0);
		ret = xpon_set_aes_switch_time(xpon, counter);
		if (ret) {
			xpon_set_ben(xpon, false);
			xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					     BIT(0), 0);
			xpon_los_monitor_stop_locked(xpon);
			xpon->active = false;
			xpon_set_state(xpon, AIROHA_XPON_FAULT);
			break;
		}
		xpon->aes_switch_counter = counter;
		xpon->aes_switch_scheduled = !!counter;
		xpon->aes_key_active = !counter;
		xpon_acknowledge_and_remember(xpon, message);
		break;
	default:
		dev_warn_ratelimited(xpon->dev,
			"xpon-ploam-rx: unsupported type=%u state=%s epoch=%llu\n",
			type, xpon_state_name(xpon->state),
			(unsigned long long)xpon->activation_epoch);
		break;
	}
}

static irqreturn_t xpon_mac_irq(int irq, void *data)
{
	struct airoha_xpon *xpon = data;
	u32 status, enabled, debug1 = 0;
	u8 message[12];
	unsigned int drained = 0;

	status = readl(xpon->mac + XPON_MAC_INT_STATUS);
	enabled = readl(xpon->mac + XPON_MAC_INT_ENABLE);
	status &= enabled;
	if (!status)
		return IRQ_NONE;
	writel(status, xpon->mac + XPON_MAC_INT_STATUS);

	mutex_lock(&xpon->lock);
	if (!xpon->active)
		goto out_unlock;
	if (status & XPON_INT_GRANT_DONE) {
		/* Reading the completed grant size is part of the stock IRQ
		 * acknowledge path and gives observability without synthesizing
		 * software BWmap/DBA grants. */
		readl(xpon->mac + XPON_MAC_GRANT_SIZE);
		xpon->stats.grant_done++;
	}
	if (status & XPON_INT_FEC_STOP)
		xpon->stats.fec_stop_events++;
	if (status & XPON_INT_POP_UP)
		xpon->stats.pop_up_irqs++;
	if (status & XPON_INT_DATAPATH_HARD) {
		debug1 = readl(xpon->mac + XPON_MAC_DEBUG_STATUS1);
		/* Both debug groups are W1C.  Group two is retained for
		 * forward-compatible diagnostics even though no production action
		 * is inferred from its undocumented bits. */
		writel(debug1, xpon->mac + XPON_MAC_DEBUG_STATUS1);
		writel(readl(xpon->mac + XPON_MAC_DEBUG_STATUS2),
		       xpon->mac + XPON_MAC_DEBUG_STATUS2);
		/* Snapshot the evidenced FIFO/grant/BWmap status registers before
		 * fencing.  They are intentionally not treated as writable knobs. */
		readl(xpon->mac + XPON_MAC_BWM_FILTER);
		readl(xpon->mac + XPON_MAC_SFIFO_STATUS);
		readl(xpon->mac + XPON_MAC_GRANT_STATUS);
		readl(xpon->mac + XPON_MAC_BFIFO_STATUS);
		if (status & (XPON_INT_FIFO_ERROR |
			      XPON_INT_BFIFO_FULL | XPON_INT_SFIFO_FULL))
			xpon->stats.fifo_errors++;
		if (status & XPON_INT_GEM_INTERLEAVE)
			xpon->stats.gem_interleave_errors++;
		if (debug1 & XPON_DEBUG_BWM_UNCORRECTABLE)
			xpon->stats.bwmap_errors++;
		if (debug1 & XPON_DEBUG_TX_LATE)
			xpon->stats.tx_late++;
		if (debug1 & XPON_DEBUG_ALIGNMENT_UNDERRUN)
			xpon->stats.alignment_underrun++;
		xpon->service_fenced = true;
		xpon->reconcile_required = true;
		xpon_update_carrier_locked(xpon);
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_DATAPATH_FAULT,
				xpon->state, xpon->state);
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
				xpon->state, xpon->state);
		dev_err_ratelimited(xpon->dev,
			"xpon-datapath: fenced irq=0x%08x debug=0x%08x state=%s epoch=%llu\n",
			status, debug1, xpon_state_name(xpon->state),
			(unsigned long long)xpon->activation_epoch);
	}
	if (!(status & XPON_INT_PLOAMD))
		goto out_unlock;
	/* The MAC exposes a word-counted FIFO.  Stock drains it in one IRQ; doing
	 * a single 12-byte read can strand activation/OMCC messages when the OLT
	 * sends a burst.  Keep a hard bound so corrupted length state cannot hold
	 * the threaded IRQ indefinitely. */
	while ((readl(xpon->mac + XPON_MAC_PLOAM_RX_LEN) & 0xff) >= 3 &&
	       drained++ < 64) {
		unsigned int index;

		for (index = 0; index < 3; index++)
			put_unaligned_be32(readl(xpon->mac + XPON_MAC_PLOAM_RX),
					   message + index * sizeof(u32));
		xpon->stats.ploamd_rx++;
		xpon_handle_ploam(xpon, message);
		if (!xpon->active)
			break;
	}
out_unlock:
	mutex_unlock(&xpon->lock);
	return IRQ_HANDLED;
}

static int xpon_start_locked(struct airoha_xpon *xpon)
{
	const char *stage = "precheck";
	int ret;

	if (!xpon->identity_valid) {
		dev_warn(xpon->dev,
			 "xpon-start: rejected stage=identity error=%d\n",
			 -EKEYREJECTED);
		return -EKEYREJECTED;
	}
	if (xpon->active)
		return 0;
	/* A failed prior STOP may have left an old graph fenced because QDMA
	 * could not be drained safely.  Never create a new activation epoch on
	 * top of that graph; userspace must retry STOP/recovery first. */
	if (rcu_access_pointer(xpon->graph)) {
		dev_warn(xpon->dev,
			 "xpon-start: rejected stage=old-graph error=%d\n",
			 -EUCLEAN);
		return -EUCLEAN;
	}
	dev_info(xpon->dev,
		 "xpon-start: begin next_epoch=%llu identity=valid tx=inhibited\n",
		 (unsigned long long)(xpon->activation_epoch + 1));
	xpon_optical_monitor_stop_locked(xpon);
	xpon_los_monitor_stop_locked(xpon);
	cancel_delayed_work(&xpon->ber_work);
	xpon->ber_interval_ms = 0;
	xpon->rei_sequence = 0;
	xpon->phy_ready = false;
	stage = "enable-blocks";
	ret = xpon_enable_blocks(xpon);
	if (ret)
		goto fault;
	dev_info(xpon->dev,
		 "xpon-start: stage=enable-blocks ready low-phy=accessible tx=inhibited\n");
	/* Keep the IRQ masked until mode selection, PHY/EN7571 setup, tables and
	 * W1C status initialisation are complete.  This follows the stock
	 * lifecycle while avoiding a level-triggered LOS storm during bring-up. */

	xpon->calibration_valid = false;
	xpon->pwradc_valid = false;
	xpon->pwradc_offset = 0;
	xpon->adc_cal_valid = false;
	xpon->rssi_cal_valid = false;
	xpon->efuse_temp_valid = false;
	xpon->temperature_cal_valid = false;
	xpon->ddmi_valid = 0;
	xpon->ddmi_tx_power = 0;
	xpon->ddmi_rx_power = 0;
	xpon->ddmi_alarm = 0;
	xpon->optical_fault = false;
	xpon->optical_tick = 0;
	xpon->optical_consec_faults = 0;
	xpon->laser_initialized = false;
	stage = "en7571-prepare";
	ret = xpon_en7571_prepare(xpon);
	if (ret)
		goto fault;
	dev_info(xpon->dev,
		 "xpon-start: stage=en7571-prepare ready calibration=%u ddmi_valid=0x%x tx=inhibited\n",
		 xpon->calibration_valid, xpon->ddmi_valid);
	stage = "program-serial";
	xpon_program_serial(xpon);
	stage = "reset-mac-tables";
	ret = xpon_reset_tables(xpon);
	if (ret)
		goto fault;
	stage = "program-dba";
	ret = xpon_set_dba_block_size(xpon, XPON_DBA_BLOCK_SIZE);
	if (ret)
		goto fault;
	dev_info(xpon->dev,
		 "xpon-start: stage=mac-control ready dba_block=%u tx=inhibited\n",
		 XPON_DBA_BLOCK_SIZE);
	writel(0xffffffff, xpon->mac + XPON_MAC_INT_STATUS);
	writel(XPON_INT_RUNTIME, xpon->mac + XPON_MAC_INT_ENABLE);
	xpon_clear_onu_id(xpon);
	xpon->onu_id = 0xff;
	xpon->activation_epoch++;
	if (!xpon->activation_epoch)
		xpon->activation_epoch++;
	xpon->last_ploam_valid = false;
	xpon->last_ploam_response_sent = false;
	xpon->active = true;
	xpon->optical_monitor_enabled = true;
	xpon_phy_irq_enable_locked(xpon);
	xpon_dying_gasp_enable_locked(xpon);
	xpon_set_state(xpon, AIROHA_XPON_O1);
	dev_info(xpon->dev,
		 "xpon-start: activation armed epoch=%llu state=O1 tx=inhibited waiting=phy-ready/LOS-clear\n",
		 (unsigned long long)xpon->activation_epoch);
	/* PHY-ready may have latched while calibration was finishing.  Run once
	 * immediately, then keep the slower LOS telemetry interval. */
	schedule_delayed_work(&xpon->los_work, 0);
	mod_delayed_work(system_freezable_wq, &xpon->optical_work,
			 XPON_OPTICAL_INTERVAL);
	/* O1/O2 receive downstream PLOAM with the transmitter inhibited.  The
	 * broadcast Upstream_Overhead handler opens burst-enable immediately
	 * before O3, after programming OLT-provided physical overhead. */
	return 0;

fault:
	dev_err(xpon->dev, "xpon-start: failed stage=%s error=%d; tx inhibited\n",
		stage, ret);
	xpon_optical_monitor_stop_locked(xpon);
	xpon_dying_gasp_disable_locked(xpon);
	if (xpon->blocks_enabled) {
		xpon_set_ben(xpon, false);
		if (xpon->laser)
			xpon_bosa_update_window_byte(xpon, EN7571_DCL_CTRL, 1,
					     BIT(0), 0);
		xpon_set_serial_message(xpon, false);
		xpon_set_omci_gem(xpon, 0, false);
		xpon_clear_aes_key(xpon);
	}
	xpon_los_monitor_stop_locked(xpon);
	xpon_disable_blocks(xpon);
	xpon->active = false;
	xpon->phy_ready = false;
	xpon->laser_initialized = false;
	xpon_set_state(xpon, AIROHA_XPON_FAULT);
	return ret;
}

static int xpon_stop_locked(struct airoha_xpon *xpon)
{
	bool retire_epoch = xpon->active || xpon->state != AIROHA_XPON_OFF;
	int graph_ret, inhibit_ret;

	dev_info(xpon->dev,
		 "xpon-stop: begin state=%s epoch=%llu active=%u graph=%s\n",
		 xpon_state_name(xpon->state),
		 (unsigned long long)xpon->activation_epoch, xpon->active,
		 rcu_access_pointer(xpon->graph) ? "present" : "none");
	xpon_dying_gasp_disable_locked(xpon);
	xpon_optical_monitor_stop_locked(xpon);
	xpon->ber_interval_ms = 0;
	cancel_delayed_work(&xpon->ber_work);
	/* Optical and MAC upstream gates must be closed before the potentially
	 * five-second QDMA drain in graph retirement. */
	inhibit_ret = xpon_inhibit_upstream_locked(xpon, true);
	graph_ret = xpon_graph_reset_locked(xpon);
	/* graph_reset_locked() may clear its transaction fence after retiring the
	 * last graph.  A full STOP remains fenced independently of graph state. */
	xpon->service_fenced = true;
	xpon_update_carrier_locked(xpon);
	if (xpon->blocks_enabled) {
		writel(0, xpon->mac + XPON_MAC_INT_ENABLE);
		writel(0xffffffff, xpon->mac + XPON_MAC_INT_STATUS);
		/* The selector is separate from generic GEM entries.  Clear it
		 * explicitly before reset so a subsequent activation cannot inherit
		 * a prior OMCC route. */
		xpon_set_omci_gem(xpon, 0, false);
		xpon_clear_aes_key(xpon);
		xpon_clear_onu_id(xpon);
	}
	xpon_los_monitor_stop_locked(xpon);
	xpon_disable_blocks(xpon);
	xpon_clear_aes_key(xpon);
	xpon->active = false;
	xpon->phy_ready = false;
	xpon->laser_initialized = false;
	xpon->calibration_valid = false;
	xpon->pwradc_valid = false;
	xpon->pwradc_offset = 0;
	xpon->adc_cal_valid = false;
	xpon->rssi_cal_valid = false;
	xpon->efuse_temp_valid = false;
	xpon->onu_id = 0xff;
	xpon_set_state(xpon, AIROHA_XPON_OFF);
	/* STOP is a full activation boundary.  Increment only after the graph
	 * was actually retired; on a drain failure its epoch must remain tied to
	 * the still-owned graph and a later START is rejected above. */
	if (!graph_ret && retire_epoch) {
		xpon->activation_epoch++;
		if (!xpon->activation_epoch)
			xpon->activation_epoch++;
		xpon->last_ploam_valid = false;
		xpon->last_ploam_response_sent = false;
	}
	dev_info(xpon->dev,
		 "xpon-stop: complete epoch=%llu graph_error=%d inhibit_error=%d\n",
		 (unsigned long long)xpon->activation_epoch, graph_ret,
		 inhibit_ret);
	return graph_ret ? graph_ret : inhibit_ret;
}

static const struct nla_policy xpon_policy[AIROHA_XPON_ATTR_MAX + 1] = {
	[AIROHA_XPON_ATTR_ABI_VERSION] = { .type = NLA_U16 },
	[AIROHA_XPON_ATTR_GENERATION] = { .type = NLA_U32 },
	[AIROHA_XPON_ATTR_BASE_GENERATION] = { .type = NLA_U32 },
	[AIROHA_XPON_ATTR_ACTIVATION_EPOCH] = { .type = NLA_U64 },
	[AIROHA_XPON_ATTR_OBJECT] = { .type = NLA_NESTED },
	[AIROHA_XPON_ATTR_SERIAL] = { .type = NLA_BINARY,
		.len = AIROHA_XPON_SERIAL_LEN },
	[AIROHA_XPON_ATTR_PASSWORD] = { .type = NLA_BINARY,
		.len = AIROHA_XPON_PASSWORD_LEN },
};

static const struct nla_policy
xpon_endpoint_policy[AIROHA_XPON_ENDPOINT_ATTR_MAX + 1] = {
	[AIROHA_XPON_ENDPOINT_ATTR_SERVICE_ID] = { .type = NLA_U32 },
	[AIROHA_XPON_ENDPOINT_ATTR_BRIDGE_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_ENDPOINT_ATTR_ANI_BRIDGE_PORT] = { .type = NLA_U16 },
	[AIROHA_XPON_ENDPOINT_ATTR_UNI_BRIDGE_PORT] = { .type = NLA_U16 },
	[AIROHA_XPON_ENDPOINT_ATTR_ENTITY_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_ENDPOINT_ATTR_TYPE] = { .type = NLA_U8 },
	[AIROHA_XPON_ENDPOINT_ATTR_PORT_NUMBER] = { .type = NLA_U8 },
	[AIROHA_XPON_ENDPOINT_ATTR_ADMIN_STATE] = { .type = NLA_U8 },
};

static const struct nla_policy
xpon_tcont_policy[AIROHA_XPON_TCONT_ATTR_MAX + 1] = {
	[AIROHA_XPON_TCONT_ATTR_ENTITY_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_TCONT_ATTR_ALLOC_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_TCONT_ATTR_LOGICAL_INDEX] = { .type = NLA_U8 },
	[AIROHA_XPON_TCONT_ATTR_POLICY] = { .type = NLA_U8 },
};

static const struct nla_policy
xpon_gem_policy[AIROHA_XPON_GEM_ATTR_MAX + 1] = {
	[AIROHA_XPON_GEM_ATTR_ENTITY_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_GEM_ATTR_PORT_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_GEM_ATTR_ALLOC_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_GEM_ATTR_LOGICAL_TCONT] = { .type = NLA_U8 },
	[AIROHA_XPON_GEM_ATTR_DIRECTION] = { .type = NLA_U8 },
	[AIROHA_XPON_GEM_ATTR_UPSTREAM_QUEUE] = { .type = NLA_U16 },
	[AIROHA_XPON_GEM_ATTR_UPSTREAM_TD] = { .type = NLA_U16 },
	[AIROHA_XPON_GEM_ATTR_DOWNSTREAM_QUEUE] = { .type = NLA_U16 },
	[AIROHA_XPON_GEM_ATTR_DOWNSTREAM_TD] = { .type = NLA_U16 },
};

static const struct nla_policy
xpon_queue_policy[AIROHA_XPON_QUEUE_ATTR_MAX + 1] = {
	[AIROHA_XPON_QUEUE_ATTR_ENTITY_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_QUEUE_ATTR_DIRECTION] = { .type = NLA_U8 },
	[AIROHA_XPON_QUEUE_ATTR_PARENT_TYPE] = { .type = NLA_U8 },
	[AIROHA_XPON_QUEUE_ATTR_PARENT_ENTITY] = { .type = NLA_U16 },
	[AIROHA_XPON_QUEUE_ATTR_RELATED_PORT] = { .type = NLA_U16 },
	[AIROHA_XPON_QUEUE_ATTR_OMCI_PRIORITY] = { .type = NLA_U8 },
	[AIROHA_XPON_QUEUE_ATTR_HW_QUEUE] = { .type = NLA_U8 },
	[AIROHA_XPON_QUEUE_ATTR_WEIGHT] = { .type = NLA_U8 },
	[AIROHA_XPON_QUEUE_ATTR_MAXIMUM_BYTES] = { .type = NLA_U32 },
	[AIROHA_XPON_QUEUE_ATTR_ALLOCATED_BYTES] = { .type = NLA_U32 },
	[AIROHA_XPON_QUEUE_ATTR_BACKPRESSURE_TIME_US] = { .type = NLA_U32 },
	[AIROHA_XPON_QUEUE_ATTR_BACKPRESSURE_THRESHOLD_BYTES] = {
		.type = NLA_U32 },
	[AIROHA_XPON_QUEUE_ATTR_SCHEDULER_ENTITY] = { .type = NLA_U16 },
	[AIROHA_XPON_QUEUE_ATTR_TRAFFIC_DESCRIPTOR] = { .type = NLA_U16 },
};

static const struct nla_policy
xpon_scheduler_policy[AIROHA_XPON_SCHEDULER_ATTR_MAX + 1] = {
	[AIROHA_XPON_SCHEDULER_ATTR_ENTITY_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_SCHEDULER_ATTR_TCONT_ENTITY] = { .type = NLA_U16 },
	[AIROHA_XPON_SCHEDULER_ATTR_PARENT_SCHEDULER] = { .type = NLA_U16 },
	[AIROHA_XPON_SCHEDULER_ATTR_POLICY] = { .type = NLA_U8 },
	[AIROHA_XPON_SCHEDULER_ATTR_PRIORITY_WEIGHT] = { .type = NLA_U8 },
};

static const struct nla_policy
xpon_td_policy[AIROHA_XPON_TD_ATTR_MAX + 1] = {
	[AIROHA_XPON_TD_ATTR_ENTITY_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_TD_ATTR_CIR] = { .type = NLA_U32 },
	[AIROHA_XPON_TD_ATTR_PIR] = { .type = NLA_U32 },
	[AIROHA_XPON_TD_ATTR_CBS] = { .type = NLA_U32 },
	[AIROHA_XPON_TD_ATTR_PBS] = { .type = NLA_U32 },
	[AIROHA_XPON_TD_ATTR_COLOUR_MODE] = { .type = NLA_U8 },
	[AIROHA_XPON_TD_ATTR_INGRESS_MARKING] = { .type = NLA_U8 },
	[AIROHA_XPON_TD_ATTR_EGRESS_MARKING] = { .type = NLA_U8 },
	[AIROHA_XPON_TD_ATTR_METER_TYPE] = { .type = NLA_U8 },
};

static const struct nla_policy
xpon_tag_policy[AIROHA_XPON_TAG_ATTR_MAX + 1] = {
	[AIROHA_XPON_TAG_ATTR_VID] = { .type = NLA_U16 },
	[AIROHA_XPON_TAG_ATTR_PBIT] = { .type = NLA_U8 },
	[AIROHA_XPON_TAG_ATTR_TPID_MODE] = { .type = NLA_U8 },
	[AIROHA_XPON_TAG_ATTR_DEI] = { .type = NLA_U8 },
};

static const struct nla_policy
xpon_match_policy[AIROHA_XPON_MATCH_ATTR_MAX + 1] = {
	[AIROHA_XPON_MATCH_ATTR_OUTER] = { .type = NLA_NESTED },
	[AIROHA_XPON_MATCH_ATTR_INNER] = { .type = NLA_NESTED },
	[AIROHA_XPON_MATCH_ATTR_ETHERTYPE] = { .type = NLA_U16 },
	[AIROHA_XPON_MATCH_ATTR_PRECEDENCE] = { .type = NLA_U16 },
	[AIROHA_XPON_MATCH_ATTR_TAG_COUNT] = { .type = NLA_U8 },
	[AIROHA_XPON_MATCH_ATTR_EXTENDED_CRITERIA] = { .type = NLA_U8 },
	[AIROHA_XPON_MATCH_ATTR_DSCP_MASK] = { .type = NLA_U64 },
	[AIROHA_XPON_MATCH_ATTR_DSCP_NON_IP] = { .type = NLA_U8 },
};

static const struct nla_policy
xpon_transform_policy[AIROHA_XPON_TRANSFORM_ATTR_MAX + 1] = {
	[AIROHA_XPON_TRANSFORM_ATTR_OUTER] = { .type = NLA_NESTED },
	[AIROHA_XPON_TRANSFORM_ATTR_INNER] = { .type = NLA_NESTED },
	[AIROHA_XPON_TRANSFORM_ATTR_INPUT_TPID] = { .type = NLA_U16 },
	[AIROHA_XPON_TRANSFORM_ATTR_OUTPUT_TPID] = { .type = NLA_U16 },
	[AIROHA_XPON_TRANSFORM_ATTR_FLAGS] = { .type = NLA_U16 },
	[AIROHA_XPON_TRANSFORM_ATTR_REMOVE_TAGS] = { .type = NLA_U8 },
	[AIROHA_XPON_TRANSFORM_ATTR_ADD_TAGS] = { .type = NLA_U8 },
	[AIROHA_XPON_TRANSFORM_ATTR_DOWNSTREAM_MODE] = { .type = NLA_U8 },
};

static const struct nla_policy
xpon_rule_policy[AIROHA_XPON_RULE_ATTR_MAX + 1] = {
	[AIROHA_XPON_RULE_ATTR_SERVICE_ID] = { .type = NLA_U32 },
	[AIROHA_XPON_RULE_ATTR_ENDPOINT_SERVICE_ID] = { .type = NLA_U32 },
	[AIROHA_XPON_RULE_ATTR_GEM_PORT_ID] = { .type = NLA_U16 },
	[AIROHA_XPON_RULE_ATTR_LOGICAL_TCONT] = { .type = NLA_U8 },
	[AIROHA_XPON_RULE_ATTR_QUEUE] = { .type = NLA_U8 },
	[AIROHA_XPON_RULE_ATTR_DIRECTION] = { .type = NLA_U8 },
	[AIROHA_XPON_RULE_ATTR_MAPPER_ENTITY] = { .type = NLA_U16 },
	[AIROHA_XPON_RULE_ATTR_VLAN_PROFILE_ENTITY] = { .type = NLA_U16 },
	[AIROHA_XPON_RULE_ATTR_MATCH] = { .type = NLA_NESTED },
	[AIROHA_XPON_RULE_ATTR_TRANSFORM] = { .type = NLA_NESTED },
};

static void
xpon_preserve_graph_for_reconcile_locked(struct airoha_xpon *xpon)
{
	/* QDMA reset and Type-B POP are recovery inside the same OLT
	 * activation, not a new registration.  Keep the immutable committed
	 * graph, generation and activation_epoch together so userspace can
	 * reconcile its same-epoch snapshot.  Only uncommitted/rollback state is
	 * discarded; a full deactivate/Disable-SN/STOP path retires the graph.
	 */
	xpon->last_ploam_valid = false;
	xpon->last_ploam_response_sent = false;
	xpon_graph_unprepare_endpoints(xpon->pending_graph);
	kvfree(xpon->pending_graph);
	xpon->pending_graph = NULL;
	xpon_graph_unprepare_endpoints(xpon->rollback_graph);
	kvfree(xpon->rollback_graph);
	xpon->rollback_graph = NULL;
	xpon->service_fenced = true;
	xpon->reconcile_required = true;
	xpon_update_carrier_locked(xpon);
}

static int xpon_graph_reset_locked(struct airoha_xpon *xpon)
{
	struct airoha_xpon_service_graph *old;
	int ret, restart_ret;

	ret = xpon_quiesce_data_locked(xpon);
	if (ret) {
		/* A five-second data drain timeout means the DMA completion path is
		 * no longer trustworthy.  Reset QDMA to reclaim every descriptor
		 * before graph-owned netdevs can be retired.  A successful synchronous
		 * restart makes this full graph teardown safe; no old graph remains to
		 * reconcile after it is retired below.
		 */
		restart_ret = airoha_xpon_qdma_restart(xpon->qdma);
		if (restart_ret)
			return restart_ret;
		synchronize_net();
		restart_ret = airoha_xpon_qdma_sync_data(xpon->qdma);
		if (restart_ret)
			return restart_ret;
		xpon->qdma_fault = false;
		xpon->reconcile_required = false;
		WRITE_ONCE(xpon->reset_reconcile_pending, false);
		ret = 0;
	}
	old = rcu_dereference_protected(xpon->graph,
					lockdep_is_held(&xpon->lock));
	RCU_INIT_POINTER(xpon->graph, NULL);
	synchronize_net();
	/* Service netdevs are graph-owned.  Wait for every raw GDM2 NAPI poll
	 * that could still carry one of those devices in skb->dev before
	 * unregistering or freeing any endpoint. */
	airoha_xpon_qdma_sync_rx(xpon->qdma);
	xpon_graph_retire_endpoints(old, NULL);
	kvfree(old);
	xpon_graph_unprepare_endpoints(xpon->rollback_graph);
	kvfree(xpon->rollback_graph);
	xpon->rollback_graph = NULL;
	xpon_graph_unprepare_endpoints(xpon->pending_graph);
	kvfree(xpon->pending_graph);
	xpon->pending_graph = NULL;
	if (!xpon->qdma_fault && !xpon->reconcile_required)
		xpon->service_fenced = false;
	xpon_update_carrier_locked(xpon);
	return ret;
}

static struct airoha_xpon_service_graph *
xpon_pending_graph(struct airoha_xpon *xpon, u32 generation)
{
	const struct airoha_xpon_service_graph *active;

	active = rcu_dereference_protected(xpon->graph,
					  lockdep_is_held(&xpon->lock));
	if (!generation || (active && generation <= active->generation))
		return ERR_PTR(-ESTALE);
	if (!xpon->pending_graph)
		return ERR_PTR(-ENOENT);
	if (xpon->pending_graph->generation != generation)
		return ERR_PTR(-EBUSY);
	return xpon->pending_graph;
}

static struct airoha_xpon_service_gem *
xpon_graph_find_gem(struct airoha_xpon_service_graph *graph, u16 port)
{
	u16 index;

	for (index = 0; index < graph->gem_count; index++)
		if (graph->gem[index].port_id == port)
			return &graph->gem[index];
	return NULL;
}

static const struct airoha_xpon_service_gem *
xpon_graph_find_gem_const(const struct airoha_xpon_service_graph *graph,
			  u16 port)
{
	u16 index;

	if (!graph)
		return NULL;
	for (index = 0; index < graph->gem_count; index++)
		if (graph->gem[index].port_id == port)
			return &graph->gem[index];
	return NULL;
}

static const struct airoha_xpon_qos_queue *
xpon_graph_find_queue_const(const struct airoha_xpon_service_graph *graph,
			    u16 entity)
{
	u16 index;

	for (index = 0; index < graph->qos_queue_count; index++)
		if (graph->qos_queue[index].valid &&
		    graph->qos_queue[index].id == entity)
			return &graph->qos_queue[index];
	return NULL;
}

static const struct airoha_xpon_qos_scheduler *
xpon_graph_find_scheduler_const(const struct airoha_xpon_service_graph *graph,
				u16 entity)
{
	u16 index;

	for (index = 0; index < graph->scheduler_count; index++)
		if (graph->scheduler[index].valid &&
		    graph->scheduler[index].id == entity)
			return &graph->scheduler[index];
	return NULL;
}

static __maybe_unused struct airoha_xpon_traffic_descriptor *
xpon_graph_find_td(struct airoha_xpon_service_graph *graph, u16 entity)
{
	u16 index;

	for (index = 0; index < graph->traffic_descriptor_count; index++)
		if (graph->traffic_descriptor[index].valid &&
		    graph->traffic_descriptor[index].id == entity)
			return &graph->traffic_descriptor[index];
	return NULL;
}

static const struct airoha_xpon_traffic_descriptor *
xpon_graph_find_td_const(const struct airoha_xpon_service_graph *graph,
			 u16 entity)
{
	u16 index;

	for (index = 0; index < graph->traffic_descriptor_count; index++)
		if (graph->traffic_descriptor[index].valid &&
		    graph->traffic_descriptor[index].id == entity)
			return &graph->traffic_descriptor[index];
	return NULL;
}

static int
xpon_graph_tcont_index_by_entity(const struct airoha_xpon_service_graph *graph,
				 u16 entity)
{
	u8 index;

	for (index = 0; index < XPON_MAX_TCONTS; index++)
		if (graph->tcont[index].valid &&
		    graph->tcont[index].entity_id == entity)
			return index;
	return -ENOENT;
}

static int
xpon_scheduler_tcont(const struct airoha_xpon_service_graph *graph,
		     const struct airoha_xpon_qos_scheduler *scheduler,
		     u8 *policy)
{
	u16 seen[XPON_MAX_SCHEDULERS];
	u16 count = 0;
	bool scheduling_seen = false;

	while (scheduler) {
		u16 index;

		if (!scheduler->valid || scheduler->policy > 2)
			return -EINVAL;
		for (index = 0; index < count; index++)
			if (seen[index] == scheduler->id)
				return -ELOOP;
		if (count == ARRAY_SIZE(seen))
			return -ELOOP;
		seen[count++] = scheduler->id;
		if (scheduler->policy && scheduling_seen)
			return -EOPNOTSUPP;
		if (scheduler->policy) {
			*policy = scheduler->policy;
			scheduling_seen = true;
		}
		if (scheduler->tcont_entity)
			return xpon_graph_tcont_index_by_entity(
				graph, scheduler->tcont_entity);
		if (!scheduler->parent_id)
			return -ENOENT;
		scheduler = xpon_graph_find_scheduler_const(
			graph, scheduler->parent_id);
	}
	return -ENOENT;
}

static int xpon_queue_tcont(const struct airoha_xpon_service_graph *graph,
			    const struct airoha_xpon_qos_queue *queue,
			    u8 *policy)
{
	const struct airoha_xpon_qos_scheduler *scheduler;
	int logical;

	if (queue->parent_type == AIROHA_XPON_QUEUE_PARENT_TCONT) {
		logical = xpon_graph_tcont_index_by_entity(graph,
							  queue->parent_entity);
		if (logical >= 0 && !*policy)
			*policy = graph->tcont[logical].policy == 2 ? 2 : 1;
		return logical;
	}
	if (queue->parent_type != AIROHA_XPON_QUEUE_PARENT_SCHEDULER)
		return -EOPNOTSUPP;
	scheduler = xpon_graph_find_scheduler_const(graph,
			queue->scheduler_id ? queue->scheduler_id :
			queue->parent_entity);
	if (!scheduler)
		return -ENOENT;
	return xpon_scheduler_tcont(graph, scheduler, policy);
}

static int xpon_alloc_channel(const struct airoha_xpon *xpon, u16 alloc_id);

static int xpon_assign_td_slots(struct airoha_xpon_service_graph *graph)
{
	u16 i, j;

	for (i = 0; i < graph->traffic_descriptor_count; i++) {
		struct airoha_xpon_traffic_descriptor *td =
			&graph->traffic_descriptor[i];
		u8 slot = 0;

		if (!td->valid || !td->id)
			return -EINVAL;
		if (td->colour_mode || td->ingress_marking ||
		    td->egress_marking ||
		    (td->meter_type != 0 && td->meter_type != 2))
			return -EOPNOTSUPP;
		if (!td->pir) {
			if (td->cir || td->cbs || td->pbs)
				return -EINVAL;
		} else if (td->pir < td->cir || td->pbs < td->cbs) {
			return -EINVAL;
		}
		for (j = 0; j < graph->traffic_descriptor_count; j++) {
			const struct airoha_xpon_traffic_descriptor *other =
				&graph->traffic_descriptor[j];

			if (i != j && other->valid && other->id == td->id)
				return -EEXIST;
			if (other->valid && other->id < td->id)
				slot++;
		}
		if (slot >= AIROHA_XPON_QDMA_CHANNELS)
			return -ENOSPC;
		td->slot = slot;
	}
	return 0;
}

static int xpon_validate_qos(struct airoha_xpon *xpon,
			     struct airoha_xpon_service_graph *graph)
{
	u16 i, j;
	int ret;

	for (i = 0; i < graph->scheduler_count; i++) {
		const struct airoha_xpon_qos_scheduler *scheduler =
			&graph->scheduler[i];
		u8 policy = 0;

		if (!scheduler->valid || !scheduler->id ||
		    scheduler->policy > AIROHA_XPON_SCHEDULER_WRR ||
		    (!!scheduler->tcont_entity == !!scheduler->parent_id) ||
		    (scheduler->parent_id && scheduler->priority_weight))
			return -EINVAL;
		for (j = i + 1; j < graph->scheduler_count; j++)
			if (graph->scheduler[j].valid &&
			    graph->scheduler[j].id == scheduler->id)
				return -EEXIST;
		ret = xpon_scheduler_tcont(graph, scheduler, &policy);
		if (ret < 0)
			return ret;
	}
	ret = xpon_assign_td_slots(graph);
	if (ret)
		return ret;
	for (i = 0; i < graph->qos_queue_count; i++) {
		const struct airoha_xpon_qos_queue *queue =
			&graph->qos_queue[i];
		u8 policy = 0;
		int logical, channel;

		if (!queue->valid || !queue->id || queue->hw_queue >= 8 ||
		    queue->omci_priority > 7 ||
		    queue->hw_queue != ((~queue->omci_priority) & 7) ||
		    (queue->direction != AIROHA_XPON_SERVICE_UPSTREAM &&
		     queue->direction != AIROHA_XPON_SERVICE_DOWNSTREAM))
			return -EINVAL;
		for (j = i + 1; j < graph->qos_queue_count; j++)
			if (graph->qos_queue[j].valid &&
			    graph->qos_queue[j].id == queue->id)
				return -EEXIST;
		if (queue->traffic_descriptor_id &&
		    !xpon_graph_find_td_const(graph,
					     queue->traffic_descriptor_id))
			return -ENOENT;
		if (queue->direction == AIROHA_XPON_SERVICE_DOWNSTREAM) {
			/* The PON-facing QDMA meter is upstream-only.  Stock GW040
			 * explicitly rejects a downstream PQ traffic-scheduler pointer;
			 * downstream TD shaping instead uses a separate MT7530/UNI trTCM
			 * backend.  Inventory is valid, but do not pretend the missing
			 * OpenWrt switch-shaping port was applied. */
			if (queue->parent_type != AIROHA_XPON_QUEUE_PARENT_UNI ||
			    queue->scheduler_id ||
			    queue->traffic_descriptor_id)
				return -EOPNOTSUPP;
			for (j = 0; j < i; j++)
				if (graph->qos_queue[j].valid &&
				    graph->qos_queue[j].direction ==
				    AIROHA_XPON_SERVICE_DOWNSTREAM &&
				    graph->qos_queue[j].parent_entity ==
				    queue->parent_entity &&
				    graph->qos_queue[j].hw_queue ==
				    queue->hw_queue)
					return -EEXIST;
			continue;
		}
		if (queue->parent_type ==
		    AIROHA_XPON_QUEUE_PARENT_SCHEDULER) {
			if (!queue->scheduler_id ||
			    queue->scheduler_id != queue->parent_entity)
				return -EINVAL;
		} else if (queue->parent_type ==
			   AIROHA_XPON_QUEUE_PARENT_TCONT) {
			if (queue->scheduler_id)
				return -EINVAL;
		} else {
			return -EOPNOTSUPP;
		}
		logical = xpon_queue_tcont(graph, queue, &policy);
		if (logical < 0)
			return logical;
		for (j = 0; j < i; j++) {
			const struct airoha_xpon_qos_queue *other =
				&graph->qos_queue[j];
			u8 other_policy = 0;
			int other_logical;

			if (!other->valid ||
			    other->direction != AIROHA_XPON_SERVICE_UPSTREAM ||
			    other->hw_queue != queue->hw_queue)
				continue;
			other_logical = xpon_queue_tcont(graph, other,
							&other_policy);
			if (other_logical < 0)
				return other_logical;
			if (other_logical == logical)
				return -EEXIST;
		}
		channel = xpon_alloc_channel(xpon,
				graph->tcont[logical].alloc_id);
		if (channel <= 0)
			return channel ? channel : -EINVAL;
	}
	for (i = 0; i < graph->gem_count; i++) {
		const struct airoha_xpon_service_gem *gem = &graph->gem[i];
		const struct airoha_xpon_qos_queue *queue;

		if (gem->upstream_queue) {
			queue = xpon_graph_find_queue_const(graph,
							   gem->upstream_queue);
			if (!queue ||
			    queue->direction != AIROHA_XPON_SERVICE_UPSTREAM)
				return -ENOENT;
		}
		if (gem->upstream_td &&
		    !xpon_graph_find_td_const(graph, gem->upstream_td))
			return -ENOENT;
		if (gem->downstream_queue) {
			queue = xpon_graph_find_queue_const(graph,
							   gem->downstream_queue);
			if (!queue ||
			    queue->direction != AIROHA_XPON_SERVICE_DOWNSTREAM)
				return -ENOENT;
		}
		/* Stock binds this through its downstream switch trTCM table.  The
		 * EN7523/QDMA upstream meter cannot substitute for that backend. */
		if (gem->downstream_td)
			return -EOPNOTSUPP;
	}
	return 0;
}

static int xpon_alloc_channel(const struct airoha_xpon *xpon, u16 alloc_id)
{
	u8 channel;

	for (channel = 0; channel < XPON_MAX_TCONTS; channel++)
		if (xpon->tcont[channel].valid &&
		    xpon->tcont[channel].alloc_id == alloc_id)
			return channel;
	return -ENOENT;
}

static bool
xpon_inverse_tag_reconstructable(const struct airoha_xpon_service_rule *rule,
				 u8 index)
{
	const struct airoha_xpon_vlan_tag *tag =
		xpon_match_tag_at(&rule->match, index);

	if (!tag || tag->vid > 4094 || tag->pbit > 7 || tag->dei > 1)
		return false;
	return rule->transform.input_tpid ||
	       tag->tpid_mode == AIROHA_XPON_TPID_8100;
}

static bool xpon_match_equal(const struct airoha_xpon_match *left,
			     const struct airoha_xpon_match *right)
{
	return left->outer.vid == right->outer.vid &&
	       left->outer.pbit == right->outer.pbit &&
	       left->outer.tpid_mode == right->outer.tpid_mode &&
	       left->outer.dei == right->outer.dei &&
	       left->inner.vid == right->inner.vid &&
	       left->inner.pbit == right->inner.pbit &&
	       left->inner.tpid_mode == right->inner.tpid_mode &&
	       left->inner.dei == right->inner.dei &&
	       left->dscp_mask == right->dscp_mask &&
	       left->dscp_non_ip == right->dscp_non_ip &&
	       left->ethertype == right->ethertype &&
	       left->precedence == right->precedence &&
	       left->tag_count == right->tag_count &&
	       left->extended_criteria == right->extended_criteria;
}

static u32
xpon_endpoint_service_id(const struct airoha_xpon_service_endpoint *endpoint)
{
	u8 canonical[14];

	canonical[0] = 'x';
	canonical[1] = 'p';
	canonical[2] = 's';
	canonical[3] = AIROHA_XPON_GENL_VERSION;
	put_unaligned_be16(endpoint->bridge_id, canonical + 4);
	put_unaligned_be16(endpoint->ani_bridge_port, canonical + 6);
	put_unaligned_be16(endpoint->uni_bridge_port, canonical + 8);
	put_unaligned_be16(endpoint->entity_id, canonical + 10);
	canonical[12] = endpoint->type;
	canonical[13] = endpoint->port_number;
	return xpon_crc32c(canonical, sizeof(canonical));
}

static int xpon_validate_graph(struct airoha_xpon *xpon,
			       struct airoha_xpon_service_graph *graph)
{
	u16 i, j;
	int ret;

	if (graph->tcont_count > XPON_MAX_TCONTS - 1 ||
	    graph->activation_epoch != xpon->activation_epoch)
		return -EINVAL;
	/* MIB Reset is empty, while normal OLT provisioning can already contain
	 * valid T-CONT/GEM/QoS objects before any endpoint/rule closure exists.
	 * Validate and program that non-forwarding graph transactionally, but
	 * never publish an orphan endpoint or a rule without an owner. */
	if (!!graph->endpoint_count != !!graph->rule_count)
		return -EINVAL;
	for (i = 0; i < graph->endpoint_count; i++) {
		const struct airoha_xpon_service_endpoint *endpoint =
			&graph->endpoint[i];

		if (!endpoint->id ||
		    endpoint->id != xpon_endpoint_service_id(endpoint) ||
		    (endpoint->type != AIROHA_XPON_ENDPOINT_PPTP_ETHERNET_UNI &&
		     endpoint->type != AIROHA_XPON_ENDPOINT_VEIP) ||
		    endpoint->administrative_state > 1 ||
		    !endpoint->handoff_valid ||
		    (endpoint->handoff_type != AIROHA_XPON_HANDOFF_VEIP &&
		     endpoint->handoff_type != AIROHA_XPON_HANDOFF_PPTP_UNI) ||
		    (endpoint->type == AIROHA_XPON_ENDPOINT_VEIP &&
		     (endpoint->handoff_type != AIROHA_XPON_HANDOFF_VEIP ||
		      endpoint->local_slot)) ||
		    (endpoint->type ==
		     AIROHA_XPON_ENDPOINT_PPTP_ETHERNET_UNI &&
		     (endpoint->handoff_type !=
			AIROHA_XPON_HANDOFF_PPTP_UNI ||
		      endpoint->local_slot != endpoint->port_number)))
			return -EINVAL;
		for (j = i + 1; j < graph->endpoint_count; j++)
			if (graph->endpoint[j].id == endpoint->id)
				return -EEXIST;
	}
	for (i = 0; i < XPON_MAX_TCONTS; i++) {
		if (!graph->tcont[i].valid)
			continue;
		if (graph->tcont[i].alloc_id > 0x0fff ||
		    graph->tcont[i].policy > AIROHA_XPON_SCHEDULER_WRR)
			return -EINVAL;
		for (j = i + 1; j < XPON_MAX_TCONTS; j++)
			if (graph->tcont[j].valid &&
			    (graph->tcont[j].alloc_id ==
			     graph->tcont[i].alloc_id ||
			     graph->tcont[j].entity_id ==
			     graph->tcont[i].entity_id))
				return -EEXIST;
	}
	for (i = 0; i < graph->gem_count; i++) {
		struct airoha_xpon_service_gem *gem = &graph->gem[i];

		if (gem->port_id >= XPON_MAX_GEM_PORTS ||
		    (xpon->omci_gem_valid &&
		     gem->port_id == xpon->omci_gem_port) ||
		    gem->direction < 1 || gem->direction > 3 ||
		    (gem->direction != 2 &&
		     (gem->logical_tcont >= XPON_MAX_TCONTS ||
		      !graph->tcont[gem->logical_tcont].valid ||
		      xpon_alloc_channel(xpon,
			graph->tcont[gem->logical_tcont].alloc_id) <= 0)))
			return -EINVAL;
		for (j = i + 1; j < graph->gem_count; j++)
			if (graph->gem[j].port_id == gem->port_id)
				return -EEXIST;
		if (gem->direction != 2)
			gem->alloc_id =
				graph->tcont[gem->logical_tcont].alloc_id;
	}
	ret = xpon_validate_qos(xpon, graph);
	if (ret)
		return ret;
	for (i = 0; i < graph->rule_count; i++) {
		struct airoha_xpon_service_rule *rule = &graph->rule[i];
		const struct airoha_xpon_service_gem *gem =
			xpon_graph_find_gem_const(graph, rule->gem_port);
		const struct airoha_xpon_qos_queue *queue = NULL;
		const struct airoha_xpon_traffic_descriptor *td;
		u16 td_id = 0;
		int channel = 0;

		if (!rule->direction ||
		    rule->direction & ~(AIROHA_XPON_SERVICE_UPSTREAM |
					AIROHA_XPON_SERVICE_DOWNSTREAM) ||
		    !gem || rule->queue >= 8 ||
		    !xpon_graph_find_endpoint_const(graph, rule->endpoint_id) ||
		    (rule->match.tag_count != AIROHA_XPON_TAGS_UNTAGGED &&
		     rule->match.tag_count != AIROHA_XPON_TAGS_SINGLE &&
		     rule->match.tag_count != AIROHA_XPON_TAGS_DOUBLE &&
		     rule->match.tag_count != AIROHA_XPON_TAGS_ANY) ||
		    rule->match.extended_criteria > 2 ||
		    rule->transform.remove_tags > 2 ||
		    rule->transform.add_tags > 2 ||
		    (rule->match.tag_count == AIROHA_XPON_TAGS_ANY &&
		     (rule->transform.remove_tags ||
		      rule->transform.add_tags)) ||
		    (rule->match.tag_count != AIROHA_XPON_TAGS_ANY &&
		     rule->transform.remove_tags > rule->match.tag_count) ||
		    (rule->match.tag_count != AIROHA_XPON_TAGS_ANY &&
		     rule->match.tag_count - rule->transform.remove_tags +
		     rule->transform.add_tags > AIROHA_XPON_TAGS_DOUBLE) ||
		    rule->transform.downstream_mode >
			AIROHA_XPON_DOWNSTREAM_STRIP_OUTER ||
		    rule->transform.flags &
			~(XPON_TRANSFORM_FLAG_DISCARD |
			  XPON_TRANSFORM_FLAG_DEFAULT |
			  XPON_TRANSFORM_FLAG_REQUIRES_V4) ||
		    (rule->direction & AIROHA_XPON_SERVICE_UPSTREAM &&
		     gem->direction == 2) ||
		    (rule->direction & AIROHA_XPON_SERVICE_DOWNSTREAM &&
		     gem->direction == 1))
			return -EINVAL;
		if ((rule->direction & AIROHA_XPON_SERVICE_DOWNSTREAM) &&
		    (rule->transform.flags & XPON_TRANSFORM_FLAG_DEFAULT) &&
		    !(rule->transform.flags & XPON_TRANSFORM_FLAG_DISCARD)) {
			switch (rule->transform.downstream_mode) {
			case AIROHA_XPON_DOWNSTREAM_TRANSPARENT:
			case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_PBIT_FORWARD:
			case AIROHA_XPON_DOWNSTREAM_INVERSE_VID_FORWARD:
			case AIROHA_XPON_DOWNSTREAM_INVERSE_PBIT_FORWARD:
			case AIROHA_XPON_DOWNSTREAM_STRIP_OUTER:
				break;
			default:
				return -EOPNOTSUPP;
			}
		}
		/* DEFAULT is not a classifier row.  It is the sole downstream
		 * unmatched policy for a GEM, so accepting upstream/bidirectional or
		 * selective DEFAULT rows would make lookup semantics ambiguous. */
		if ((rule->transform.flags & XPON_TRANSFORM_FLAG_DEFAULT) &&
		    (rule->direction != AIROHA_XPON_SERVICE_DOWNSTREAM ||
		     rule->match.tag_count != AIROHA_XPON_TAGS_ANY))
			return -EINVAL;
		if (rule->match.outer.vid > AIROHA_XPON_VID_COPY_OUTER ||
		    rule->match.inner.vid > AIROHA_XPON_VID_COPY_OUTER ||
		    rule->transform.outer.vid > AIROHA_XPON_VID_COPY_OUTER ||
		    rule->transform.inner.vid > AIROHA_XPON_VID_COPY_OUTER ||
		    (rule->match.outer.pbit > AIROHA_XPON_PBIT_FROM_DSCP &&
		     rule->match.outer.pbit != 15) ||
		    (rule->match.inner.pbit > AIROHA_XPON_PBIT_FROM_DSCP &&
		     rule->match.inner.pbit != 15) ||
		    (rule->transform.outer.pbit >
		     AIROHA_XPON_PBIT_FROM_DSCP &&
		     rule->transform.outer.pbit != 15) ||
		    (rule->transform.inner.pbit >
		     AIROHA_XPON_PBIT_FROM_DSCP &&
		     rule->transform.inner.pbit != 15) ||
		    /* DSCP is an upstream subscriber-side classifier only.  A
		     * downstream inverse rule may retain FROM_DSCP as a wildcard for
		     * the OLT-side tag because it never executes the forward transform. */
		    (rule->match.dscp_mask && rule->match.dscp_non_ip) ||
		    rule->match.dscp_non_ip > 1 ||
		    ((rule->match.dscp_mask || rule->match.dscp_non_ip) &&
		     rule->direction != AIROHA_XPON_SERVICE_UPSTREAM) ||
		    ((rule->transform.outer.pbit ==
		      AIROHA_XPON_PBIT_FROM_DSCP ||
		      rule->transform.inner.pbit ==
		      AIROHA_XPON_PBIT_FROM_DSCP) &&
		     rule->direction != AIROHA_XPON_SERVICE_DOWNSTREAM))
			return -EOPNOTSUPP;
		if (rule->direction & AIROHA_XPON_SERVICE_DOWNSTREAM) {
			u8 removed;

			if (rule->transform.downstream_mode !=
			    AIROHA_XPON_DOWNSTREAM_TRANSPARENT &&
			    rule->transform.downstream_mode !=
			    AIROHA_XPON_DOWNSTREAM_STRIP_OUTER)
				for (removed = 0;
				     removed < rule->transform.remove_tags;
				     removed++)
					if (!xpon_inverse_tag_reconstructable(
						    rule, removed))
						return -EOPNOTSUPP;
		}
		if (rule->direction & AIROHA_XPON_SERVICE_UPSTREAM) {
			if (rule->logical_tcont != gem->logical_tcont ||
			    rule->logical_tcont >= XPON_MAX_TCONTS ||
			    !graph->tcont[rule->logical_tcont].valid)
				return -EINVAL;
			rule->alloc_id =
				graph->tcont[rule->logical_tcont].alloc_id;
			channel = xpon_alloc_channel(xpon, rule->alloc_id);
			if (channel <= 0)
				return channel ? channel : -EINVAL;
			if (gem->upstream_queue) {
				u8 policy = 0;
				int queue_logical;

				queue = xpon_graph_find_queue_const(
					graph, gem->upstream_queue);
				if (!queue || queue->hw_queue != rule->queue)
					return -EINVAL;
				queue_logical =
					xpon_queue_tcont(graph, queue, &policy);
				if (queue_logical < 0 ||
				    queue_logical != gem->logical_tcont)
					return queue_logical < 0 ?
						queue_logical : -EINVAL;
				td_id = queue->traffic_descriptor_id;
			}
			if (gem->upstream_td) {
				if (td_id && td_id != gem->upstream_td)
					return -EINVAL;
				td_id = gem->upstream_td;
			}
			if (td_id) {
				td = xpon_graph_find_td_const(graph, td_id);
				if (!td)
					return -ENOENT;
				rule->meter = td->slot;
			} else {
				rule->meter = AIROHA_XPON_QDMA_METER_NONE;
			}
		} else {
			rule->alloc_id = 0xffff;
			rule->meter = AIROHA_XPON_QDMA_METER_NONE;
		}
		rule->channel = channel;
		for (j = i + 1; j < graph->rule_count; j++) {
			const struct airoha_xpon_service_rule *other =
				&graph->rule[j];

			if (rule->service_id == other->service_id)
				return -EEXIST;
			/* Class 171 normally installs several disjoint rows at the same
			 * precedence.  Reject only an identical classifier; overlaps
			 * which are not byte-identical remain fail-closed at lookup. */
			if ((rule->direction & AIROHA_XPON_SERVICE_UPSTREAM) &&
			    (other->direction & AIROHA_XPON_SERVICE_UPSTREAM) &&
			    rule->endpoint_id == other->endpoint_id &&
			    xpon_match_equal(&rule->match, &other->match))
				return -EEXIST;
			if ((rule->direction & AIROHA_XPON_SERVICE_DOWNSTREAM) &&
			    (other->direction & AIROHA_XPON_SERVICE_DOWNSTREAM) &&
			    rule->gem_port == other->gem_port) {
				if ((rule->transform.flags &
				     XPON_TRANSFORM_FLAG_DEFAULT) &&
				    (other->transform.flags &
				     XPON_TRANSFORM_FLAG_DEFAULT))
					return -EEXIST;
				/* One GEM can carry many class-171 rows, but unmatched
				 * policy and local owner are properties of the downstream
				 * service, not of an arbitrary row. */
				if (rule->endpoint_id != other->endpoint_id ||
				    rule->transform.downstream_mode !=
				    other->transform.downstream_mode)
					return -EINVAL;
				if (xpon_match_equal(&rule->match, &other->match))
					return -EEXIST;
			}
		}
	}
	for (i = 0; i < graph->endpoint_count; i++) {
		u8 directions = 0;

		for (j = 0; j < graph->rule_count; j++)
			if (graph->rule[j].endpoint_id == graph->endpoint[i].id)
				directions |= graph->rule[j].direction;
		/* Publishing an orphan or one-way handoff could make xpon-wan
		 * start PPP/DHCP on a netdev which can never carry a complete
		 * Internet service. */
		if ((directions & (AIROHA_XPON_SERVICE_UPSTREAM |
				   AIROHA_XPON_SERVICE_DOWNSTREAM)) !=
		    (AIROHA_XPON_SERVICE_UPSTREAM |
		     AIROHA_XPON_SERVICE_DOWNSTREAM))
			return -ENOLINK;
	}
	return 0;
}

static bool xpon_graph_ready_locked(struct airoha_xpon *xpon,
	const struct airoha_xpon_service_graph *graph)
{
	u16 index;

	if (!graph || !graph->rule_count)
		return false;
	for (index = 0; index < graph->endpoint_count; index++)
		if (!graph->endpoint[index].registered ||
		    !graph->endpoint[index].dev ||
		    !graph->endpoint[index].handoff_valid)
			return false;
	for (index = 0; index < graph->gem_count; index++)
		if (!xpon->gem[graph->gem[index].port_id].valid)
			return false;
	for (index = 0; index < graph->rule_count; index++) {
		const struct airoha_xpon_service_rule *rule = &graph->rule[index];

		if (!(rule->direction & AIROHA_XPON_SERVICE_UPSTREAM))
			continue;
		if (rule->channel >= XPON_MAX_TCONTS ||
		    !xpon->tcont[rule->channel].valid ||
		    xpon->tcont[rule->channel].alloc_id != rule->alloc_id)
			return false;
	}
	return true;
}

static u32 xpon_count_tconts(const struct airoha_xpon *xpon)
{
	u32 count = 0;
	u8 index;

	for (index = 0; index < XPON_MAX_TCONTS; index++)
		count += xpon->tcont[index].valid;
	return count;
}

static u32 xpon_count_gems(const struct airoha_xpon *xpon)
{
	u32 count = 0;
	u16 port;

	for (port = 0; port < XPON_MAX_GEM_PORTS; port++)
		count += xpon->gem[port].valid;
	return count;
}

static const struct genl_multicast_group xpon_mcgrps[] = {
	{ .name = "events" },
};

static void xpon_emit_event(struct airoha_xpon *xpon,
			    enum airoha_xpon_event event, u8 old_state,
			    u8 new_state)
{
	const struct airoha_xpon_service_graph *graph;
	struct sk_buff *message;
	u32 generation = 0;
	void *header;

	rcu_read_lock();
	graph = rcu_dereference(xpon->graph);
	if (graph)
		generation = graph->generation;
	rcu_read_unlock();
	message = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!message)
		return;
	header = genlmsg_put(message, 0, 0, &airoha_xpon_genl_family, 0,
			     AIROHA_XPON_CMD_EVENT);
	if (!header ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_ABI_VERSION,
			AIROHA_XPON_GENL_VERSION) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_GENERATION, generation) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			      READ_ONCE(xpon->activation_epoch),
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_EVENT_TYPE, event) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_OLD_STATE, old_state) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_NEW_STATE, new_state)) {
		nlmsg_free(message);
		return;
	}
	genlmsg_end(message, header);
	genlmsg_multicast(&airoha_xpon_genl_family, message, 0, 0, GFP_KERNEL);
}

static void xpon_emit_los_event(struct airoha_xpon *xpon,
				enum airoha_xpon_event event, bool asserted)
{
	const struct airoha_xpon_service_graph *graph;
	struct sk_buff *message;
	u32 generation = 0;
	void *header;

	rcu_read_lock();
	graph = rcu_dereference(xpon->graph);
	if (graph)
		generation = graph->generation;
	rcu_read_unlock();
	message = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!message)
		return;
	header = genlmsg_put(message, 0, 0, &airoha_xpon_genl_family, 0,
			     AIROHA_XPON_CMD_EVENT);
	if (!header ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_ABI_VERSION,
			AIROHA_XPON_GENL_VERSION) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_GENERATION, generation) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			      READ_ONCE(xpon->activation_epoch),
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_EVENT_TYPE, event) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_LOS_VALID, 1) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_LOS_ASSERTED, asserted)) {
		nlmsg_free(message);
		return;
	}
	genlmsg_end(message, header);
	genlmsg_multicast(&airoha_xpon_genl_family, message, 0, 0, GFP_KERNEL);
}

static struct airoha_xpon *xpon_lock_global(void)
{
	mutex_lock(&xpon_global_lock);
	if (!xpon_global) {
		mutex_unlock(&xpon_global_lock);
		return NULL;
	}
	mutex_lock(&xpon_global->lock);
	return xpon_global;
}

static void xpon_unlock_global(struct airoha_xpon *xpon)
{
	mutex_unlock(&xpon->lock);
	mutex_unlock(&xpon_global_lock);
}

static int xpon_validate_query(const struct genl_info *info)
{
	if (!info->attrs[AIROHA_XPON_ATTR_ABI_VERSION] ||
	    nla_get_u16(info->attrs[AIROHA_XPON_ATTR_ABI_VERSION]) !=
		AIROHA_XPON_GENL_VERSION)
		return -EPROTONOSUPPORT;
	/* Queries use zero as the explicit wildcard because a newly started
	 * daemon cannot know the cur activation epoch or generation yet. */
	if (!info->attrs[AIROHA_XPON_ATTR_GENERATION] ||
	    !info->attrs[AIROHA_XPON_ATTR_ACTIVATION_EPOCH] ||
	    nla_get_u32(info->attrs[AIROHA_XPON_ATTR_GENERATION]) ||
	    nla_get_u64(info->attrs[AIROHA_XPON_ATTR_ACTIVATION_EPOCH]))
		return -EINVAL;
	return 0;
}

static int xpon_status_reply(struct genl_info *info, struct airoha_xpon *xpon)
{
	const struct airoha_xpon_service_graph *graph;
	struct sk_buff *message;
	struct airoha_xpon_stats stats;
	u32 status_flags = 0;
	u32 generation = 0;
	u16 endpoints = 0;
	void *header;
	int ret;

	graph = rcu_dereference_protected(xpon->graph,
					lockdep_is_held(&xpon->lock));
	if (graph) {
		generation = graph->generation;
		endpoints = graph->endpoint_count;
	}
	if (xpon->reconcile_required)
		status_flags |= AIROHA_XPON_STATUS_RECONCILE_REQUIRED;
	if (xpon->service_fenced)
		status_flags |= AIROHA_XPON_STATUS_GRAPH_FENCED;
	if (xpon->pending_graph)
		status_flags |= AIROHA_XPON_STATUS_CANDIDATE_OPEN;
	if (xpon->qdma_fault)
		status_flags |= AIROHA_XPON_STATUS_QDMA_FAULT;
	if (READ_ONCE(xpon->reset_reconcile_pending))
		status_flags |= AIROHA_XPON_STATUS_RESET_PENDING;
	spin_lock(&xpon->stats_lock);
	stats = xpon->stats;
	spin_unlock(&xpon->stats_lock);

	message = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!message)
		return -ENOMEM;
	header = genlmsg_put_reply(message, info, &airoha_xpon_genl_family, 0,
				   AIROHA_XPON_CMD_STATUS_GET);
	if (!header) {
		ret = -EMSGSIZE;
		goto out_free;
	}
	if (nla_put_u16(message, AIROHA_XPON_ATTR_ABI_VERSION,
			AIROHA_XPON_GENL_VERSION) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_GENERATION, generation) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			      xpon->activation_epoch,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_STATUS_FLAGS, status_flags) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_STATE, xpon->state) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_ONU_ID, xpon->onu_id) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_OMCC_VALID,
		       xpon->omci_gem_valid) ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_OMCC_PORT_ID,
			xpon->omci_gem_port) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_LOS_VALID,
		       xpon->los_known) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_LOS_ASSERTED,
		       xpon->los_known && xpon->los_asserted) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_LOF_ASSERTED,
		       xpon->lof_asserted) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_ROGUE_ASSERTED,
		       xpon->rogue_latched) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_CARRIER,
		       xpon->pon_dev && netif_carrier_ok(xpon->pon_dev)) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_CALIBRATION_VALID,
		       xpon->calibration_valid) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_OPTICAL_FAULT,
		       xpon->optical_fault) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_DDMI_VALID,
		       xpon->ddmi_valid) ||
	    nla_put_s16(message, AIROHA_XPON_ATTR_DDMI_TEMPERATURE,
			xpon->ddmi_temperature) ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_DDMI_VOLTAGE,
			xpon->ddmi_voltage) ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_DDMI_BIAS_CURRENT,
			xpon->ddmi_bias_current) ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_DDMI_TX_POWER,
			xpon->ddmi_tx_power) ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_DDMI_RX_POWER,
			xpon->ddmi_rx_power) ||
	    nla_put_u8(message, AIROHA_XPON_ATTR_DDMI_ALARM,
		       xpon->ddmi_alarm) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_PLOAMD_RX,
			      stats.ploamd_rx, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_PLOAMU_TX,
			      stats.ploamu_tx, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_RX_DROPS,
			      stats.rx_drops, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_TX_DROPS,
			      stats.tx_drops, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_TCONT_COUNT,
			xpon_count_tconts(xpon)) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_GEM_COUNT,
			xpon_count_gems(xpon)) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_ENDPOINT_COUNT, endpoints) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_GRAPH_COMMITS,
			      stats.graph_commits, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_ROLLBACKS,
			      stats.graph_rollbacks, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_RECONCILES,
			      stats.reconcile_events, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_QDMA_RESETS,
			      stats.qdma_resets, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_GRANT_DONE,
			      stats.grant_done, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_BWMAP_ERRORS,
			      stats.bwmap_errors, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_FIFO_ERRORS,
			      stats.fifo_errors, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message,
			      AIROHA_XPON_ATTR_GEM_INTERLEAVE_ERRORS,
			      stats.gem_interleave_errors,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_TX_LATE,
			      stats.tx_late, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message,
			      AIROHA_XPON_ATTR_ALIGNMENT_UNDERRUN,
			      stats.alignment_underrun,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_POP_UP_IRQS,
			      stats.pop_up_irqs, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_FEC_STOP_EVENTS,
			      stats.fec_stop_events,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message,
			      AIROHA_XPON_ATTR_OPTICAL_WATCHDOG_RESETS,
			      stats.optical_watchdog_resets,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_BER_INTERVALS,
			      stats.ber_intervals, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_BIP_ERRORS,
			      stats.bip_errors, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_REI_TX,
			      stats.rei_tx, AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_FEC_CORRECTED_BYTES,
			      stats.fec_corrected_bytes,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message,
			      AIROHA_XPON_ATTR_FEC_CORRECTED_CODEWORDS,
			      stats.fec_corrected_codewords,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message,
			      AIROHA_XPON_ATTR_FEC_UNCORRECTABLE_CODEWORDS,
			      stats.fec_uncorrectable_codewords,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_FEC_TOTAL_CODEWORDS,
			      stats.fec_total_codewords,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_FEC_SECONDS,
			      stats.fec_seconds,
			      AIROHA_XPON_ATTR_UNSPEC)) {
		ret = -EMSGSIZE;
		goto out_cancel;
	}
	genlmsg_end(message, header);
	return genlmsg_reply(message, info);
out_cancel:
	genlmsg_cancel(message, header);
out_free:
	nlmsg_free(message);
	return ret;
}

static int xpon_cmd_status_get(struct sk_buff *skb, struct genl_info *info)
{
	struct airoha_xpon *xpon = xpon_lock_global();
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_validate_query(info);
	if (!ret)
		ret = xpon_status_reply(info, xpon);
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_caps_get(struct sk_buff *skb, struct genl_info *info)
{
	const struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	struct sk_buff *message;
	u32 generation = 0;
	void *header;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_validate_query(info);
	if (ret)
		goto out_unlock;
	graph = rcu_dereference_protected(xpon->graph,
					 lockdep_is_held(&xpon->lock));
	if (graph)
		generation = graph->generation;
	message = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!message) {
		ret = -ENOMEM;
		goto out_unlock;
	}
	header = genlmsg_put_reply(message, info, &airoha_xpon_genl_family, 0,
				   AIROHA_XPON_CMD_CAPS_GET);
	if (!header ||
	    nla_put_u16(message, AIROHA_XPON_ATTR_ABI_VERSION,
			AIROHA_XPON_GENL_VERSION) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_GENERATION, generation) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			      xpon->activation_epoch,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_CAPABILITIES,
			      AIROHA_XPON_CAPS_REQUIRED |
			      AIROHA_XPON_CAP_QOS_SP |
			      AIROHA_XPON_CAP_QOS_WRR |
			      AIROHA_XPON_CAP_QOS_MIXED |
			      AIROHA_XPON_CAP_TRTCM,
			      AIROHA_XPON_ATTR_UNSPEC) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_MAX_TCONTS,
			XPON_MAX_TCONTS - 1) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_MAX_GEMS,
			XPON_MAX_SERVICE_GEMS) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_MAX_QUEUES,
			XPON_MAX_QOS_QUEUES) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_MAX_SCHEDULERS,
			XPON_MAX_SCHEDULERS) ||
	    nla_put_u32(message,
			AIROHA_XPON_ATTR_MAX_TRAFFIC_DESCRIPTORS,
			XPON_MAX_TRAFFIC_DESCRIPTORS)) {
		nlmsg_free(message);
		ret = -EMSGSIZE;
		goto out_unlock;
	}
	genlmsg_end(message, header);
	ret = genlmsg_reply(message, info);
out_unlock:
	xpon_unlock_global(xpon);
	return ret;
}

static bool xpon_serial_valid(const u8 *serial)
{
	unsigned int index;

	/* G.984 serial number: four printable vendor octets followed by the
	 * four-byte vendor-specific value.  Reject malformed identity before it
	 * can arm the optical state machine, even if a privileged caller bypasses
	 * xpon-provision. */
	for (index = 0; index < 4; index++)
		if (serial[index] < 0x21 || serial[index] > 0x7e)
			return false;
	return true;
}

static int xpon_cmd_set_identity(struct sk_buff *skb, struct genl_info *info)
{
	struct airoha_xpon *xpon = xpon_lock_global();

	if (!xpon)
		return -ENODEV;
	if (!info->attrs[AIROHA_XPON_ATTR_ABI_VERSION] ||
	    nla_get_u16(info->attrs[AIROHA_XPON_ATTR_ABI_VERSION]) !=
	    AIROHA_XPON_GENL_VERSION) {
		xpon_unlock_global(xpon);
		return -EPROTONOSUPPORT;
	}
	if (xpon->active) {
		xpon_unlock_global(xpon);
		return -EBUSY;
	}
	if (!info->attrs[AIROHA_XPON_ATTR_SERIAL] ||
	    !info->attrs[AIROHA_XPON_ATTR_PASSWORD] ||
	    nla_len(info->attrs[AIROHA_XPON_ATTR_SERIAL]) != AIROHA_XPON_SERIAL_LEN ||
	    nla_len(info->attrs[AIROHA_XPON_ATTR_PASSWORD]) != AIROHA_XPON_PASSWORD_LEN) {
		xpon_unlock_global(xpon);
		return -EINVAL;
	}
	if (!xpon_serial_valid(nla_data(info->attrs[AIROHA_XPON_ATTR_SERIAL]))) {
		xpon_unlock_global(xpon);
		return -EINVAL;
	}
	memcpy(xpon->serial, nla_data(info->attrs[AIROHA_XPON_ATTR_SERIAL]),
	       sizeof(xpon->serial));
	memcpy(xpon->password, nla_data(info->attrs[AIROHA_XPON_ATTR_PASSWORD]),
	       sizeof(xpon->password));
	xpon->identity_valid = true;
	xpon_unlock_global(xpon);
	return 0;
}

static int xpon_cmd_start(struct sk_buff *skb, struct genl_info *info)
{
	struct airoha_xpon *xpon = xpon_lock_global();
	int ret;

	if (!xpon)
		return -ENODEV;
	if (!info->attrs[AIROHA_XPON_ATTR_ABI_VERSION] ||
	    nla_get_u16(info->attrs[AIROHA_XPON_ATTR_ABI_VERSION]) !=
	    AIROHA_XPON_GENL_VERSION) {
		xpon_unlock_global(xpon);
		return -EPROTONOSUPPORT;
	}
	ret = xpon_start_locked(xpon);
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_stop(struct sk_buff *skb, struct genl_info *info)
{
	struct airoha_xpon *xpon = xpon_lock_global();
	int ret;

	if (!xpon)
		return -ENODEV;
	if (!info->attrs[AIROHA_XPON_ATTR_ABI_VERSION] ||
	    nla_get_u16(info->attrs[AIROHA_XPON_ATTR_ABI_VERSION]) !=
	    AIROHA_XPON_GENL_VERSION) {
		xpon_unlock_global(xpon);
		return -EPROTONOSUPPORT;
	}
	ret = xpon_stop_locked(xpon);
	xpon_unlock_global(xpon);
	return ret;
}


static int xpon_graph_request(struct airoha_xpon *xpon,
			      struct genl_info *info, u32 *generation)
{
	u16 version;
	u64 epoch;

	if (!info->attrs[AIROHA_XPON_ATTR_ABI_VERSION] ||
	    !info->attrs[AIROHA_XPON_ATTR_GENERATION] ||
	    !info->attrs[AIROHA_XPON_ATTR_ACTIVATION_EPOCH])
		return -EINVAL;
	version = nla_get_u16(info->attrs[AIROHA_XPON_ATTR_ABI_VERSION]);
	*generation = nla_get_u32(info->attrs[AIROHA_XPON_ATTR_GENERATION]);
	epoch = nla_get_u64(info->attrs[AIROHA_XPON_ATTR_ACTIVATION_EPOCH]);
	if (version != AIROHA_XPON_GENL_VERSION)
		return -EPROTONOSUPPORT;
	if (READ_ONCE(xpon->reset_reconcile_pending))
		return -EAGAIN;
	if (epoch != xpon->activation_epoch)
		return -ESTALE;
	if (!xpon_is_o5(xpon))
		return -ENOLINK;
	return 0;
}

static int xpon_parse_object(struct genl_info *info, struct nlattr **attrs,
			     unsigned int maxattr,
			     const struct nla_policy *policy)
{
	if (!info->attrs[AIROHA_XPON_ATTR_OBJECT])
		return -EINVAL;
	return nla_parse_nested(attrs, maxattr,
		info->attrs[AIROHA_XPON_ATTR_OBJECT], policy, info->extack);
}

static int xpon_parse_tag(struct nlattr *nested,
			  struct airoha_xpon_vlan_tag *tag)
{
	struct nlattr *attrs[AIROHA_XPON_TAG_ATTR_MAX + 1];
	int ret;

	if (!nested)
		return -EINVAL;
	tag->dei = 0xff;
	ret = nla_parse_nested(attrs, AIROHA_XPON_TAG_ATTR_MAX, nested,
			       xpon_tag_policy, NULL);
	if (ret)
		return ret;
	if (!attrs[AIROHA_XPON_TAG_ATTR_VID] ||
	    !attrs[AIROHA_XPON_TAG_ATTR_PBIT] ||
	    !attrs[AIROHA_XPON_TAG_ATTR_TPID_MODE])
		return -EINVAL;
	tag->vid = nla_get_u16(attrs[AIROHA_XPON_TAG_ATTR_VID]);
	tag->pbit = nla_get_u8(attrs[AIROHA_XPON_TAG_ATTR_PBIT]);
	tag->tpid_mode = nla_get_u8(attrs[AIROHA_XPON_TAG_ATTR_TPID_MODE]);
	if (attrs[AIROHA_XPON_TAG_ATTR_DEI])
		tag->dei = nla_get_u8(attrs[AIROHA_XPON_TAG_ATTR_DEI]);
	return 0;
}

static int xpon_parse_match(struct nlattr *nested,
			    struct airoha_xpon_match *match)
{
	struct nlattr *attrs[AIROHA_XPON_MATCH_ATTR_MAX + 1];
	int ret;

	if (!nested)
		return -EINVAL;
	ret = nla_parse_nested(attrs, AIROHA_XPON_MATCH_ATTR_MAX, nested,
			       xpon_match_policy, NULL);
	if (ret)
		return ret;
	if (!attrs[AIROHA_XPON_MATCH_ATTR_TAG_COUNT] ||
	    !attrs[AIROHA_XPON_MATCH_ATTR_PRECEDENCE])
		return -EINVAL;
	match->tag_count =
		nla_get_u8(attrs[AIROHA_XPON_MATCH_ATTR_TAG_COUNT]);
	match->precedence =
		nla_get_u16(attrs[AIROHA_XPON_MATCH_ATTR_PRECEDENCE]);
	if (attrs[AIROHA_XPON_MATCH_ATTR_ETHERTYPE])
		match->ethertype =
			nla_get_u16(attrs[AIROHA_XPON_MATCH_ATTR_ETHERTYPE]);
	if (attrs[AIROHA_XPON_MATCH_ATTR_EXTENDED_CRITERIA])
		match->extended_criteria = nla_get_u8(
			attrs[AIROHA_XPON_MATCH_ATTR_EXTENDED_CRITERIA]);
	if (attrs[AIROHA_XPON_MATCH_ATTR_DSCP_MASK])
		match->dscp_mask = nla_get_u64(
			attrs[AIROHA_XPON_MATCH_ATTR_DSCP_MASK]);
	if (attrs[AIROHA_XPON_MATCH_ATTR_DSCP_NON_IP])
		match->dscp_non_ip = nla_get_u8(
			attrs[AIROHA_XPON_MATCH_ATTR_DSCP_NON_IP]);
	if (match->tag_count == AIROHA_XPON_TAGS_DOUBLE) {
		ret = xpon_parse_tag(attrs[AIROHA_XPON_MATCH_ATTR_OUTER],
				     &match->outer);
		if (ret)
			return ret;
	}
	if (match->tag_count == AIROHA_XPON_TAGS_SINGLE ||
	    match->tag_count == AIROHA_XPON_TAGS_DOUBLE)
		return xpon_parse_tag(attrs[AIROHA_XPON_MATCH_ATTR_INNER],
				      &match->inner);
	return 0;
}

static int xpon_parse_transform(struct nlattr *nested,
				struct airoha_xpon_transform *transform)
{
	struct nlattr *attrs[AIROHA_XPON_TRANSFORM_ATTR_MAX + 1];
	int ret;

	if (!nested)
		return -EINVAL;
	ret = nla_parse_nested(attrs, AIROHA_XPON_TRANSFORM_ATTR_MAX, nested,
			       xpon_transform_policy, NULL);
	if (ret)
		return ret;
	if (!attrs[AIROHA_XPON_TRANSFORM_ATTR_REMOVE_TAGS] ||
	    !attrs[AIROHA_XPON_TRANSFORM_ATTR_ADD_TAGS] ||
	    !attrs[AIROHA_XPON_TRANSFORM_ATTR_DOWNSTREAM_MODE])
		return -EINVAL;
	transform->remove_tags =
		nla_get_u8(attrs[AIROHA_XPON_TRANSFORM_ATTR_REMOVE_TAGS]);
	transform->add_tags =
		nla_get_u8(attrs[AIROHA_XPON_TRANSFORM_ATTR_ADD_TAGS]);
	transform->downstream_mode = nla_get_u8(
		attrs[AIROHA_XPON_TRANSFORM_ATTR_DOWNSTREAM_MODE]);
	if (attrs[AIROHA_XPON_TRANSFORM_ATTR_INPUT_TPID])
		transform->input_tpid = nla_get_u16(
			attrs[AIROHA_XPON_TRANSFORM_ATTR_INPUT_TPID]);
	if (attrs[AIROHA_XPON_TRANSFORM_ATTR_OUTPUT_TPID])
		transform->output_tpid = nla_get_u16(
			attrs[AIROHA_XPON_TRANSFORM_ATTR_OUTPUT_TPID]);
	if (attrs[AIROHA_XPON_TRANSFORM_ATTR_FLAGS])
		transform->flags =
			nla_get_u16(attrs[AIROHA_XPON_TRANSFORM_ATTR_FLAGS]);
	if (transform->add_tags == 2) {
		ret = xpon_parse_tag(attrs[AIROHA_XPON_TRANSFORM_ATTR_OUTER],
				     &transform->outer);
		if (ret)
			return ret;
	}
	if (transform->add_tags)
		return xpon_parse_tag(attrs[AIROHA_XPON_TRANSFORM_ATTR_INNER],
				      &transform->inner);
	return 0;
}

static int xpon_cmd_endpoint_stage(struct sk_buff *skb,
				   struct genl_info *info)
{
	struct nlattr *attrs[AIROHA_XPON_ENDPOINT_ATTR_MAX + 1];
	struct airoha_xpon_service_endpoint *endpoint;
	struct airoha_xpon_service_endpoint staged = { 0 };
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation, id;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, attrs, AIROHA_XPON_ENDPOINT_ATTR_MAX,
				xpon_endpoint_policy);
	if (ret)
		goto out;
	if (!attrs[AIROHA_XPON_ENDPOINT_ATTR_SERVICE_ID] ||
	    !attrs[AIROHA_XPON_ENDPOINT_ATTR_ENTITY_ID] ||
	    !attrs[AIROHA_XPON_ENDPOINT_ATTR_TYPE]) {
		ret = -EINVAL;
		goto out;
	}
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	id = nla_get_u32(attrs[AIROHA_XPON_ENDPOINT_ATTR_SERVICE_ID]);
	if (!id) {
		ret = -EINVAL;
		goto out;
	}
	staged.id = id;
	staged.entity_id =
		nla_get_u16(attrs[AIROHA_XPON_ENDPOINT_ATTR_ENTITY_ID]);
	staged.type = nla_get_u8(attrs[AIROHA_XPON_ENDPOINT_ATTR_TYPE]);
	if (attrs[AIROHA_XPON_ENDPOINT_ATTR_BRIDGE_ID])
		staged.bridge_id = nla_get_u16(
			attrs[AIROHA_XPON_ENDPOINT_ATTR_BRIDGE_ID]);
	if (attrs[AIROHA_XPON_ENDPOINT_ATTR_ANI_BRIDGE_PORT])
		staged.ani_bridge_port = nla_get_u16(
			attrs[AIROHA_XPON_ENDPOINT_ATTR_ANI_BRIDGE_PORT]);
	if (attrs[AIROHA_XPON_ENDPOINT_ATTR_UNI_BRIDGE_PORT])
		staged.uni_bridge_port = nla_get_u16(
			attrs[AIROHA_XPON_ENDPOINT_ATTR_UNI_BRIDGE_PORT]);
	if (attrs[AIROHA_XPON_ENDPOINT_ATTR_PORT_NUMBER])
		staged.port_number = nla_get_u8(
			attrs[AIROHA_XPON_ENDPOINT_ATTR_PORT_NUMBER]);
	if (attrs[AIROHA_XPON_ENDPOINT_ATTR_ADMIN_STATE])
		staged.administrative_state = nla_get_u8(
			attrs[AIROHA_XPON_ENDPOINT_ATTR_ADMIN_STATE]);
	endpoint = xpon_graph_find_endpoint(graph, id);
	if (endpoint) {
		if (endpoint->id != staged.id ||
		    endpoint->bridge_id != staged.bridge_id ||
		    endpoint->ani_bridge_port != staged.ani_bridge_port ||
		    endpoint->uni_bridge_port != staged.uni_bridge_port ||
		    endpoint->entity_id != staged.entity_id ||
		    endpoint->type != staged.type ||
		    endpoint->port_number != staged.port_number ||
		    endpoint->administrative_state !=
			staged.administrative_state)
			ret = -EEXIST;
		else
			ret = 0;
		goto out;
	}
	if (graph->endpoint_count == XPON_MAX_ENDPOINTS) {
		ret = -ENOSPC;
		goto out;
	}
	endpoint = &graph->endpoint[graph->endpoint_count++];
	*endpoint = staged;
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_tcont_stage(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *attrs[AIROHA_XPON_TCONT_ATTR_MAX + 1];
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	u16 alloc_id;
	u8 index;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, attrs, AIROHA_XPON_TCONT_ATTR_MAX,
				xpon_tcont_policy);
	if (ret)
		goto out;
	if (!attrs[AIROHA_XPON_TCONT_ATTR_ENTITY_ID] ||
	    !attrs[AIROHA_XPON_TCONT_ATTR_ALLOC_ID] ||
	    !attrs[AIROHA_XPON_TCONT_ATTR_LOGICAL_INDEX]) {
		ret = -EINVAL;
		goto out;
	}
	index = nla_get_u8(attrs[AIROHA_XPON_TCONT_ATTR_LOGICAL_INDEX]);
	alloc_id = nla_get_u16(attrs[AIROHA_XPON_TCONT_ATTR_ALLOC_ID]);
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	if (index >= XPON_MAX_TCONTS || alloc_id > 0x0fff) {
		ret = -EINVAL;
		goto out;
	}
	if (!graph->tcont[index].valid)
		graph->tcont_count++;
	graph->tcont[index].valid = true;
	graph->tcont[index].entity_id =
		nla_get_u16(attrs[AIROHA_XPON_TCONT_ATTR_ENTITY_ID]);
	graph->tcont[index].alloc_id = alloc_id;
	if (attrs[AIROHA_XPON_TCONT_ATTR_POLICY])
		graph->tcont[index].policy =
			nla_get_u8(attrs[AIROHA_XPON_TCONT_ATTR_POLICY]);
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_gem_stage(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *attrs[AIROHA_XPON_GEM_ATTR_MAX + 1];
	struct airoha_xpon_service_gem *gem;
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	u16 port;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, attrs, AIROHA_XPON_GEM_ATTR_MAX,
				xpon_gem_policy);
	if (ret)
		goto out;
	if (!attrs[AIROHA_XPON_GEM_ATTR_ENTITY_ID] ||
	    !attrs[AIROHA_XPON_GEM_ATTR_PORT_ID] ||
	    !attrs[AIROHA_XPON_GEM_ATTR_LOGICAL_TCONT] ||
	    !attrs[AIROHA_XPON_GEM_ATTR_DIRECTION]) {
		ret = -EINVAL;
		goto out;
	}
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	port = nla_get_u16(attrs[AIROHA_XPON_GEM_ATTR_PORT_ID]);
	gem = xpon_graph_find_gem(graph, port);
	if (!gem) {
		if (graph->gem_count == XPON_MAX_SERVICE_GEMS) {
			ret = -ENOSPC;
			goto out;
		}
		gem = &graph->gem[graph->gem_count++];
	}
	memset(gem, 0, sizeof(*gem));
	gem->entity_id =
		nla_get_u16(attrs[AIROHA_XPON_GEM_ATTR_ENTITY_ID]);
	gem->port_id = port;
	gem->logical_tcont =
		nla_get_u8(attrs[AIROHA_XPON_GEM_ATTR_LOGICAL_TCONT]);
	gem->direction =
		nla_get_u8(attrs[AIROHA_XPON_GEM_ATTR_DIRECTION]);
	if (attrs[AIROHA_XPON_GEM_ATTR_ALLOC_ID])
		gem->alloc_id =
			nla_get_u16(attrs[AIROHA_XPON_GEM_ATTR_ALLOC_ID]);
	if (attrs[AIROHA_XPON_GEM_ATTR_UPSTREAM_QUEUE])
		gem->upstream_queue = nla_get_u16(
			attrs[AIROHA_XPON_GEM_ATTR_UPSTREAM_QUEUE]);
	if (attrs[AIROHA_XPON_GEM_ATTR_UPSTREAM_TD])
		gem->upstream_td =
			nla_get_u16(attrs[AIROHA_XPON_GEM_ATTR_UPSTREAM_TD]);
	if (attrs[AIROHA_XPON_GEM_ATTR_DOWNSTREAM_QUEUE])
		gem->downstream_queue = nla_get_u16(
			attrs[AIROHA_XPON_GEM_ATTR_DOWNSTREAM_QUEUE]);
	if (attrs[AIROHA_XPON_GEM_ATTR_DOWNSTREAM_TD])
		gem->downstream_td =
			nla_get_u16(attrs[AIROHA_XPON_GEM_ATTR_DOWNSTREAM_TD]);
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_rule_stage(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *attrs[AIROHA_XPON_RULE_ATTR_MAX + 1];
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon_service_rule *rule;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation, service_id;
	u16 index;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, attrs, AIROHA_XPON_RULE_ATTR_MAX,
				xpon_rule_policy);
	if (ret)
		goto out;
	if (!attrs[AIROHA_XPON_RULE_ATTR_SERVICE_ID] ||
	    !attrs[AIROHA_XPON_RULE_ATTR_ENDPOINT_SERVICE_ID] ||
	    !attrs[AIROHA_XPON_RULE_ATTR_GEM_PORT_ID] ||
	    !attrs[AIROHA_XPON_RULE_ATTR_LOGICAL_TCONT] ||
	    !attrs[AIROHA_XPON_RULE_ATTR_QUEUE] ||
	    !attrs[AIROHA_XPON_RULE_ATTR_DIRECTION] ||
	    !attrs[AIROHA_XPON_RULE_ATTR_MATCH] ||
	    !attrs[AIROHA_XPON_RULE_ATTR_TRANSFORM]) {
		ret = -EINVAL;
		goto out;
	}
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	service_id =
		nla_get_u32(attrs[AIROHA_XPON_RULE_ATTR_SERVICE_ID]);
	for (index = 0; index < graph->rule_count; index++)
		if (graph->rule[index].service_id == service_id)
			break;
	if (index == graph->rule_count) {
		if (graph->rule_count == XPON_MAX_SERVICE_RULES) {
			ret = -ENOSPC;
			goto out;
		}
		graph->rule_count++;
	}
	rule = &graph->rule[index];
	memset(rule, 0, sizeof(*rule));
	rule->service_id = service_id;
	rule->endpoint_id = nla_get_u32(
		attrs[AIROHA_XPON_RULE_ATTR_ENDPOINT_SERVICE_ID]);
	rule->gem_port =
		nla_get_u16(attrs[AIROHA_XPON_RULE_ATTR_GEM_PORT_ID]);
	rule->logical_tcont =
		nla_get_u8(attrs[AIROHA_XPON_RULE_ATTR_LOGICAL_TCONT]);
	rule->queue = nla_get_u8(attrs[AIROHA_XPON_RULE_ATTR_QUEUE]);
	rule->direction =
		nla_get_u8(attrs[AIROHA_XPON_RULE_ATTR_DIRECTION]);
	ret = xpon_parse_match(attrs[AIROHA_XPON_RULE_ATTR_MATCH],
			       &rule->match);
	if (!ret)
		ret = xpon_parse_transform(
			attrs[AIROHA_XPON_RULE_ATTR_TRANSFORM],
			&rule->transform);
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_queue_stage(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a[AIROHA_XPON_QUEUE_ATTR_MAX + 1];
	struct airoha_xpon_qos_queue *queue;
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	u16 id, index;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, a, AIROHA_XPON_QUEUE_ATTR_MAX,
				xpon_queue_policy);
	if (ret)
		goto out;
	if (!a[AIROHA_XPON_QUEUE_ATTR_ENTITY_ID] ||
	    !a[AIROHA_XPON_QUEUE_ATTR_DIRECTION] ||
	    !a[AIROHA_XPON_QUEUE_ATTR_PARENT_TYPE] ||
	    !a[AIROHA_XPON_QUEUE_ATTR_HW_QUEUE]) {
		ret = -EINVAL;
		goto out;
	}
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	id = nla_get_u16(a[AIROHA_XPON_QUEUE_ATTR_ENTITY_ID]);
	for (index = 0; index < graph->qos_queue_count; index++)
		if (graph->qos_queue[index].id == id)
			break;
	if (index == graph->qos_queue_count) {
		if (index == XPON_MAX_QOS_QUEUES) {
			ret = -ENOSPC;
			goto out;
		}
		graph->qos_queue_count++;
	}
	queue = &graph->qos_queue[index];
	memset(queue, 0, sizeof(*queue));
	queue->valid = true;
	queue->id = id;
	queue->direction =
		nla_get_u8(a[AIROHA_XPON_QUEUE_ATTR_DIRECTION]);
	queue->parent_type =
		nla_get_u8(a[AIROHA_XPON_QUEUE_ATTR_PARENT_TYPE]);
	queue->hw_queue = nla_get_u8(a[AIROHA_XPON_QUEUE_ATTR_HW_QUEUE]);
#define XPON_QUEUE_GET(_field, _attr, _get) \
	do { if (a[_attr]) queue->_field = _get(a[_attr]); } while (0)
	XPON_QUEUE_GET(parent_entity, AIROHA_XPON_QUEUE_ATTR_PARENT_ENTITY,
		       nla_get_u16);
	XPON_QUEUE_GET(related_port, AIROHA_XPON_QUEUE_ATTR_RELATED_PORT,
		       nla_get_u16);
	XPON_QUEUE_GET(omci_priority, AIROHA_XPON_QUEUE_ATTR_OMCI_PRIORITY,
		       nla_get_u8);
	XPON_QUEUE_GET(weight, AIROHA_XPON_QUEUE_ATTR_WEIGHT, nla_get_u8);
	XPON_QUEUE_GET(maximum_bytes, AIROHA_XPON_QUEUE_ATTR_MAXIMUM_BYTES,
		       nla_get_u32);
	XPON_QUEUE_GET(allocated_bytes, AIROHA_XPON_QUEUE_ATTR_ALLOCATED_BYTES,
		       nla_get_u32);
	XPON_QUEUE_GET(backpressure_time_us,
		       AIROHA_XPON_QUEUE_ATTR_BACKPRESSURE_TIME_US, nla_get_u32);
	XPON_QUEUE_GET(backpressure_threshold_bytes,
		       AIROHA_XPON_QUEUE_ATTR_BACKPRESSURE_THRESHOLD_BYTES,
		       nla_get_u32);
	XPON_QUEUE_GET(scheduler_id,
		       AIROHA_XPON_QUEUE_ATTR_SCHEDULER_ENTITY, nla_get_u16);
	XPON_QUEUE_GET(traffic_descriptor_id,
		       AIROHA_XPON_QUEUE_ATTR_TRAFFIC_DESCRIPTOR, nla_get_u16);
#undef XPON_QUEUE_GET
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_scheduler_stage(struct sk_buff *skb,
				     struct genl_info *info)
{
	struct nlattr *a[AIROHA_XPON_SCHEDULER_ATTR_MAX + 1];
	struct airoha_xpon_qos_scheduler *scheduler;
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	u16 id, index;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, a, AIROHA_XPON_SCHEDULER_ATTR_MAX,
				xpon_scheduler_policy);
	if (ret)
		goto out;
	if (!a[AIROHA_XPON_SCHEDULER_ATTR_ENTITY_ID] ||
	    !a[AIROHA_XPON_SCHEDULER_ATTR_POLICY]) {
		ret = -EINVAL;
		goto out;
	}
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	id = nla_get_u16(a[AIROHA_XPON_SCHEDULER_ATTR_ENTITY_ID]);
	for (index = 0; index < graph->scheduler_count; index++)
		if (graph->scheduler[index].id == id)
			break;
	if (index == graph->scheduler_count) {
		if (index == XPON_MAX_SCHEDULERS) {
			ret = -ENOSPC;
			goto out;
		}
		graph->scheduler_count++;
	}
	scheduler = &graph->scheduler[index];
	memset(scheduler, 0, sizeof(*scheduler));
	scheduler->valid = true;
	scheduler->id = id;
	scheduler->policy =
		nla_get_u8(a[AIROHA_XPON_SCHEDULER_ATTR_POLICY]);
	if (a[AIROHA_XPON_SCHEDULER_ATTR_TCONT_ENTITY])
		scheduler->tcont_entity = nla_get_u16(
			a[AIROHA_XPON_SCHEDULER_ATTR_TCONT_ENTITY]);
	if (a[AIROHA_XPON_SCHEDULER_ATTR_PARENT_SCHEDULER])
		scheduler->parent_id = nla_get_u16(
			a[AIROHA_XPON_SCHEDULER_ATTR_PARENT_SCHEDULER]);
	if (a[AIROHA_XPON_SCHEDULER_ATTR_PRIORITY_WEIGHT])
		scheduler->priority_weight = nla_get_u8(
			a[AIROHA_XPON_SCHEDULER_ATTR_PRIORITY_WEIGHT]);
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_td_stage(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *a[AIROHA_XPON_TD_ATTR_MAX + 1];
	struct airoha_xpon_traffic_descriptor *td;
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	u16 id, index;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, a, AIROHA_XPON_TD_ATTR_MAX,
				xpon_td_policy);
	if (ret)
		goto out;
	if (!a[AIROHA_XPON_TD_ATTR_ENTITY_ID]) {
		ret = -EINVAL;
		goto out;
	}
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	id = nla_get_u16(a[AIROHA_XPON_TD_ATTR_ENTITY_ID]);
	for (index = 0; index < graph->traffic_descriptor_count; index++)
		if (graph->traffic_descriptor[index].id == id)
			break;
	if (index == graph->traffic_descriptor_count) {
		if (index == XPON_MAX_TRAFFIC_DESCRIPTORS) {
			ret = -ENOSPC;
			goto out;
		}
		graph->traffic_descriptor_count++;
	}
	td = &graph->traffic_descriptor[index];
	memset(td, 0, sizeof(*td));
	td->valid = true;
	td->id = id;
#define XPON_TD_GET(_field, _attr, _get) \
	do { if (a[_attr]) td->_field = _get(a[_attr]); } while (0)
	XPON_TD_GET(cir, AIROHA_XPON_TD_ATTR_CIR, nla_get_u32);
	XPON_TD_GET(pir, AIROHA_XPON_TD_ATTR_PIR, nla_get_u32);
	XPON_TD_GET(cbs, AIROHA_XPON_TD_ATTR_CBS, nla_get_u32);
	XPON_TD_GET(pbs, AIROHA_XPON_TD_ATTR_PBS, nla_get_u32);
	XPON_TD_GET(colour_mode, AIROHA_XPON_TD_ATTR_COLOUR_MODE, nla_get_u8);
	XPON_TD_GET(ingress_marking, AIROHA_XPON_TD_ATTR_INGRESS_MARKING,
		    nla_get_u8);
	XPON_TD_GET(egress_marking, AIROHA_XPON_TD_ATTR_EGRESS_MARKING,
		    nla_get_u8);
	XPON_TD_GET(meter_type, AIROHA_XPON_TD_ATTR_METER_TYPE, nla_get_u8);
#undef XPON_TD_GET
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static const struct nla_policy
xpon_handoff_policy[AIROHA_XPON_HANDOFF_ATTR_MAX + 1] = {
	[AIROHA_XPON_HANDOFF_ATTR_SERVICE_ID] = { .type = NLA_U32 },
	[AIROHA_XPON_HANDOFF_ATTR_ENDPOINT_SERVICE_ID] = { .type = NLA_U32 },
	[AIROHA_XPON_HANDOFF_ATTR_TYPE] = { .type = NLA_U8 },
	[AIROHA_XPON_HANDOFF_ATTR_LOCAL_SLOT] = { .type = NLA_U8 },
};

static int xpon_cmd_handoff_stage(struct sk_buff *skb,
				   struct genl_info *info)
{
	struct nlattr *a[AIROHA_XPON_HANDOFF_ATTR_MAX + 1];
	struct airoha_xpon_service_endpoint *endpoint;
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation, endpoint_id;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	ret = xpon_parse_object(info, a, AIROHA_XPON_HANDOFF_ATTR_MAX,
				xpon_handoff_policy);
	if (ret)
		goto out;
	if (!a[AIROHA_XPON_HANDOFF_ATTR_ENDPOINT_SERVICE_ID] ||
	    !a[AIROHA_XPON_HANDOFF_ATTR_TYPE] ||
	    !a[AIROHA_XPON_HANDOFF_ATTR_LOCAL_SLOT]) {
		ret = -EINVAL;
		goto out;
	}
	graph = xpon_pending_graph(xpon, generation);
	if (IS_ERR(graph)) {
		ret = PTR_ERR(graph);
		goto out;
	}
	endpoint_id = nla_get_u32(
		a[AIROHA_XPON_HANDOFF_ATTR_ENDPOINT_SERVICE_ID]);
	endpoint = xpon_graph_find_endpoint(graph, endpoint_id);
	if (!endpoint) {
		ret = -ENOENT;
		goto out;
	}
	endpoint->handoff_type =
		nla_get_u8(a[AIROHA_XPON_HANDOFF_ATTR_TYPE]);
	endpoint->local_slot =
		nla_get_u8(a[AIROHA_XPON_HANDOFF_ATTR_LOCAL_SLOT]);
	endpoint->handoff_valid = true;
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_service_graph_begin(struct sk_buff *skb,
					 struct genl_info *info)
{
	const struct airoha_xpon_service_graph *active;
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation, base_generation, current_generation = 0;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	if (!info->attrs[AIROHA_XPON_ATTR_BASE_GENERATION]) {
		ret = -EINVAL;
		goto out;
	}
	if (!xpon_is_o5(xpon)) {
		ret = -ENOLINK;
		goto out;
	}
	if (xpon->qdma_fault || xpon->reconcile_required) {
		ret = -EUCLEAN;
		goto out;
	}
	base_generation =
		nla_get_u32(info->attrs[AIROHA_XPON_ATTR_BASE_GENERATION]);
	active = rcu_dereference_protected(xpon->graph,
		lockdep_is_held(&xpon->lock));
	if (active)
		current_generation = active->generation;
	if (!generation || generation <= current_generation ||
	    base_generation != current_generation) {
		ret = -ESTALE;
		goto out;
	}
	if (xpon->pending_graph) {
		ret = -EBUSY;
		goto out;
	}
	graph = kvzalloc(sizeof(*graph), GFP_KERNEL);
	if (!graph) {
		ret = -ENOMEM;
		goto out;
	}
	graph->generation = generation;
	graph->activation_epoch = xpon->activation_epoch;
	xpon->pending_graph = graph;
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

struct xpon_gem_journal_entry {
	u16 port;
	bool valid;
	bool encrypted;
};

struct xpon_qos_plan {
	struct airoha_xpon_qdma_scheduler
		scheduler[AIROHA_XPON_QDMA_CHANNELS];
	struct airoha_xpon_qdma_meter meter[AIROHA_XPON_QDMA_CHANNELS];
	u8 queue_policy[AIROHA_XPON_QDMA_CHANNELS]
		       [AIROHA_XPON_QDMA_QUEUES];
};

static int xpon_build_qos_plan(struct airoha_xpon *xpon,
			       struct airoha_xpon_service_graph *graph,
			       struct xpon_qos_plan *plan)
{
	u16 index;
	u8 channel, queue_id;

	memset(plan, 0, sizeof(*plan));
	for (channel = 0; channel < AIROHA_XPON_QDMA_CHANNELS; channel++) {
		plan->scheduler[channel].channel = channel;
		plan->scheduler[channel].mode = 1; /* stock/QDMA TC_SCH_SP */
	}
	for (channel = 0; channel < AIROHA_XPON_QDMA_CHANNELS; channel++)
		plan->meter[channel].slot = channel;
	for (index = 0; index < graph->traffic_descriptor_count; index++) {
		const struct airoha_xpon_traffic_descriptor *td =
			&graph->traffic_descriptor[index];
		struct airoha_xpon_qdma_meter *meter;

		if (!td->valid || td->slot >= AIROHA_XPON_QDMA_CHANNELS)
			return -EINVAL;
		meter = &plan->meter[td->slot];
		meter->cir = td->cir;
		meter->pir = td->pir;
		meter->cbs = td->cbs;
		meter->pbs = td->pbs;
	}
	for (index = 0; index < graph->qos_queue_count; index++) {
		const struct airoha_xpon_qos_queue *queue =
			&graph->qos_queue[index];
		struct airoha_xpon_qdma_scheduler *scheduler;
		u8 policy = 0;
		int logical, physical;

		if (!queue->valid ||
		    queue->direction != AIROHA_XPON_SERVICE_UPSTREAM)
			continue;
		logical = xpon_queue_tcont(graph, queue, &policy);
		if (logical < 0)
			return logical;
		physical = xpon_alloc_channel(xpon,
				graph->tcont[logical].alloc_id);
		if (physical <= 0)
			return physical ? physical : -EINVAL;
		if (!policy)
			policy = AIROHA_XPON_SCHEDULER_SP;
		if (plan->queue_policy[physical][queue->hw_queue] &&
		    plan->queue_policy[physical][queue->hw_queue] != policy)
			return -EOPNOTSUPP;
		plan->queue_policy[physical][queue->hw_queue] = policy;
		scheduler = &plan->scheduler[physical];
		scheduler->active |= BIT(queue->hw_queue);
		scheduler->weight[queue->hw_queue] =
			policy == AIROHA_XPON_SCHEDULER_WRR ?
			max_t(u16, queue->weight, 1) : 0;
	}
	for (index = 0; index < graph->rule_count; index++) {
		const struct airoha_xpon_service_rule *rule =
			&graph->rule[index];
		struct airoha_xpon_qdma_scheduler *scheduler;

		if (!(rule->direction & AIROHA_XPON_SERVICE_UPSTREAM))
			continue;
		if (!rule->channel ||
		    rule->channel >= AIROHA_XPON_QDMA_CHANNELS ||
		    rule->queue >= AIROHA_XPON_QDMA_QUEUES)
			return -EINVAL;
		scheduler = &plan->scheduler[rule->channel];
		scheduler->active |= BIT(rule->queue);
		if (!plan->queue_policy[rule->channel][rule->queue])
			plan->queue_policy[rule->channel][rule->queue] =
				AIROHA_XPON_SCHEDULER_SP;
	}
	for (channel = 1; channel < AIROHA_XPON_QDMA_CHANNELS; channel++) {
		struct airoha_xpon_qdma_scheduler *scheduler =
			&plan->scheduler[channel];
		int highest_wrr = -1;
		u8 wrr_count;

		for (queue_id = 0;
		     queue_id < AIROHA_XPON_QDMA_QUEUES; queue_id++)
			if ((scheduler->active & BIT(queue_id)) &&
			    plan->queue_policy[channel][queue_id] ==
			    AIROHA_XPON_SCHEDULER_WRR)
				highest_wrr = queue_id;
		if (highest_wrr < 0) {
			scheduler->mode = 1;
			continue;
		}
		wrr_count = max_t(u8, highest_wrr + 1, 2);
		for (queue_id = 0; queue_id < wrr_count; queue_id++)
			if ((scheduler->active & BIT(queue_id)) &&
			    plan->queue_policy[channel][queue_id] ==
			    AIROHA_XPON_SCHEDULER_SP)
				return -EOPNOTSUPP;
		for (; queue_id < AIROHA_XPON_QDMA_QUEUES; queue_id++)
			if ((scheduler->active & BIT(queue_id)) &&
			    plan->queue_policy[channel][queue_id] ==
			    AIROHA_XPON_SCHEDULER_WRR)
				return -EOPNOTSUPP;
		/* Stock encoding: 0=WRR8, 1=SP, 2=SP+WRR7, ...,
		 * 7=SP+WRR2.  Disabled queues do not alter semantics. */
		scheduler->mode = wrr_count == 8 ? 0 : 9 - wrr_count;
	}
	return 0;
}

static int xpon_program_qos_locked(struct airoha_xpon *xpon,
				    struct airoha_xpon_service_graph *graph,
				    bool record_applied)
{
	struct xpon_qos_plan *plan;
	u8 channel;
	u16 index;
	int ret;

	plan = kzalloc(sizeof(*plan), GFP_KERNEL);
	if (!plan)
		return -ENOMEM;
	ret = xpon_build_qos_plan(xpon, graph, plan);
	if (ret)
		goto out;
	for (channel = 0; channel < AIROHA_XPON_QDMA_CHANNELS; channel++) {
		struct airoha_xpon_qdma_meter applied;

		ret = airoha_xpon_qdma_set_meter(xpon->qdma,
				&plan->meter[channel], &applied);
		if (ret)
			goto out;
		if (!record_applied)
			continue;
		for (index = 0; index < graph->traffic_descriptor_count;
		     index++) {
			struct airoha_xpon_traffic_descriptor *td =
				&graph->traffic_descriptor[index];

			if (!td->valid || td->slot != channel)
				continue;
			td->applied_cir = applied.cir;
			td->applied_pir = applied.pir;
			td->applied_cbs = applied.cbs;
			td->applied_pbs = applied.pbs;
			break;
		}
	}
	/* Channel zero is reserved for ONU-ID/OMCC by stock.  Never alter its
	 * scheduler or queue gate while replacing a service graph. */
	for (channel = 1; channel < AIROHA_XPON_QDMA_CHANNELS; channel++) {
		ret = airoha_xpon_qdma_set_scheduler(xpon->qdma,
						    &plan->scheduler[channel]);
		if (ret)
			goto out;
	}
	if (record_applied) {
		for (index = 0; index < graph->scheduler_count; index++) {
			struct airoha_xpon_qos_scheduler *scheduler =
				&graph->scheduler[index];
			u8 policy = 0;
			int logical, physical;

			logical = xpon_scheduler_tcont(graph, scheduler,
						      &policy);
			if (logical < 0) {
				ret = logical;
				goto out;
			}
			physical = xpon_alloc_channel(xpon,
					graph->tcont[logical].alloc_id);
			if (physical <= 0) {
				ret = physical ? physical : -EINVAL;
				goto out;
			}
			scheduler->applied_channel = physical;
			scheduler->applied_mode =
				plan->scheduler[physical].mode;
		}
	}
out:
	kfree(plan);
	return ret;
}

static void xpon_mark_reconcile_locked(struct airoha_xpon *xpon)
{
	xpon->qdma_fault = true;
	xpon->service_fenced = true;
	xpon->reconcile_required = true;
	xpon_emit_event(xpon, AIROHA_XPON_EVENT_DATAPATH_FAULT,
			xpon->state, xpon->state);
	xpon_emit_event(xpon, AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
			xpon->state, xpon->state);
}

static int xpon_quiesce_data_locked(struct airoha_xpon *xpon)
{
	int ret;

	/* Stop graph selection first.  xpon_data_xmit() holds a networking RCU
	 * read lock from its second fence check until the descriptor is queued,
	 * so the grace period closes the last pre-fence enqueue race.
	 */
	xpon->service_fenced = true;
	xpon_update_carrier_locked(xpon);
	synchronize_net();
	ret = airoha_xpon_qdma_sync_data(xpon->qdma);
	if (ret)
		xpon_mark_reconcile_locked(xpon);
	return ret;
}

static int xpon_apply_qos_locked(struct airoha_xpon *xpon,
				  struct airoha_xpon_service_graph *old,
				  struct airoha_xpon_service_graph *new)
{
	int ret, rollback;

	ret = xpon_program_qos_locked(xpon, new, true);
	if (!ret)
		return 0;
	rollback = xpon_program_qos_locked(xpon, old, false);
	xpon->stats.graph_rollbacks++;
	if (rollback) {
		xpon_mark_reconcile_locked(xpon);
		return -EIO;
	}
	return ret;
}

static int xpon_apply_service_gems_locked(struct airoha_xpon *xpon,
	const struct airoha_xpon_service_graph *old,
	const struct airoha_xpon_service_graph *new)
{
	struct xpon_gem_journal_entry *journal;
	size_t capacity = (old ? old->gem_count : 0) + new->gem_count;
	size_t count = 0;
	u16 index;
	int ret = 0;
	bool rollback_failed = false;

	journal = capacity ? kcalloc(capacity, sizeof(*journal), GFP_KERNEL) :
		NULL;
	if (capacity && !journal)
		return -ENOMEM;
	if (old) {
		for (index = 0; index < old->gem_count; index++) {
			u16 port = old->gem[index].port_id;
			const struct airoha_xpon_service_gem *replacement =
				xpon_graph_find_gem_const(new, port);
			bool desired = replacement != NULL;
			bool encrypted = desired &&
				xpon->gem[port].encryption_requested;

			if (desired && xpon->gem[port].valid &&
			    xpon->gem[port].encrypted == encrypted &&
			    !xpon->qdma_fault)
				continue;
			if (!desired && !xpon->gem[port].valid)
				continue;
			journal[count].port = port;
			journal[count].valid = xpon->gem[port].valid;
			journal[count].encrypted = xpon->gem[port].encrypted;
			count++;
			ret = xpon_set_gem(xpon, port, desired, encrypted);
			if (ret)
				goto rollback;
		}
	}
	for (index = 0; index < new->gem_count; index++) {
		u16 port = new->gem[index].port_id;
		bool encrypted = xpon->gem[port].encryption_requested;

		if (xpon_graph_find_gem_const(old, port))
			continue;
		if (xpon->gem[port].valid &&
		    xpon->gem[port].encrypted == encrypted &&
		    !xpon->qdma_fault)
			continue;
		journal[count].port = port;
		journal[count].valid = xpon->gem[port].valid;
		journal[count].encrypted = xpon->gem[port].encrypted;
		count++;
		ret = xpon_set_gem(xpon, port, true, encrypted);
		if (ret)
			goto rollback;
	}
	kfree(journal);
	return 0;

rollback:
	while (count--) {
		if (xpon_set_gem(xpon, journal[count].port,
			journal[count].valid, journal[count].encrypted))
			rollback_failed = true;
	}
	kfree(journal);
	if (rollback_failed) {
		xpon->qdma_fault = true;
		xpon->reconcile_required = true;
		xpon->stats.graph_rollbacks++;
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_DATAPATH_FAULT,
			xpon->state, xpon->state);
		xpon_emit_event(xpon, AIROHA_XPON_EVENT_RECONCILE_REQUIRED,
			xpon->state, xpon->state);
		return -EIO;
	}
	xpon->stats.graph_rollbacks++;
	return ret;
}

static int xpon_reconcile_service_gems_locked(struct airoha_xpon *xpon,
	const struct airoha_xpon_service_graph *graph)
{
	u16 port;
	int ret;

	for (port = 0; port < XPON_MAX_GEM_PORTS; port++) {
		bool desired = xpon_graph_find_gem_const(graph, port) != NULL;
		bool encrypted = desired &&
			xpon->gem[port].encryption_requested;

		if (xpon->omci_gem_valid && port == xpon->omci_gem_port)
			continue;
		if (xpon->gem[port].valid == desired &&
		    (!desired || xpon->gem[port].encrypted == encrypted))
			continue;
		ret = xpon_set_gem(xpon, port, desired, encrypted);
		if (ret)
			return ret;
	}
	return 0;
}

static int xpon_verify_qdma_locked(struct airoha_xpon *xpon)
{
	struct airoha_xpon_qdma_health health;

	return airoha_xpon_qdma_get_health(xpon->qdma, &health);
}

static int xpon_verify_mac_datapath_locked(struct airoha_xpon *xpon)
{
	u32 status, debug;

	status = readl(xpon->mac + XPON_MAC_INT_STATUS) &
		 XPON_INT_DATAPATH_HARD;
	debug = readl(xpon->mac + XPON_MAC_DEBUG_STATUS1) &
		XPON_DEBUG_DATAPATH_HARD;
	if (status)
		writel(status, xpon->mac + XPON_MAC_INT_STATUS);
	if (debug)
		writel(debug, xpon->mac + XPON_MAC_DEBUG_STATUS1);
	return status || debug ? -EIO : 0;
}

static int xpon_restore_graph_hardware_locked(struct airoha_xpon *xpon,
	struct airoha_xpon_service_graph *candidate,
	struct airoha_xpon_service_graph *target)
{
	int gem_ret, qos_ret;

	gem_ret = xpon_apply_service_gems_locked(xpon, candidate, target);
	qos_ret = xpon_program_qos_locked(xpon, target, false);
	if (gem_ret || qos_ret || xpon_verify_qdma_locked(xpon) ||
	    xpon_verify_mac_datapath_locked(xpon)) {
		xpon_mark_reconcile_locked(xpon);
		return -EIO;
	}
	return 0;
}

static int xpon_cmd_service_graph_commit(struct sk_buff *skb,
					 struct genl_info *info)
{
	struct airoha_xpon_service_graph *graph, *old;
	struct airoha_xpon *xpon = xpon_lock_global();
	const char *stage = "request";
	u32 generation = 0;
	u16 endpoint_index;
	int ret;
	bool synthetic_old = false;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out_unlock;
	stage = "candidate";
	graph = xpon->pending_graph;
	if (!graph || graph->generation != generation) {
		ret = -ENOENT;
		goto out_unlock;
	}
	stage = "validate";
	ret = xpon_validate_graph(xpon, graph);
	if (ret)
		goto out_unlock;
	dev_info(xpon->dev,
		 "xpon-graph: commit begin generation=%u epoch=%llu endpoints=%u tconts=%u gems=%u rules=%u queues=%u schedulers=%u td=%u\n",
		 graph->generation, (unsigned long long)graph->activation_epoch,
		 graph->endpoint_count, graph->tcont_count, graph->gem_count,
		 graph->rule_count, graph->qos_queue_count,
		 graph->scheduler_count, graph->traffic_descriptor_count);
	stage = "health-gate";
	if (xpon->qdma_fault || xpon->reconcile_required) {
		ret = -EUCLEAN;
		goto out_unlock;
	}
	stage = "qdma-preflight";
	ret = xpon_verify_qdma_locked(xpon);
	if (ret) {
		xpon_mark_reconcile_locked(xpon);
		goto out_unlock;
	}
	old = rcu_dereference_protected(xpon->graph,
					lockdep_is_held(&xpon->lock));
	if (!old) {
		stage = "allocate-baseline";
		old = kvzalloc(sizeof(*old), GFP_KERNEL);
		if (!old) {
			ret = -ENOMEM;
			goto out_unlock;
		}
		old->activation_epoch = xpon->activation_epoch;
		synthetic_old = true;
	}
	/* Fence only data service.  OMCI must remain usable while the candidate
	 * GEM set is installed or rolled back. */
	stage = "quiesce";
	ret = xpon_quiesce_data_locked(xpon);
	if (ret)
		goto out_unfence;
	stage = "prepare-endpoints";
	ret = xpon_graph_prepare_endpoints(xpon, old, graph);
	if (ret)
		goto out_unfence;
	stage = "apply-qos";
	ret = xpon_apply_qos_locked(xpon, old, graph);
	if (ret) {
		xpon_graph_unprepare_endpoints(graph);
		goto out_unfence;
	}
	stage = "apply-gems";
	ret = xpon_apply_service_gems_locked(xpon, old, graph);
	if (ret) {
		if (xpon_program_qos_locked(xpon, old, false))
			xpon_mark_reconcile_locked(xpon);
		xpon_graph_unprepare_endpoints(graph);
		goto out_unfence;
	}
	stage = "verify-hardware";
	ret = xpon_verify_qdma_locked(xpon);
	if (!ret)
		ret = xpon_verify_mac_datapath_locked(xpon);
	if (ret) {
		xpon_restore_graph_hardware_locked(xpon, graph, old);
		xpon_graph_unprepare_endpoints(graph);
		goto out_unfence;
	}
	xpon->pending_graph = NULL;
	for (endpoint_index = 0; endpoint_index < graph->endpoint_count;
	     endpoint_index++)
		graph->endpoint[endpoint_index].reused = false;
	rcu_assign_pointer(xpon->graph, graph);
	synchronize_net();
	airoha_xpon_qdma_sync_rx(xpon->qdma);
	xpon_graph_unprepare_endpoints(xpon->rollback_graph);
	kvfree(xpon->rollback_graph);
	xpon_graph_retire_endpoints(old, graph);
	xpon->rollback_graph = old;
	xpon->stats.graph_commits++;
	xpon->service_fenced = false;
	xpon_update_carrier_locked(xpon);
	xpon_emit_event(xpon, AIROHA_XPON_EVENT_GRAPH_COMMITTED,
			xpon->state, xpon->state);
	dev_info(xpon->dev,
		 "xpon-graph: committed generation=%u epoch=%llu endpoints=%u carrier=%u\n",
		 graph->generation, (unsigned long long)graph->activation_epoch,
		 graph->endpoint_count,
		 graph->endpoint_count && xpon_graph_ready_locked(xpon, graph));
	xpon_unlock_global(xpon);
	return 0;

out_unfence:
	dev_warn(xpon->dev,
		 "xpon-graph: commit failed generation=%u stage=%s error=%d fenced=%u reconcile=%u\n",
		 generation, stage, ret, xpon->service_fenced,
		 xpon->reconcile_required);
	if (synthetic_old)
		kvfree(old);
	if (!xpon->qdma_fault && !xpon->reconcile_required)
		xpon->service_fenced = false;
	xpon_update_carrier_locked(xpon);
	xpon_unlock_global(xpon);
	return ret;

out_unlock:
	if (ret)
		dev_warn(xpon->dev,
			 "xpon-graph: commit rejected generation=%u stage=%s error=%d\n",
			 generation, stage, ret);
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_service_graph_abort(struct sk_buff *skb,
					struct genl_info *info)
{
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	if (!xpon->pending_graph ||
	    xpon->pending_graph->generation != generation) {
		ret = -ENOENT;
		goto out;
	}
	xpon_graph_unprepare_endpoints(xpon->pending_graph);
	kvfree(xpon->pending_graph);
	xpon->pending_graph = NULL;
	ret = 0;
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_service_graph_validate(struct sk_buff *skb,
					    struct genl_info *info)
{
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	graph = xpon_pending_graph(xpon, generation);
	ret = IS_ERR(graph) ? PTR_ERR(graph) : xpon_validate_graph(xpon, graph);
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_service_graph_rollback(struct sk_buff *skb,
					    struct genl_info *info)
{
	struct airoha_xpon_service_graph *cur, *target;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	u16 index;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	target = xpon->rollback_graph;
	if (!target || target->generation != generation ||
	    target->activation_epoch != xpon->activation_epoch) {
		ret = -ENOENT;
		goto out;
	}
	cur = rcu_dereference_protected(xpon->graph,
					    lockdep_is_held(&xpon->lock));
	if (xpon->qdma_fault || xpon->reconcile_required) {
		ret = -EUCLEAN;
		goto out;
	}
	ret = xpon_verify_qdma_locked(xpon);
	if (!ret)
		ret = xpon_verify_mac_datapath_locked(xpon);
	if (ret) {
		xpon_mark_reconcile_locked(xpon);
		goto out;
	}
	ret = xpon_quiesce_data_locked(xpon);
	if (ret)
		goto out;
	ret = xpon_graph_prepare_endpoints(xpon, cur, target);
	if (ret)
		goto out_unfence;
	ret = xpon_apply_qos_locked(xpon, cur, target);
	if (ret) {
		xpon_graph_unprepare_endpoints(target);
		goto out_unfence;
	}
	ret = xpon_apply_service_gems_locked(xpon, cur, target);
	if (ret) {
		if (xpon_program_qos_locked(xpon, cur, false))
			xpon_mark_reconcile_locked(xpon);
		xpon_graph_unprepare_endpoints(target);
		goto out_unfence;
	}
	ret = xpon_verify_qdma_locked(xpon);
	if (!ret)
		ret = xpon_verify_mac_datapath_locked(xpon);
	if (ret) {
		xpon_restore_graph_hardware_locked(xpon, target, cur);
		xpon_graph_unprepare_endpoints(target);
		goto out_unfence;
	}
	for (index = 0; index < target->endpoint_count; index++)
		target->endpoint[index].reused = false;
	rcu_assign_pointer(xpon->graph, target);
	synchronize_net();
	airoha_xpon_qdma_sync_rx(xpon->qdma);
	xpon_graph_retire_endpoints(cur, target);
	xpon->rollback_graph = cur;
	xpon->stats.graph_rollbacks++;
	ret = 0;
out_unfence:
	if (!ret && !xpon->qdma_fault && !xpon->reconcile_required)
		xpon->service_fenced = false;
	xpon_update_carrier_locked(xpon);
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_reconcile(struct sk_buff *skb, struct genl_info *info)
{
	struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	u32 generation;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	graph = rcu_dereference_protected(xpon->graph,
					  lockdep_is_held(&xpon->lock));
	if ((!graph && generation) ||
	    (graph && (graph->generation != generation ||
		       graph->activation_epoch != xpon->activation_epoch))) {
		ret = -ESTALE;
		goto out;
	}
	ret = xpon_quiesce_data_locked(xpon);
	if (xpon->qdma_fault) {
		ret = airoha_xpon_qdma_restart(xpon->qdma);
		if (ret)
			goto reconcile_failed;
		/* restart() cleans every TX ring synchronously.  Verify that the
		 * endpoint accounting reached zero before replaying QDMA/GEM state. */
		ret = airoha_xpon_qdma_sync_data(xpon->qdma);
		if (ret)
			goto reconcile_failed;
	} else if (ret) {
		goto reconcile_failed;
	}
	ret = xpon_verify_qdma_locked(xpon);
	if (ret)
		goto reconcile_failed;
	if (!graph) {
		ret = xpon_verify_mac_datapath_locked(xpon);
		if (ret)
			goto reconcile_failed;
		goto reconcile_verified;
	}
	ret = xpon_program_qos_locked(xpon, graph, false);
	if (ret)
		goto reconcile_failed;
	ret = xpon_reconcile_service_gems_locked(xpon, graph);
	if (ret)
		goto reconcile_failed;
	ret = xpon_verify_qdma_locked(xpon);
	if (!ret)
		ret = xpon_verify_mac_datapath_locked(xpon);
	if (ret)
		goto reconcile_failed;
reconcile_verified:
	xpon->qdma_fault = false;
	xpon->reconcile_required = false;
	xpon->stats.reconcile_events++;
	xpon->service_fenced = false;
	goto out_update;

reconcile_failed:
	xpon_mark_reconcile_locked(xpon);
out_update:
	xpon_update_carrier_locked(xpon);
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_td_status_get(struct sk_buff *skb,
				  struct genl_info *info)
{
	struct nlattr *attrs[AIROHA_XPON_TD_ATTR_MAX + 1];
	const struct airoha_xpon_traffic_descriptor *td;
	const struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	struct sk_buff *message = NULL;
	struct nlattr *object;
	void *header;
	u32 generation;
	u16 entity;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	if (xpon->qdma_fault || xpon->reconcile_required) {
		ret = -EUCLEAN;
		goto out;
	}
	ret = xpon_parse_object(info, attrs, AIROHA_XPON_TD_ATTR_MAX,
				xpon_td_policy);
	if (ret)
		goto out;
	if (!attrs[AIROHA_XPON_TD_ATTR_ENTITY_ID]) {
		ret = -EINVAL;
		goto out;
	}
	graph = rcu_dereference_protected(xpon->graph,
					 lockdep_is_held(&xpon->lock));
	if (!graph || graph->generation != generation ||
	    graph->activation_epoch != xpon->activation_epoch) {
		ret = -ESTALE;
		goto out;
	}
	entity = nla_get_u16(attrs[AIROHA_XPON_TD_ATTR_ENTITY_ID]);
	td = xpon_graph_find_td_const(graph, entity);
	if (!td) {
		ret = -ENOENT;
		goto out;
	}

	message = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!message) {
		ret = -ENOMEM;
		goto out;
	}
	header = genlmsg_put_reply(message, info, &airoha_xpon_genl_family, 0,
				   AIROHA_XPON_CMD_TD_STATUS_GET);
	if (!header) {
		ret = -EMSGSIZE;
		goto out_free;
	}
	if (nla_put_u16(message, AIROHA_XPON_ATTR_ABI_VERSION,
			AIROHA_XPON_GENL_VERSION) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_GENERATION,
			graph->generation) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			      xpon->activation_epoch,
			      AIROHA_XPON_ATTR_UNSPEC))
		goto out_cancel;
	object = nla_nest_start_noflag(message, AIROHA_XPON_ATTR_OBJECT);
	if (!object)
		goto out_cancel;
	if (nla_put_u16(message, AIROHA_XPON_TD_ATTR_ENTITY_ID, td->id) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_CIR, td->cir) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_PIR, td->pir) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_CBS, td->cbs) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_PBS, td->pbs) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_APPLIED_CIR,
			td->applied_cir) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_APPLIED_PIR,
			td->applied_pir) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_APPLIED_CBS,
			td->applied_cbs) ||
	    nla_put_u32(message, AIROHA_XPON_TD_ATTR_APPLIED_PBS,
			td->applied_pbs) ||
	    nla_put_u8(message, AIROHA_XPON_TD_ATTR_APPLIED_SLOT,
		       td->slot))
		goto out_cancel;
	nla_nest_end(message, object);
	genlmsg_end(message, header);
	ret = genlmsg_reply(message, info);
	message = NULL;
	goto out;

out_cancel:
	genlmsg_cancel(message, header);
	ret = -EMSGSIZE;
out_free:
	nlmsg_free(message);
out:
	xpon_unlock_global(xpon);
	return ret;
}

static int xpon_cmd_scheduler_status_get(struct sk_buff *skb,
					 struct genl_info *info)
{
	struct nlattr *attrs[AIROHA_XPON_SCHEDULER_ATTR_MAX + 1];
	const struct airoha_xpon_qos_scheduler *scheduler;
	const struct airoha_xpon_service_graph *graph;
	struct airoha_xpon *xpon = xpon_lock_global();
	struct sk_buff *message = NULL;
	struct nlattr *object;
	void *header;
	u32 generation;
	u16 entity;
	int ret;

	if (!xpon)
		return -ENODEV;
	ret = xpon_graph_request(xpon, info, &generation);
	if (ret)
		goto out;
	if (xpon->qdma_fault || xpon->reconcile_required) {
		ret = -EUCLEAN;
		goto out;
	}
	ret = xpon_parse_object(info, attrs, AIROHA_XPON_SCHEDULER_ATTR_MAX,
				xpon_scheduler_policy);
	if (ret)
		goto out;
	if (!attrs[AIROHA_XPON_SCHEDULER_ATTR_ENTITY_ID]) {
		ret = -EINVAL;
		goto out;
	}
	graph = rcu_dereference_protected(xpon->graph,
					 lockdep_is_held(&xpon->lock));
	if (!graph || graph->generation != generation ||
	    graph->activation_epoch != xpon->activation_epoch) {
		ret = -ESTALE;
		goto out;
	}
	entity = nla_get_u16(attrs[AIROHA_XPON_SCHEDULER_ATTR_ENTITY_ID]);
	scheduler = xpon_graph_find_scheduler_const(graph, entity);
	if (!scheduler) {
		ret = -ENOENT;
		goto out;
	}

	message = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!message) {
		ret = -ENOMEM;
		goto out;
	}
	header = genlmsg_put_reply(message, info, &airoha_xpon_genl_family, 0,
				   AIROHA_XPON_CMD_SCHEDULER_STATUS_GET);
	if (!header) {
		ret = -EMSGSIZE;
		goto out_free;
	}
	if (nla_put_u16(message, AIROHA_XPON_ATTR_ABI_VERSION,
			AIROHA_XPON_GENL_VERSION) ||
	    nla_put_u32(message, AIROHA_XPON_ATTR_GENERATION,
			graph->generation) ||
	    nla_put_u64_64bit(message, AIROHA_XPON_ATTR_ACTIVATION_EPOCH,
			      xpon->activation_epoch,
			      AIROHA_XPON_ATTR_UNSPEC))
		goto out_cancel;
	object = nla_nest_start_noflag(message, AIROHA_XPON_ATTR_OBJECT);
	if (!object)
		goto out_cancel;
	if (nla_put_u16(message, AIROHA_XPON_SCHEDULER_ATTR_ENTITY_ID,
			scheduler->id) ||
	    nla_put_u16(message, AIROHA_XPON_SCHEDULER_ATTR_TCONT_ENTITY,
			scheduler->tcont_entity) ||
	    nla_put_u16(message,
			AIROHA_XPON_SCHEDULER_ATTR_PARENT_SCHEDULER,
			scheduler->parent_id) ||
	    nla_put_u8(message, AIROHA_XPON_SCHEDULER_ATTR_POLICY,
		       scheduler->policy) ||
	    nla_put_u8(message,
		       AIROHA_XPON_SCHEDULER_ATTR_PRIORITY_WEIGHT,
		       scheduler->priority_weight) ||
	    nla_put_u8(message, AIROHA_XPON_SCHEDULER_ATTR_APPLIED_MODE,
		       scheduler->applied_mode) ||
	    nla_put_u8(message, AIROHA_XPON_SCHEDULER_ATTR_APPLIED_CHANNEL,
		       scheduler->applied_channel))
		goto out_cancel;
	nla_nest_end(message, object);
	genlmsg_end(message, header);
	ret = genlmsg_reply(message, info);
	message = NULL;
	goto out;

out_cancel:
	genlmsg_cancel(message, header);
	ret = -EMSGSIZE;
out_free:
	nlmsg_free(message);
out:
	xpon_unlock_global(xpon);
	return ret;
}


#define XPON_GENL_OP(_cmd, _fn) { \
	.cmd = (_cmd), .flags = GENL_ADMIN_PERM, .policy = xpon_policy, \
	.doit = (_fn) \
}

static const struct genl_ops xpon_genl_ops[] = {
	XPON_GENL_OP(AIROHA_XPON_CMD_CAPS_GET, xpon_cmd_caps_get),
	XPON_GENL_OP(AIROHA_XPON_CMD_STATUS_GET, xpon_cmd_status_get),
	XPON_GENL_OP(AIROHA_XPON_CMD_SET_IDENTITY, xpon_cmd_set_identity),
	XPON_GENL_OP(AIROHA_XPON_CMD_START, xpon_cmd_start),
	XPON_GENL_OP(AIROHA_XPON_CMD_STOP, xpon_cmd_stop),
	XPON_GENL_OP(AIROHA_XPON_CMD_GRAPH_BEGIN,
		    xpon_cmd_service_graph_begin),
	XPON_GENL_OP(AIROHA_XPON_CMD_ENDPOINT_STAGE,
		    xpon_cmd_endpoint_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_TCONT_STAGE, xpon_cmd_tcont_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_QUEUE_STAGE, xpon_cmd_queue_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_SCHEDULER_STAGE,
		    xpon_cmd_scheduler_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_TD_STAGE, xpon_cmd_td_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_GEM_STAGE, xpon_cmd_gem_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_RULE_STAGE, xpon_cmd_rule_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_HANDOFF_STAGE,
		    xpon_cmd_handoff_stage),
	XPON_GENL_OP(AIROHA_XPON_CMD_GRAPH_VALIDATE,
		    xpon_cmd_service_graph_validate),
	XPON_GENL_OP(AIROHA_XPON_CMD_GRAPH_COMMIT,
		    xpon_cmd_service_graph_commit),
	XPON_GENL_OP(AIROHA_XPON_CMD_GRAPH_ABORT,
		    xpon_cmd_service_graph_abort),
	XPON_GENL_OP(AIROHA_XPON_CMD_GRAPH_ROLLBACK,
		    xpon_cmd_service_graph_rollback),
	XPON_GENL_OP(AIROHA_XPON_CMD_RECONCILE, xpon_cmd_reconcile),
	XPON_GENL_OP(AIROHA_XPON_CMD_TD_STATUS_GET,
		    xpon_cmd_td_status_get),
	XPON_GENL_OP(AIROHA_XPON_CMD_SCHEDULER_STATUS_GET,
		    xpon_cmd_scheduler_status_get),
};
#undef XPON_GENL_OP

static struct genl_family airoha_xpon_genl_family __ro_after_init = {
	.name = AIROHA_XPON_GENL_NAME,
	.version = AIROHA_XPON_GENL_VERSION,
	.maxattr = AIROHA_XPON_ATTR_MAX,
	.module = THIS_MODULE,
	.mcgrps = xpon_mcgrps,
	.n_mcgrps = ARRAY_SIZE(xpon_mcgrps),
	.ops = xpon_genl_ops,
	.n_ops = ARRAY_SIZE(xpon_genl_ops),
};

static ssize_t state_show(struct device *dev, struct device_attribute *attr,
			  char *buffer)
{
	struct airoha_xpon *xpon = dev_get_drvdata(dev);

	return sysfs_emit(buffer,
			  "state=%u active=%u calibration=%u pwradc=%u "
			  "offset=%u identity=%u adc=%u rssi=%u efuse=%u "
			  "optical_loop=%u optical_fault=%u ic_mc=%d "
			  "bosa_mc=%d env_mc=%d apd_dac=%u ddmi_temp=%d "
			  "ddmi_voltage=%u ddmi_bias=%u tx_power=%u "
			  "tx_power_valid=%u rx_power=%u rx_power_valid=%u "
			  "alarm=%#x\n",
			  xpon->state, xpon->active, xpon->calibration_valid,
			  xpon->pwradc_valid, xpon->pwradc_offset,
			  xpon->identity_valid, xpon->adc_cal_valid,
			  xpon->rssi_cal_valid, xpon->efuse_temp_valid,
			  xpon->optical_monitor_enabled, xpon->optical_fault,
			  xpon->ic_temp_mc, xpon->bosa_temp_mc,
			  xpon->env_temp_mc, xpon->apd_dac,
			  xpon->ddmi_temperature, xpon->ddmi_voltage,
			  xpon->ddmi_bias_current, xpon->ddmi_tx_power,
			  !!(xpon->ddmi_valid &
			     AIROHA_XPON_DDMI_TX_POWER_VALID),
			  xpon->ddmi_rx_power,
			  !!(xpon->ddmi_valid &
			     AIROHA_XPON_DDMI_RX_POWER_VALID),
			  xpon->ddmi_alarm);
}
static DEVICE_ATTR_RO(state);

static ssize_t safety_show(struct device *dev, struct device_attribute *attr,
			   char *buffer)
{
	return sysfs_emit(buffer,
		"no-autostart; Generic-Netlink SET_IDENTITY+START required; no NAND writes\n");
}
static DEVICE_ATTR_RO(safety);

static struct attribute *xpon_attrs[] = {
	&dev_attr_state.attr,
	&dev_attr_safety.attr,
	NULL,
};

static const struct attribute_group xpon_attr_group = {
	.attrs = xpon_attrs,
};

static void xpon_put_laser(void *data)
{
	struct i2c_client *laser = data;

	put_device(&laser->dev);
}

static int xpon_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct airoha_xpon *xpon;
	struct device_node *node;
	int ret;

	xpon = devm_kzalloc(dev, sizeof(*xpon), GFP_KERNEL);
	if (!xpon)
		return -ENOMEM;
	xpon->gem = devm_kcalloc(dev, XPON_MAX_GEM_PORTS,
				  sizeof(*xpon->gem), GFP_KERNEL);
	if (!xpon->gem)
		return -ENOMEM;
	xpon->dev = dev;
	xpon->mac = devm_platform_ioremap_resource_byname(pdev, "mac");
	if (IS_ERR(xpon->mac))
		return PTR_ERR(xpon->mac);
	xpon->phy = devm_platform_ioremap_resource_byname(pdev, "phy");
	if (IS_ERR(xpon->phy))
		return PTR_ERR(xpon->phy);
	/* Runtime stock inventory for this exact board overrides the generic
	 * userfs LED table and maps LED_PHY_TX_POWER_DISABLE to an active-high
	 * GPIO.  Claim it asserted at probe; 0x1fa2ff24 is the FPGA TX_OFF
	 * aperture and is not the ASIC board gate. */
	xpon->tx_disable = devm_gpiod_get(dev, "tx-disable", GPIOD_OUT_HIGH);
	if (IS_ERR(xpon->tx_disable))
		return dev_err_probe(dev, PTR_ERR(xpon->tx_disable),
				     "missing TX-disable GPIO\n");
	if (gpiod_cansleep(xpon->tx_disable))
		return dev_err_probe(dev, -EINVAL,
				     "TX-disable GPIO cannot be used from hard IRQ\n");
	xpon->scu = syscon_regmap_lookup_by_phandle(dev->of_node, "airoha,scu");
	if (IS_ERR(xpon->scu))
		return dev_err_probe(dev, PTR_ERR(xpon->scu),
				     "failed to get NP-SCU regmap\n");
	xpon->mac_reset = devm_reset_control_get_optional_exclusive(dev, "mac");
	if (IS_ERR(xpon->mac_reset))
		return PTR_ERR(xpon->mac_reset);
	xpon->phy_reset = devm_reset_control_get_optional_exclusive(dev, "phy");
	if (IS_ERR(xpon->phy_reset))
		return PTR_ERR(xpon->phy_reset);
	ret = of_property_read_u32(dev->of_node, "airoha,bob-crc32c",
				   &xpon->bob_crc32c);
	if (ret)
		return dev_err_probe(dev, ret,
				     "missing per-device BOB CRC32C\n");

	node = of_parse_phandle(dev->of_node, "laser-phy", 0);
	if (!node)
		return dev_err_probe(dev, -EINVAL, "missing laser-phy phandle\n");
	xpon->laser = of_find_i2c_device_by_node(node);
	of_node_put(node);
	if (!xpon->laser)
		return dev_err_probe(dev, -EPROBE_DEFER, "EN7571 I2C client unavailable\n");
	if (devm_add_action_or_reset(dev, xpon_put_laser, xpon->laser))
		return -ENOMEM;

	mutex_init(&xpon->lock);
	spin_lock_init(&xpon->stats_lock);
	spin_lock_init(&xpon->optical_lock);
	spin_lock_init(&xpon->phy_irq_lock);
	INIT_DELAYED_WORK(&xpon->los_work, xpon_los_work);
	INIT_DELAYED_WORK(&xpon->optical_work, xpon_optical_work);
	INIT_DELAYED_WORK(&xpon->ber_work, xpon_ber_work);
	INIT_DELAYED_WORK(&xpon->to1_work, xpon_to1_work);
	INIT_DELAYED_WORK(&xpon->to2_work, xpon_to2_work);
	INIT_WORK(&xpon->datapath_work, xpon_datapath_work);
	xpon->onu_id = 0xff;
	xpon->state = AIROHA_XPON_OFF;
	xpon->mac_irq = platform_get_irq_byname(pdev, "mac");
	if (xpon->mac_irq < 0)
		return xpon->mac_irq;
	ret = devm_request_threaded_irq(dev, xpon->mac_irq, NULL, xpon_mac_irq,
					IRQF_ONESHOT, dev_name(dev), xpon);
	if (ret)
		return dev_err_probe(dev, ret, "cannot request PON MAC IRQ\n");
	xpon->phy_irq = platform_get_irq_byname(pdev, "phy");
	if (xpon->phy_irq < 0)
		return xpon->phy_irq;
	ret = devm_request_irq(dev, xpon->phy_irq, xpon_phy_irq,
			       IRQF_NO_AUTOEN, "airoha-xpon-phy", xpon);
	if (ret)
		return dev_err_probe(dev, ret, "cannot request PON PHY IRQ\n");
	xpon->dying_gasp_irq = platform_get_irq_byname(pdev, "dying-gasp");
	if (xpon->dying_gasp_irq < 0)
		return xpon->dying_gasp_irq;
	ret = devm_request_irq(dev, xpon->dying_gasp_irq,
			       xpon_dying_gasp_irq, IRQF_NO_AUTOEN,
			       "airoha-xpon-dying-gasp", xpon);
	if (ret)
		return dev_err_probe(dev, ret,
				     "cannot request dying-gasp IRQ\n");
	ret = xpon_register_netdevs(pdev, xpon);
	if (ret)
		return ret;

	platform_set_drvdata(pdev, xpon);
	mutex_lock(&xpon_global_lock);
	if (xpon_global) {
		mutex_unlock(&xpon_global_lock);
		xpon_unregister_netdevs(xpon);
		return -EBUSY;
	}
	xpon_global = xpon;
	mutex_unlock(&xpon_global_lock);

	dev_info(dev, "EN7523 xPON attached; optical transmit remains off\n");
	ret = devm_device_add_group(dev, &xpon_attr_group);
	if (!ret)
		return 0;
	mutex_lock(&xpon_global_lock);
	xpon_global = NULL;
	mutex_unlock(&xpon_global_lock);
	xpon_unregister_netdevs(xpon);
	return ret;
}

static void xpon_remove(struct platform_device *pdev)
{
	struct airoha_xpon *xpon = platform_get_drvdata(pdev);

	mutex_lock(&xpon_global_lock);
	mutex_lock(&xpon->lock);
	xpon_stop_locked(xpon);
	memzero_explicit(xpon->password, sizeof(xpon->password));
	xpon_global = NULL;
	mutex_unlock(&xpon->lock);
	mutex_unlock(&xpon_global_lock);
	cancel_delayed_work_sync(&xpon->los_work);
	cancel_delayed_work_sync(&xpon->optical_work);
	cancel_delayed_work_sync(&xpon->ber_work);
	cancel_delayed_work_sync(&xpon->to1_work);
	cancel_delayed_work_sync(&xpon->to2_work);
	cancel_work_sync(&xpon->datapath_work);
	xpon_unregister_netdevs(xpon);
	rcu_barrier();
}

static const struct of_device_id xpon_of_match[] = {
	{ .compatible = "airoha,en7523-xpon-mac" },
	{ }
};
MODULE_DEVICE_TABLE(of, xpon_of_match);

static struct platform_driver xpon_driver = {
	.probe = xpon_probe,
	.remove = xpon_remove,
	.driver = {
		.name = "airoha-xpon",
		.of_match_table = xpon_of_match,
	},
};

static int __init xpon_init(void)
{
	int ret;

	ret = genl_register_family(&airoha_xpon_genl_family);
	if (ret)
		return ret;
	ret = platform_driver_register(&xpon_driver);
	if (ret)
		genl_unregister_family(&airoha_xpon_genl_family);
	return ret;
}

static void __exit xpon_exit(void)
{
	platform_driver_unregister(&xpon_driver);
	genl_unregister_family(&airoha_xpon_genl_family);
}

module_init(xpon_init);
module_exit(xpon_exit);

MODULE_DESCRIPTION("Clean-room EN7523/EN7571 GPON xPON control plane");
MODULE_AUTHOR("OpenWrt GW040-NS clean-room port");
MODULE_LICENSE("GPL");
