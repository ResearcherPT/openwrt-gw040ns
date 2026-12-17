# SPDX-License-Identifier: GPL-2.0-only
#
# Per-unit EN7571 BOSA calibration blob for VNPT GW040-NS.  Split out of the
# kmod-airoha-xpon Makefile: a single Makefile that mixes KernelPackage and
# BuildPackage only registers the kernel package with the metadata scanner, so
# the calibration firmware package must live on its own.
#
# The blob is per-device and LOCAL-ONLY; it is staged outside the package
# sources at TOPDIR/.g040ns-private so OpenWrt's rootfs overlay never copies a
# second, misplaced copy into the image.  Never redistribute it.

include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-xpon-calibration
PKG_RELEASE:=1

GW040NS_BOB:=$(TOPDIR)/.g040ns-private/g040ns-en7571-bob.bin

include $(INCLUDE_DIR)/package.mk

define Package/airoha-xpon-calibration
  SECTION:=firmware
  CATEGORY:=Firmware
  TITLE:=Per-unit EN7571 calibration for VNPT GW040-NS
  DEPENDS:=+kmod-airoha-xpon
endef

define Package/airoha-xpon-calibration/description
 Installs the per-unit BOSA calibration captured from the same device. This
 package is intentionally local-only and must never be redistributed.
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/airoha-xpon-calibration/install
	test -s $(GW040NS_BOB)
	$(INSTALL_DIR) $(1)/lib/firmware/airoha
	$(INSTALL_DATA) $(GW040NS_BOB) $(1)/lib/firmware/airoha/g040ns-en7571-bob.bin
	chmod 0600 $(1)/lib/firmware/airoha/g040ns-en7571-bob.bin
endef

$(eval $(call BuildPackage,airoha-xpon-calibration))
