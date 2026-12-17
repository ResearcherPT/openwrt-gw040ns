# SPDX-License-Identifier: GPL-2.0-only
#
# Clean-room xPON control plane for the exact EN7523 + EN7571 hardware in
# VNPT GW040-NS.  No vendor object, ioctl ABI, or userspace binary is used.

include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=airoha-xpon
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define KernelPackage/airoha-xpon
  SUBMENU:=Network Devices
  TITLE:=Clean-room EN7523 GPON xPON control plane for VNPT GW040-NS
  DEPENDS:=@TARGET_airoha_en7523 +kmod-i2c-core
  FILES:=$(PKG_BUILD_DIR)/airoha_xpon.ko
  AUTOLOAD:=$(call AutoProbe,airoha_xpon)
endef

define KernelPackage/airoha-xpon/description
 Clean-room control plane for EN7523 PON MAC and the EN7571 BOSA on the
 VNPT GW040-NS. It uses a versioned Generic Netlink ABI and remains optical
 transmit-off until an administrator supplies an identity and explicitly
 starts the ONU.
endef

define Build/Prepare
	$(RM) -r $(PKG_BUILD_DIR)
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) $(KERNEL_MAKEOPTS) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,airoha-xpon))
