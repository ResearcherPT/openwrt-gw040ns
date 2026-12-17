# Generic EN7523 NPU firmware: the same for every GW040-NS, extracted from
# stock firmware.  Shipped with the overlay package; verify redistribution
# terms before making the repository public.

include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-en7523-npu-firmware
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

# Đây là gói firmware thuần dữ liệu, không có source tree hay Makefile để
# biên dịch. Nếu không khai báo, framework mặc định sẽ cố chạy `make` trong
# PKG_BUILD_DIR và thất bại.
define Build/Compile
	true
endef

define Package/airoha-en7523-npu-firmware
  SECTION:=firmware
  CATEGORY:=Firmware
  TITLE:=Airoha EN7523 NPU firmware for VNPT GW040-NS
  DEPENDS:=@TARGET_airoha_en7523
endef

define Package/airoha-en7523-npu-firmware/install
	$(INSTALL_DIR) $(1)/lib/firmware/airoha
	$(INSTALL_DATA) ./files/en7523_npu_data.bin $(1)/lib/firmware/airoha/
	$(INSTALL_DATA) ./files/en7523_npu_rv32.bin $(1)/lib/firmware/airoha/
endef

$(eval $(call BuildPackage,airoha-en7523-npu-firmware))
