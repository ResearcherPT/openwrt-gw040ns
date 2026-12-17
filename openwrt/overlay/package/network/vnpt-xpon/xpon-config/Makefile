# SPDX-License-Identifier: GPL-2.0-only
#
# xpon-config: front-end nhập tay (SN/PLOAM/LOID + WAN) và persist cấu hình
# xPON qua reboot của initramfs. Chỉ lưu & dùng giá trị người dùng nhập; không
# tự đọc stock. Wrap công cụ đã có: xpon-provision (identity) + xpon-wan (UCI).

include $(TOPDIR)/rules.mk

PKG_NAME:=xpon-config
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/xpon-config
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=GPON
  TITLE:=Interactive xPON provisioning + persistent store
  DEPENDS:=+xpond +xpon-wan +mtd +uci
endef

define Package/xpon-config/description
 Interactive tool for the GW040-NS RAM-boot: prompts for the manually-obtained
 GPON serial number, PLOAM/LOID credentials and PPPoE settings, writes the
 root-only identity file and the xpon-wan UCI. Persistence is RAM-only by
 default for the first hardware boot; after the NAND layout/BMT gate passes,
 the administrator can explicitly select the OpenWrt-owned flash partition or
 USB. Values are entered by the user; nothing is fetched from stock.
endef

define Build/Compile
endef

define Package/xpon-config/conffiles
/etc/config/xpon-config
endef

define Package/xpon-config/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) ./files/usr/sbin/xpon-config $(1)/usr/sbin/xpon-config
	$(INSTALL_BIN) ./files/usr/sbin/xpon-config-store $(1)/usr/sbin/xpon-config-store
	$(INSTALL_BIN) ./files/etc/init.d/xpon-config $(1)/etc/init.d/xpon-config
	$(INSTALL_CONF) ./files/etc/config/xpon-config $(1)/etc/config/xpon-config
endef

$(eval $(call BuildPackage,xpon-config))
