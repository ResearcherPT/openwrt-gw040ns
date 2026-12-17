# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=xpon-wan
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/xpon-wan
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=GPON
  TITLE:=Transactional OpenWrt WAN adapter for xPON services
  # Plain `ppp` (depends-only, like upstream ppp-mod-pppoe) instead of `+ppp`:
  # `+ppp` would emit both `select PACKAGE_ppp` and `depends on (ppp||
  # ppp-multilink)` for the same symbol, which Kconfig rejects as a recursive
  # dependency. ppp itself is pulled into the image by DEVICE_PACKAGES and by
  # the +ppp-mod-pppoe plugin below.
  DEPENDS:=+libubus +libubox +libuci +ubus +uci +netifd +firewall4 \
	ppp +ppp-mod-pppoe +odhcp6c
endef

define Package/xpon-wan/description
 Applies an exact-ID allow-listed OMCI service snapshot to netifd (DHCP,
 static or PPPoE) or to a pre-existing local bridge. The adapter is
 transaction-oriented and deliberately keeps IP/PPP credentials, LAN
 membership and firewall policy under local UCI control.
endef

define Build/Prepare
	$(RM) -r $(PKG_BUILD_DIR)
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_MAKE_ENV) $(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" CPPFLAGS="$(TARGET_CPPFLAGS)" \
		CFLAGS="$(TARGET_CFLAGS)" LDFLAGS="$(TARGET_LDFLAGS)"
endef

define Package/xpon-wan/conffiles
/etc/config/xpon-wan
endef

define Package/xpon-wan/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config \
		$(1)/usr/share/xpon-wan
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/xpon-wan $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/etc/init.d/xpon-wan $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/etc/config/xpon-wan $(1)/etc/config/
	$(INSTALL_DATA) ./files/usr/share/xpon-wan/contract-v1.txt \
		$(1)/usr/share/xpon-wan/
	chmod 0600 $(1)/etc/config/xpon-wan
endef

$(eval $(call BuildPackage,xpon-wan))
