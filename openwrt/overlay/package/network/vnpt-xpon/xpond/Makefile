# SPDX-License-Identifier: GPL-2.0-only
#
# xpond is a clean-room OMCI/MIB and transactional service-graph supervisor.
# It never imports the vendor daemon, TCAPI, System-V queues, or /dev/pon ABI.

include $(TOPDIR)/rules.mk

PKG_NAME:=xpond
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/xpond
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=GPON
  TITLE:=Transactional OMCI/MIB service engine for Airoha xPON
  DEPENDS:=+kmod-airoha-xpon +xpon-wan
endef

define Package/xpond/description
 Native baseline/extended OMCI engine with a copy-on-write MIB, transactional
 Generic Netlink v4 service graphs and xpon-wan handoff. It waits for a
 coherent O5/OMCC session, fences uncertain transactions and replays the
 current-generation WAN handoff after adapter restart. ONU credentials are
 read from a root-only local file and never stored in UCI or logs.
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

define Package/xpond/conffiles
/etc/config/xpond
/etc/xpond/inventory
endef

define Package/xpond/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/xpond
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/xponctl $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/xpond $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/xpon-provision $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/xpon-doctor $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/usr/sbin/xpon-supervisor $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/etc/init.d/xpond $(1)/etc/init.d/xpond
	$(INSTALL_CONF) ./files/etc/config/xpond $(1)/etc/config/xpond
	$(INSTALL_CONF) ./files/etc/xpond/inventory $(1)/etc/xpond/inventory
	chmod 0700 $(1)/etc/xpond
endef

$(eval $(call BuildPackage,xpond))
