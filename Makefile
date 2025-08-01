include $(TOPDIR)/rules.mk

PKG_NAME:=conntrack-ubus
PKG_RELEASE:=1
PKG_VERSION:=1.0.2

include $(INCLUDE_DIR)/package.mk

define Package/conntrack-ubus
	CATEGORY:=Utilities
	TITLE:=A simple program that reports memory usage to Tuya IoT Cloud
	DEPENDS:=+libubus +libubox +libblobmsg-json +libuci +libmnl +libnetfilter-conntrack +libxml2
endef

define Package/conntrack-ubus/description
	This is a library needed to communicate with the Tuya IoT cloud network
endef

define Package/conntrack-ubus/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/conntrack-ubus $(1)/usr/bin
	$(INSTALL_BIN) ./files/conntrack-ubus.init $(1)/etc/init.d/conntrack-ubus
endef

$(eval $(call BuildPackage,conntrack-ubus))