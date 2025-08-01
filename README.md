# Conntrack-ubus

This project aims to create a UBUS object that communicates with conntrack.

You have to create and install the packages `libnetfilter-conntrack`, `libnetfilter-cttimeout`, `libnetfilter-queue`.
`libnetfilter-conntrack` package can be found in the [OpenWRT repository](https://git.openwrt.org/?p=openwrt/openwrt.git;a=tree;f=package/libs/libnetfilter-conntrack;h=e9c7c9388ed282a4ee2c1a82a31a797d07f0224e;hb=HEAD), the other packages can be found in the OpenWRT packages 
[Github repository](https://github.com/openwrt/packages/tree/master/libs)

Notes: It requires `libxml2` package, however it is slightly broken. If the compilation for any reason fails, `libxml2` makefile needs to be corrected by adding the following line to the `Build/InstallDev` target: `$(LN) $(PKG_INSTALL_DIR)/usr/include/libxml2/libxml $(1)/usr/include/`
Several of the header files in the `libxml` package refer to `libxml/<file>.h` files, however, the real structure is `libxml2/libxml/<file>.h`, causing several build errors