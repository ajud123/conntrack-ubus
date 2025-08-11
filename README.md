# Conntrack-ubus

This project aims to create a wrapper program for the Conntrack system that can be interacted with using the UBUS system. It's target use case is to be used within OpenWRT projects.

This utility doesn't accept any arguments on it's own, however, it does support init.d, meaning it is possible to disable this service from starting up on boot if any issues arise. 

You have to create and install the packages `libnetfilter-conntrack`, `libnetfilter-cttimeout`, `libnetfilter-queue`.
`libnetfilter-conntrack` package can be found in the [OpenWRT repository](https://git.openwrt.org/?p=openwrt/openwrt.git;a=tree;f=package/libs/libnetfilter-conntrack;h=e9c7c9388ed282a4ee2c1a82a31a797d07f0224e;hb=HEAD). The minimum version required for this package is version 1.0.9. Any earlier versions do not include the nfct_nlmsg_build_filter() helper method. The other packages can be found in the OpenWRT packages [Github repository](https://github.com/openwrt/packages/tree/8f0f27e24f855951c10a49094400abf875af128c).

Note: It requires `libxml2` package, however it's makefile is slightly misconfigured. If the compilation for any reason fails, `libxml2` makefile needs to be corrected by adding the following line to the `Build/InstallDev` target: `$(LN) $(PKG_INSTALL_DIR)/usr/include/libxml2/libxml $(1)/usr/include/`
Several of the header files in the `libxml` package refer to `libxml/<file>.h` files, however, the real structure is `libxml2/libxml/<file>.h`, causing several build errors

