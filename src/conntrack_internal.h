#ifndef CT_UBUS_CT_INTERNAL
#define CT_UBUS_CT_INTERNAL

#include "conntrack_common.h"
#include <libmnl/libmnl.h>

// this is the file where the functions
// which were named by mashing the keyboard
// are stored

int nfct_mnl_dump(struct nfct_mnl_socket *sock, uint16_t subsys, uint16_t type, mnl_cb_t cb, struct ct_cmd *cmd,
	      const struct nfct_filter_dump *filter_dump, void *data);

#endif