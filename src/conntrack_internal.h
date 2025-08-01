#ifndef CT_UBUS_CT_INTERNAL
#define CT_UBUS_CT_INTERNAL

#include "conntrack_common.h"
#include <libmnl/libmnl.h>

/*
 * Dumps data using the mnl library sockets. On successful data retrieved, calls the method
 * provided in the `cb` argument, otherwise does nothing.
 */
int nfct_mnl_dump(struct nfct_mnl_socket *sock, uint16_t subsys, uint16_t type, mnl_cb_t cb,
		  struct ct_cmd *cmd, const struct nfct_filter_dump *filter_dump, void *data);

/*
 *
 */
int parse_addr(const char *cp, union ct_address *address, int *mask);

void nfct_set_addr_opt(const int opt, struct nf_conntrack *ct, union ct_address *ad, const int l3protonum,
		       unsigned int *options);

void nfct_build_netmask(uint32_t *dst, int b, int n);

int nfct_mnl_request(struct nfct_mnl_socket *sock, uint16_t subsys, int family, uint16_t type, uint16_t flags,
		     mnl_cb_t cb, const struct nf_conntrack *ct, void *data);
#endif