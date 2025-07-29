#include <libmnl/libmnl.h>
#include <libubox/list.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include <time.h>
#include "conntrack_internal.h"
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdlib.h>

struct nfct_mnl_socket {
	struct mnl_socket *mnl;
	uint32_t portid;
};

struct u32_mask {
	uint32_t value;
	uint32_t mask;
};

struct addr_parse {
	struct in_addr addr;
	struct in6_addr addr6;
	unsigned int family;
};

/* These are the template objects that are used to send commands. */
struct ct_tmpl {
	struct nf_conntrack *ct;
	struct nf_expect *exp;
	/* Expectations require the expectation tuple and the mask. */
	struct nf_conntrack *exptuple, *mask;

	/* Allows filtering/setting specific bits in the ctmark */
	struct u32_mask mark;

	/* Allow to filter by mark from kernel-space. */
	struct nfct_filter_dump_mark filter_mark_kernel;
	bool filter_mark_kernel_set;

	/* Allow to filter by status from kernel-space. */
	struct nfct_filter_dump_mark filter_status_kernel;
	bool filter_status_kernel_set;

	/* Allows filtering by ctlabels */
	struct nfct_bitmask *label;

	/* Allows setting/removing specific ctlabels */
	struct nfct_bitmask *label_modify;
};

struct ct_cmd {
	struct list_head list;
	unsigned int command;
	unsigned int cmd;
	unsigned int type;
	unsigned int event_mask;
	int options;
	int family;
	int protonum;
	size_t socketbuffersize;
	struct ct_tmpl tmpl;
};

static struct nlmsghdr *nfct_mnl_nlmsghdr_put(char *buf, uint16_t subsys, uint16_t type, uint16_t flags,
					      uint8_t family)
{
	struct nlmsghdr *nlh;
	struct nfgenmsg *nfh;

	nlh		 = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type	 = (subsys << 8) | type;
	nlh->nlmsg_flags = NLM_F_REQUEST | flags;
	nlh->nlmsg_seq	 = time(NULL);

	nfh		  = mnl_nlmsg_put_extra_header(nlh, sizeof(struct nfgenmsg));
	nfh->nfgen_family = family;
	nfh->version	  = NFNETLINK_V0;
	nfh->res_id	  = 0;

	return nlh;
}

static int __nfct_mnl_dump(struct nfct_mnl_socket *sock, const struct nlmsghdr *nlh, mnl_cb_t cb, void *data)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	int res;

	res = mnl_socket_sendto(sock->mnl, nlh, nlh->nlmsg_len);
	if (res < 0)
		return res;

	res = mnl_socket_recvfrom(sock->mnl, buf, sizeof(buf));
	while (res > 0) {
		res = mnl_cb_run(buf, res, nlh->nlmsg_seq, sock->portid, cb, data);
		if (res <= MNL_CB_STOP)
			break;

		res = mnl_socket_recvfrom(sock->mnl, buf, sizeof(buf));
	}

	return res;
}

int nfct_mnl_dump(struct nfct_mnl_socket *sock, uint16_t subsys, uint16_t type, mnl_cb_t cb,
		  struct ct_cmd *cmd, const struct nfct_filter_dump *filter_dump, void *data)
{
	uint8_t family = cmd ? cmd->family : AF_UNSPEC;
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;

	nlh = nfct_mnl_nlmsghdr_put(buf, subsys, type, NLM_F_DUMP, family);

	if (filter_dump)
		nfct_nlmsg_build_filter(nlh, filter_dump);

	if (data == NULL)
		data = cmd;

	return __nfct_mnl_dump(sock, nlh, cb, data);
}

static int parse_inetaddr(const char *cp, struct addr_parse *parse)
{
	if (inet_aton(cp, &parse->addr))
		return AF_INET;
	else if (inet_pton(AF_INET6, cp, &parse->addr6) > 0)
		return AF_INET6;
	return AF_UNSPEC;
}

int parse_addr(const char *cp, union ct_address *address, int *mask)
{
	char buf[INET6_ADDRSTRLEN];
	struct addr_parse parse;
	char *slash, *end;
	int family;

	strncpy((char *)&buf, cp, INET6_ADDRSTRLEN);
	buf[INET6_ADDRSTRLEN - 1] = '\0';

	if (mask != NULL) {
		slash = strchr(buf, '/');
		if (slash != NULL) {
			*mask = strtol(slash + 1, &end, 10);
			if (*mask < 0 || end != slash + strlen(slash))
				*mask = -2; /* invalid netmask */
			slash[0] = '\0';
		} else {
			*mask = -1; /* no netmask */
		}
	}

	family = parse_inetaddr(buf, &parse);
	switch (family) {
	case AF_INET:
		address->v4 = parse.addr.s_addr;
		if (mask != NULL && *mask > 32)
			*mask = -2; /* invalid netmask */
		break;
	case AF_INET6:
		memcpy(address->v6, &parse.addr6, sizeof(parse.addr6));
		if (mask != NULL && *mask > 128)
			*mask = -2; /* invalid netmask */
		break;
	}

	return family;
}

static void nfct_set_addr_only(const int opt, struct nf_conntrack *ct, union ct_address *ad,
			       const int l3protonum)
{
	switch (l3protonum) {
	case AF_INET:
		nfct_set_attr_u32(ct, opt2family_attr[opt][0], ad->v4);
		break;
	case AF_INET6:
		nfct_set_attr(ct, opt2family_attr[opt][1], &ad->v6);
		break;
	}
}

void nfct_set_addr_opt(const int opt, struct nf_conntrack *ct, union ct_address *ad, const int l3protonum,
		       unsigned int *options)
{
	*options |= opt2type[opt];
	nfct_set_addr_only(opt, ct, ad, l3protonum);
	nfct_set_attr_u8(ct, opt2attr[opt], l3protonum);
}

void nfct_build_netmask(uint32_t *dst, int b, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		if (b >= 32) {
			dst[i] = 0xffffffff;
			b -= 32;
		} else if (b > 0) {
			dst[i] = htonl(~0u << (32 - b));
			b      = 0;
		} else {
			dst[i] = 0;
		}
	}
}