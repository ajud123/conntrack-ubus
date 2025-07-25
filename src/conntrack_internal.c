#include <libmnl/libmnl.h>
#include <libubox/list.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include <time.h>

struct nfct_mnl_socket {
	struct mnl_socket *mnl;
	uint32_t portid;
};

struct u32_mask {
	uint32_t value;
	uint32_t mask;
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