#include "conntrack.h"
#include <libmnl/libmnl.h>
#include <stdlib.h>
#include <libubox/list.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include "conntrack_internal.h"
#include "conntrack_common.h"
#include <string.h>

#include <libubox/blobmsg_json.h>
#include <libubus.h>
#include <ubusmsg.h>

#include "protocols/tcp.h"
#include "protocols/udp.h"
#include "protocols/udplite.h"
#include "protocols/dccp.h"
#include "protocols/gre.h"
#include "protocols/icmp.h"
#include "protocols/icmpv6.h"
#include "protocols/sctp.h"

#include "errors.h"

struct cb_data {
	struct ct_cmd *cmd;
	struct blob_buf *data;
};

enum ct_direction {
	DIR_SRC = 0,
	DIR_DST = 1,
};

static const struct proto_ent protocols[] = {
	{ .name = "dccp", .protonum = IPPROTO_DCCP, .verify = verify_dccp },
	{ .name = "gre", .protonum = IPPROTO_GRE, .verify = verify_gre },
	{ .name = "icmp", .protonum = IPPROTO_ICMP, .verify = verify_icmp },
	{ .name = "icmpv6", .protonum = IPPROTO_ICMPV6, .verify = verify_icmpv6 },
	{ .name = "sctp", .protonum = IPPROTO_SCTP, .verify = verify_sctp },
	{ .name = "tcp", .protonum = IPPROTO_TCP, .verify = verify_tcp },
	{ .name = "udp", .protonum = IPPROTO_UDP, .verify = verify_udp },
	{ .name = "udplite", .protonum = IPPROTO_UDPLITE, .verify = verify_udplite },
	{ .name = 0 }
};

struct nfct_mnl_socket {
	struct mnl_socket *mnl;
	uint32_t portid;
};

struct nfct_mnl_socket *init_sock(unsigned int events)
{
	struct nfct_mnl_socket *sock = calloc(1, sizeof(struct nfct_mnl_socket));
	if (sock != NULL) {
		sock->mnl = mnl_socket_open(NETLINK_NETFILTER);
		if (sock->mnl == NULL) {
			free(sock);
			return NULL;
		}
		if (mnl_socket_bind(sock->mnl, events, MNL_SOCKET_AUTOPID) < 0) {
			free(sock);
			return NULL;
		}
		sock->portid = mnl_socket_get_portid(sock->mnl);
	}
	return sock;
}

struct ct_cmd *init_ct_cmd()
{
	struct ct_cmd *cmd = calloc(1, sizeof(struct ct_cmd));
	return cmd;
}

void free_sock(struct nfct_mnl_socket *sock)
{
	mnl_socket_close(sock->mnl);
	free(sock);
}

void free_ct_objs(struct nfct_mnl_socket *sock, struct ct_cmd *cmd)
{
	if (sock != NULL) {
		free_sock(sock);
	}
	if (cmd != NULL) {
		struct ct_tmpl *tmpl = &cmd->tmpl;
		if (tmpl->ct)
			nfct_destroy(tmpl->ct);
		if (tmpl->exptuple)
			nfct_destroy(tmpl->exptuple);
		if (tmpl->mask)
			nfct_destroy(tmpl->mask);
		if (tmpl->exp)
			nfexp_destroy(tmpl->exp);
		if (tmpl->label)
			nfct_bitmask_destroy(tmpl->label);
		if (tmpl->label_modify)
			nfct_bitmask_destroy(tmpl->label_modify);
	}
}

int alloc_tmpl_objects(struct ct_cmd *cmd)
{
	cmd->tmpl.ct	   = nfct_new();
	cmd->tmpl.exptuple = nfct_new();
	cmd->tmpl.mask	   = nfct_new();
	cmd->tmpl.exp	   = nfexp_new();

	memset(&cmd->tmpl.mark, 0, sizeof(cmd->tmpl.mark));

	// cur_tmpl = tmpl;

	return cmd->tmpl.ct != NULL && cmd->tmpl.exptuple != NULL && cmd->tmpl.mask != NULL &&
	       cmd->tmpl.exp != NULL;
}

int get_table_type(char *table)
{
	if (strncmp("expect", table, strlen(table)) == 0)
		return CT_TABLE_EXPECT;
	else if (strncmp("conntrack", table, strlen(table)) == 0)
		return CT_TABLE_CONNTRACK;
	else if (strncmp("dying", table, strlen(table)) == 0)
		return CT_TABLE_DYING;
	else if (strncmp("unconfirmed", table, strlen(table)) == 0)
		return CT_TABLE_UNCONFIRMED;
	else
		return -1;

	return 0;
}

int get_family(char *family)
{
	if (strncmp(family, "ipv4", strlen("ipv4")) == 0)
		return AF_INET;
	else if (strncmp(family, "ipv6", strlen("ipv6")) == 0)
		return AF_INET6;
	return -1;
}

void apply_ct_cmd_settings(struct ct_cmd *ct_cmd, unsigned int command, unsigned int cmd,
			   unsigned int options, int family, unsigned int type, int protonum,
			   unsigned int event_mask, size_t socketbuffersize)
{
	if (ct_cmd == NULL)
		return;
	ct_cmd->command		 = command;
	ct_cmd->cmd		 = cmd;
	ct_cmd->options		 = options;
	ct_cmd->family		 = family;
	ct_cmd->type		 = type;
	ct_cmd->protonum	 = protonum;
	ct_cmd->event_mask	 = event_mask;
	ct_cmd->socketbuffersize = socketbuffersize;
}

int verify_protocol_args(struct ct_cmd *cmd, const struct proto_ent *ent, struct blob_attr *tb[], int command,
			 int arr_idx)
{
	return ent->verify(tb, command, arr_idx, cmd->tmpl.ct, cmd->tmpl.mask, cmd->tmpl.exptuple);
}

// Returns the corresponding protocol entry if found, otherwise NULL
const struct proto_ent *set_protocol(struct ct_cmd *cmd, char *proto)
{
	for (int i = 0; protocols[i].name != 0; i++) {
		if (strcmp(proto, protocols[i].name) == 0) {
			nfct_set_attr_u8(cmd->tmpl.ct, ATTR_L4PROTO, protocols[i].protonum);
			return &protocols[i];
		}
	}
	return NULL;
}

int set_family(int *family, int new)
{
	if (*family == AF_UNSPEC)
		*family = new;
	else if (*family != new)
		return 0;
	return 1;
}

static struct parse_parameter {
	const char *parameter[8];
	size_t size;
	unsigned int value[8];
} parse_params = { { "ASSURED", "SEEN_REPLY", "UNSET", "FIXED_TIMEOUT", "EXPECTED", "OFFLOAD", "HW_OFFLOAD" },
		   7,
		   { IPS_ASSURED, IPS_SEEN_REPLY, 0, IPS_FIXED_TIMEOUT, IPS_EXPECTED, IPS_OFFLOAD,
		     IPS_HW_OFFLOAD } };

static int do_parse_parameter(const char *str, size_t str_length, unsigned int *value)
{
	size_t i;
	int ret = 0;

	for (i = 0; i < parse_params.size; i++)
		if (strncasecmp(str, parse_params.parameter[i], str_length) == 0) {
			*value |= parse_params.value[i];
			ret = 1;
			break;
		}

	return ret;
}

int parse_parameter_mask(const char *arg, unsigned int *status, unsigned int *mask)
{
	static const char unreplied[] = "UNREPLIED";
	unsigned int *value;
	const char *comma;
	bool negated;

	while ((comma = strchr(arg, ',')) != NULL) {
		if (comma == arg) {
			char *err = calloc(256, sizeof(char));
			snprintf(err, 256, "Bad parameter '%s'", arg);
			set_errmsg(err);
			free(err);
			return -1;
		}

		negated = *arg == '!';
		if (negated)
			arg++;
		if (comma == arg) {
			char *err = calloc(256, sizeof(char));
			snprintf(err, 256, "Bad parameter '%s'", arg);
			set_errmsg(err);
			free(err);
			return -1;
		}

		value = negated ? mask : status;

		if (!negated && strncmp(arg, unreplied, strlen(unreplied)) == 0) {
			*mask |= IPS_SEEN_REPLY;
			arg = comma + 1;
			continue;
		}

		if (!do_parse_parameter(arg, comma - arg, value)) {
			char *err = calloc(256, sizeof(char));
			snprintf(err, 256, "Bad parameter '%s'", arg);
			set_errmsg(err);
			free(err);
			return -1;
		}
		arg = comma + 1;
	}

	negated = *arg == '!';
	if (negated)
		arg++;
	value = negated ? mask : status;

	if (!negated && strncmp(arg, unreplied, strlen(unreplied)) == 0) {
		*mask |= IPS_SEEN_REPLY;
		return 0;
	}

	if (strlen(arg) == 0 || !do_parse_parameter(arg, strlen(arg), value)) {
		char *err = calloc(256, sizeof(char));
		snprintf(err, 256, "Bad parameter '%s'", arg);
		set_errmsg(err);
		free(err);
		return -1;
	}
	return 0;
}

int parse_address(const int opt, const char *address, struct nf_conntrack *ct, struct nf_conntrack *ctmask,
		  union ct_address *ad, int *family, unsigned int *options)
{
	int mask, maskopt;
	const int l3protonum = parse_addr(address, ad, &mask);
	if (l3protonum == AF_UNSPEC) {
		return -1;
	}
	if (!set_family(family, l3protonum))
		return -2;

	maskopt = opt2maskopt[opt];
	if (mask != -1 && !maskopt)
		return -3; //CIDR notation unavailable
	else if (mask == -2)
		return -4; //Invalid netmask

	nfct_set_addr_opt(opt, ct, ad, l3protonum, options);

	if (mask == -1 || !maskopt || ctmask == NULL)
		return 1;

	switch (l3protonum) {
	case AF_INET:
		if (mask == 32)
			return 1;
		nfct_build_netmask(&ad->v4, mask, 1);
		break;
	case AF_INET6:
		if (mask == 128)
			return 1;
		nfct_build_netmask((uint32_t *)&ad->v6, mask, 4);
		break;
	}

	nfct_set_addr_opt(maskopt, ctmask, ad, l3protonum, options);

	return 1;
}

static int get_field_len(char *line)
{
	char *pos = line;
	int len	  = 0;
	while (*pos != ' ' && *pos != '\0' && *pos != '\t') {
		len++;
		pos++;
	}
	return len;
}

static void iterate_add_str_field(struct blob_buf *b, char *fieldName, char *buf, char **saveptr)
{
	char *next  = strtok_r(buf, " ", saveptr);
	int len	    = get_field_len(next);
	char *field = malloc(len * sizeof(char));
	strncpy(field, next, len);
	blobmsg_add_string(b, fieldName, field);
	free(field);
}

static void iterate_add_int32_field(struct blob_buf *b, char *fieldName, char *buf, char **saveptr)
{
	char *next  = strtok_r(buf, " ", saveptr);
	int len	    = get_field_len(next);
	char *field = malloc(len * sizeof(char));
	strncpy(field, next, len);
	int val = atoi(field);
	blobmsg_add_u32(b, fieldName, val);
	free(field);
}

static int get_field_values(char *buf, char **saveptr, char **field, char **value)
{
	char *fieldStart = strtok_r(buf, " ", saveptr);
	if (fieldStart == NULL)
		return 0;

	char *fieldEnd	     = fieldStart;
	char *fieldSeparator = fieldStart;
	while (*fieldEnd != ' ' && *fieldEnd != '\0') {
		fieldEnd++;
		if (*fieldEnd == '=')
			fieldSeparator = fieldEnd;
	}
	if (fieldSeparator != fieldStart) {
		int fLen = fieldSeparator - fieldStart;
		int vLen = fieldEnd - (fieldSeparator + 1);
		*field	 = malloc((fLen) * sizeof(char));
		*value	 = malloc((vLen) * sizeof(char));

		strncpy(*field, fieldStart, fLen);
		strncpy(*value, fieldSeparator + 1, vLen);
		return 1;
	} else {
		*value = malloc((fieldEnd - fieldStart) * sizeof(char));
		*field = malloc((strlen("status") + 1) * sizeof(char));
		strcpy(*field, "status");
		strncpy(*value, fieldStart, (fieldEnd - fieldStart));
		return 2;
	}
}

// static int iterate_add_named_field(struct blob_buf *b, char *prefix, char *buf, char **saveptr)
// {
// 	char *fieldStart = strtok_r(buf, " ", saveptr);
// 	if (fieldStart == NULL)
// 		return 0;

// 	char *fieldEnd	     = fieldStart;
// 	char *fieldSeparator = fieldStart;
// 	while (*fieldEnd != ' ' && *fieldEnd != '\0') {
// 		fieldEnd++;
// 		if (*fieldEnd == '=')
// 			fieldSeparator = fieldEnd;
// 	}

// 	if (fieldSeparator != fieldStart) {
// 		int fLen    = fieldSeparator - fieldStart;
// 		int vLen    = fieldEnd - (fieldSeparator + 1);
// 		char *field = malloc((fLen + strlen(prefix)) * sizeof(char));
// 		char *value = malloc(vLen * sizeof(char));

// 		strcpy(field, prefix);
// 		strncat(field, fieldStart, fLen);
// 		strncpy(value, fieldSeparator + 1, vLen);

// 		char *endptr;
// 		long val = strtol(value, &endptr, 0);
// 		if (*endptr == '\0') {
// 			blobmsg_add_u64(b, field, val);
// 			free(field);
// 			free(value);
// 			return 1;
// 		}

// 		blobmsg_add_string(b, field, value);
// 		free(field);
// 		free(value);
// 		return 1;
// 	} else {
// 		char *value = malloc((fieldEnd - fieldStart) * sizeof(char));
// 		strncpy(value, fieldStart, (fieldEnd - fieldStart));
// 		blobmsg_add_string(b, "status", value);
// 		free(value);
// 		return 1;
// 	}

// 	return 1;
// }

// This function expects that the format doesn't change, as there aren't any "field names" present
// for the initial family and protocol values.
static void parse_line(struct blob_buf *b, char *buf)
{
	void *cookie  = blobmsg_open_table(b, NULL);
	char *saveptr = NULL;
	char *next;
	// puts(buf);

	/* 
         * HEADER
         */

	// family
	iterate_add_str_field(b, "family", buf, &saveptr);

	// family but number, doesn't matter
	strtok_r(NULL, " ", &saveptr);

	// protocol
	iterate_add_str_field(b, "protocol", NULL, &saveptr);

	// protocol number, useful for knowing if it's TCP
	next = strtok_r(NULL, " ", &saveptr);

	// time to live
	iterate_add_int32_field(b, "timeout", NULL, &saveptr);

	if (*next == '6') {
		// TCP state
		iterate_add_str_field(b, "state", NULL, &saveptr);
	}

	/* 
         * BODY
         */
	// while (iterate_add_named_field(b, "\0", NULL, &saveptr)) {
	// }
	char *field = NULL, *value = NULL;
	int counts[] = { 0, 0, 0, 0, 0, 0 };
	while (get_field_values(NULL, &saveptr, &field, &value)) {
		int repeating = 0;
		if (strncmp("src", field, strlen(field)) == 0) {
			counts[0]++;
			if (counts[0] > 1)
				repeating = 1;
		} else if (strncmp("dst", field, strlen(field)) == 0) {
			counts[1]++;
			if (counts[1] > 1)
				repeating = 1;
		} else if (strncmp("sport", field, strlen(field)) == 0) {
			counts[2]++;
			if (counts[2] > 1)
				repeating = 1;
		} else if (strncmp("dport", field, strlen(field)) == 0) {
			counts[3]++;
			if (counts[3] > 1)
				repeating = 1;
		} else if (strncmp("packets", field, strlen(field)) == 0) {
			counts[4]++;
			if (counts[4] > 1)
				repeating = 1;
		} else if (strncmp("bytes", field, strlen(field)) == 0) {
			counts[5]++;
			if (counts[5] > 1)
				repeating = 1;
		}

		if (repeating) {
			char *old_field = field;
			field		= malloc((strlen("reply_") + strlen(old_field) + 1) * sizeof(char));
			strcpy(field, "reply_");
			strcat(field, old_field);
			free(old_field);
		}

		char *endptr;
		long val = strtol(value, &endptr, 0);
		if (*endptr == '\0') {
			blobmsg_add_u64(b, field, val);
		} else {
			if (field != NULL)
				blobmsg_add_string(b, field, value);
			else
				blobmsg_add_string(b, "status", value);
		}
		free(field);
		free(value);
	}

	blobmsg_close_table(b, cookie);
}

static int filter_nat(const struct ct_cmd *cmd, const struct nf_conntrack *ct)
{
	int check_srcnat	 = cmd->options & CT_OPT_SRC_NAT ? 1 : 0;
	int check_dstnat	 = cmd->options & CT_OPT_DST_NAT ? 1 : 0;
	struct nf_conntrack *obj = cmd->tmpl.ct;
	int has_srcnat = 0, has_dstnat = 0;
	uint32_t ip;
	uint16_t port;

	if (cmd->options & CT_OPT_ANY_NAT)
		check_srcnat = check_dstnat = 1;

	if (check_srcnat) {
		int check_address = 0, check_port = 0;

		if (nfct_attr_is_set(obj, ATTR_SNAT_IPV4)) {
			check_address = 1;
			ip	      = nfct_get_attr_u32(obj, ATTR_SNAT_IPV4);
			if (nfct_getobjopt(ct, NFCT_GOPT_IS_SNAT) &&
			    ip == nfct_get_attr_u32(ct, ATTR_REPL_IPV4_DST))
				has_srcnat = 1;
		}
		if (nfct_attr_is_set(obj, ATTR_SNAT_PORT)) {
			int ret = 0;

			check_port = 1;
			port	   = nfct_get_attr_u16(obj, ATTR_SNAT_PORT);
			if (nfct_getobjopt(ct, NFCT_GOPT_IS_SPAT) &&
			    port == nfct_get_attr_u16(ct, ATTR_REPL_PORT_DST))
				ret = 1;

			/* the address matches but the port does not. */
			if (check_address && has_srcnat && !ret)
				has_srcnat = 0;
			if (!check_address && ret)
				has_srcnat = 1;
		}
		if (!check_address && !check_port &&
		    (nfct_getobjopt(ct, NFCT_GOPT_IS_SNAT) || nfct_getobjopt(ct, NFCT_GOPT_IS_SPAT)))
			has_srcnat = 1;
	}
	if (check_dstnat) {
		int check_address = 0, check_port = 0;

		if (nfct_attr_is_set(obj, ATTR_DNAT_IPV4)) {
			check_address = 1;
			ip	      = nfct_get_attr_u32(obj, ATTR_DNAT_IPV4);
			if (nfct_getobjopt(ct, NFCT_GOPT_IS_DNAT) &&
			    ip == nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC))
				has_dstnat = 1;
		}
		if (nfct_attr_is_set(obj, ATTR_DNAT_PORT)) {
			int ret = 0;

			check_port = 1;
			port	   = nfct_get_attr_u16(obj, ATTR_DNAT_PORT);
			if (nfct_getobjopt(ct, NFCT_GOPT_IS_DPAT) &&
			    port == nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC))
				ret = 1;

			/* the address matches but the port does not. */
			if (check_address && has_dstnat && !ret)
				has_dstnat = 0;
			if (!check_address && ret)
				has_dstnat = 1;
		}
		if (!check_address && !check_port &&
		    (nfct_getobjopt(ct, NFCT_GOPT_IS_DNAT) || nfct_getobjopt(ct, NFCT_GOPT_IS_DPAT)))
			has_dstnat = 1;
	}
	if (cmd->options & CT_OPT_ANY_NAT)
		return !(has_srcnat || has_dstnat);
	else if ((cmd->options & CT_OPT_SRC_NAT) && (cmd->options & CT_OPT_DST_NAT))
		return !(has_srcnat && has_dstnat);
	else if (cmd->options & CT_OPT_SRC_NAT)
		return !has_srcnat;
	else if (cmd->options & CT_OPT_DST_NAT)
		return !has_dstnat;

	return 0;
}

static int mark_cmp(const struct u32_mask *m, const struct nf_conntrack *ct)
{
	return nfct_attr_is_set(ct, ATTR_MARK) && (nfct_get_attr_u32(ct, ATTR_MARK) & m->mask) == m->value;
}

static int filter_mark(const struct ct_cmd *cmd, const struct nf_conntrack *ct)
{
	const struct ct_tmpl *tmpl = &cmd->tmpl;

	if ((cmd->options & CT_OPT_MARK) && !mark_cmp(&tmpl->mark, ct))
		return 1;
	return 0;
}

static int filter_label(const struct nf_conntrack *ct, const struct ct_tmpl *tmpl)
{
	if (tmpl->label == NULL)
		return 0;

	const struct nfct_bitmask *ctb = nfct_get_attr(ct, ATTR_CONNLABELS);
	if (ctb == NULL)
		return 1;

	for (unsigned int i = 0; i <= nfct_bitmask_maxbit(tmpl->label); i++) {
		if (nfct_bitmask_test_bit(tmpl->label, i) && !nfct_bitmask_test_bit(ctb, i))
			return 1;
	}

	return 0;
}

static struct ct_network {
	union ct_address netmask;
	union ct_address network;
} dir2network[2];

static const int famdir2attr[2][2] = { { ATTR_ORIG_IPV4_SRC, ATTR_ORIG_IPV4_DST },
				       { ATTR_ORIG_IPV6_SRC, ATTR_ORIG_IPV6_DST } };

static int nfct_ip6_net_cmp(const union ct_address *addr, const struct ct_network *net)
{
	int i;
	for (i = 0; i < 4; i++)
		if ((addr->v6[i] & net->netmask.v6[i]) != net->network.v6[i])
			return 1;
	return 0;
}

static int nfct_ip_net_cmp(int family, const union ct_address *addr, const struct ct_network *net)
{
	switch (family) {
	case AF_INET:
		return (addr->v4 & net->netmask.v4) != net->network.v4;
	case AF_INET6:
		return nfct_ip6_net_cmp(addr, net);
	default:
		return 0;
	}
}

static int nfct_filter_network_direction(const struct nf_conntrack *ct, enum ct_direction dir, int family)
{
	const union ct_address *address;
	enum nf_conntrack_attr attr;
	struct ct_network *net = &dir2network[dir];

	if (nfct_get_attr_u8(ct, ATTR_ORIG_L3PROTO) != family)
		return 1;

	attr	= famdir2attr[family == AF_INET6][dir];
	address = nfct_get_attr(ct, attr);

	return nfct_ip_net_cmp(family, address, net);
}

static int filter_network(const struct ct_cmd *cmd, const struct nf_conntrack *ct, int family)
{
	if (cmd->options & CT_OPT_MASK_SRC) {
		if (nfct_filter_network_direction(ct, DIR_SRC, family))
			return 1;
	}

	if (cmd->options & CT_OPT_MASK_DST) {
		if (nfct_filter_network_direction(ct, DIR_DST, family))
			return 1;
	}
	return 0;
}

#define CT_COMPARISON                                                                                        \
	(CT_OPT_PROTO | CT_OPT_ORIG | CT_OPT_REPL | CT_OPT_MARK | CT_OPT_SECMARK | CT_OPT_STATUS |           \
	 CT_OPT_ID | CT_OPT_ZONE | CT_OPT_LABEL | CT_OPT_ORIG_ZONE | CT_OPT_REPL_ZONE)

static int nfct_filter(struct ct_cmd *cmd, struct nf_conntrack *ct, const struct ct_tmpl *tmpl)
{
	struct nf_conntrack *obj = cmd->tmpl.ct;

	if (filter_nat(cmd, ct) || filter_mark(cmd, ct) || filter_label(ct, tmpl) ||
	    filter_network(cmd, ct, cmd->family))
		return 1;

	if (cmd->options & CT_COMPARISON && !nfct_cmp(obj, ct, NFCT_CMP_ALL | NFCT_CMP_MASK))
		return 1;

	return 0;
}

static int ct_list_dump_cb(const struct nlmsghdr *nlh, void *data)
{
	void **casted		 = (void **)data;
	unsigned int op_type	 = NFCT_O_DEFAULT;
	unsigned int op_flags	 = 0;
	struct ct_cmd *cmd	 = casted[0];
	struct blob_buf *blobbuf = casted[1];
	struct nf_conntrack *ct;
	char buf[4096];

	ct = nfct_new();
	if (ct == NULL)
		return MNL_CB_OK;

	nfct_nlmsg_parse(nlh, ct);

	if (nfct_filter(cmd, ct, &(cmd->tmpl))) {
		nfct_destroy(ct);
		return MNL_CB_OK;
	}

	op_flags = NFCT_OF_SHOW_LAYER3;
	// op_flags |= NFCT_OF_TIMESTAMP;
	op_flags |= NFCT_OF_ID;

	nfct_snprintf_labels(buf, sizeof(buf), ct, NFCT_T_UNKNOWN, op_type, op_flags, NULL);
	parse_line(blobbuf, buf);

	nfct_destroy(ct);

	return MNL_CB_OK;
}

static int dump_exp_cb(enum nf_conntrack_msg_type type, struct nf_expect *exp, void *data)
{
	(void)data;
	(void)type;
	char buf[1024];
	unsigned int op_type  = NFCT_O_DEFAULT;
	unsigned int op_flags = 0;

	// if (output_mask & _O_XML) {
	// 	op_type = NFCT_O_XML;
	// 	if (dump_xml_header_done) {
	// 		dump_xml_header_done = 0;
	// 		printf("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
	// 		       "<expect>\n");
	// 	}
	// }
	// if (output_mask & _O_TMS) {
	// 	if (!(output_mask & _O_XML)) {
	// 		struct timeval tv;
	// 		gettimeofday(&tv, NULL);
	// 		printf("[%-8ld.%-6ld]\t", tv.tv_sec, tv.tv_usec);
	// 	} else
	// 		op_flags |= NFCT_OF_TIME;
	// }

	nfexp_snprintf(buf, sizeof(buf), exp, NFCT_T_UNKNOWN, op_type, op_flags);

	return NFCT_CB_CONTINUE;
}

static int mnl_nfct_delete_cb(const struct nlmsghdr *nlh, void *data)
{
	void **casted			      = (void **)data;
	unsigned int op_type		      = NFCT_O_DEFAULT;
	unsigned int op_flags		      = 0;
	struct ct_cmd *cmd		      = casted[0];
	struct blob_buf *blobbuf	      = casted[1];
	struct nfct_mnl_socket *modifier_sock = casted[2];
	struct ct_tmpl *cur_tmpl	      = &cmd->tmpl;
	struct nf_conntrack *ct;
	char buf[1024];
	int res;

	ct = nfct_new();
	if (ct == NULL)
		return MNL_CB_OK;
	nfct_nlmsg_parse(nlh, ct);

	if (nfct_filter(cmd, ct, cur_tmpl)) {
		nfct_destroy(ct);
		return MNL_CB_OK;
	}

	res = nfct_mnl_request(modifier_sock, NFNL_SUBSYS_CTNETLINK, nfct_get_attr_u8(ct, ATTR_ORIG_L3PROTO),
			       IPCTNL_MSG_CT_DELETE, NLM_F_ACK, NULL, ct, NULL);
	if (res < 0) {
		/* the entry has vanished in middle of the delete */
		if (errno == ENOENT) {
			nfct_destroy(ct);
			return MNL_CB_OK;
		}
		char *msg = calloc(256, sizeof(char));
		snprintf(msg, 256, "Operation failed: %i", errno);
		set_errmsg(msg);
		blobmsg_add_string(blobbuf, NULL, msg);
		free(msg);
		return MNL_CB_STOP;
	}

	op_flags = NFCT_OF_SHOW_LAYER3;
	op_flags |= NFCT_OF_ID;

	nfct_snprintf(buf, sizeof(buf), ct, NFCT_T_UNKNOWN, op_type, op_flags);
	blobmsg_add_string(blobbuf, NULL, buf);

	nfct_destroy(ct);
	return MNL_CB_OK;
}

static void nfct_network_attr_prepare(const int family, enum ct_direction dir, const struct ct_tmpl *tmpl)
{
	const union ct_address *address, *netmask;
	enum nf_conntrack_attr attr;
	int i;
	struct ct_network *net = &dir2network[dir];

	attr = famdir2attr[family == AF_INET6][dir];

	address = nfct_get_attr(tmpl->ct, attr);
	netmask = nfct_get_attr(tmpl->mask, attr);

	switch (family) {
	case AF_INET:
		net->network.v4 = address->v4 & netmask->v4;
		break;
	case AF_INET6:
		for (i = 0; i < 4; i++)
			net->network.v6[i] = address->v6[i] & netmask->v6[i];
		break;
	}

	memcpy(&net->netmask, netmask, sizeof(union ct_address));

	/* avoid exact source matching */
	nfct_attr_unset(tmpl->ct, attr);
}

// Returns 0 on success
// Returns an error code on failure
static int nfct_filter_init(const struct ct_cmd *cmd)
{
	const struct ct_tmpl *tmpl = &cmd->tmpl;
	int family		   = cmd->family;

	if (cmd->options & CT_OPT_MASK_SRC) {
		if (family == AF_UNSPEC) {
			return 20;
		}
		// assert(family != AF_UNSPEC);
		if (!(cmd->options & CT_OPT_ORIG_SRC))
			return 21;
		nfct_network_attr_prepare(family, DIR_SRC, tmpl);
	}

	if (cmd->options & CT_OPT_MASK_DST) {
		if (family == AF_UNSPEC)
			return 20;
		if (!(cmd->options & CT_OPT_ORIG_DST))
			return 22;
		nfct_network_attr_prepare(family, DIR_DST, tmpl);
	}
	return 0;
}

int bit2cmd(int command)
{
	int i;

	for (i = 0; i < NUMBER_OF_CMD; i++)
		if (command & (1 << i))
			break;

	return i;
}

// Returns 0 on success
// Returns a negative number if the error code is stored in errmsg
// Otherwise, returns an error code
int do_command(struct ct_cmd *cmd, struct nfct_mnl_socket *sock, struct blob_buf *buf)
{
	int res = 0;
	// struct cb_data callback_data;
	// callback_data.cmd  = cmd;
	// callback_data.data = buf;
	switch (cmd->command) {
	case CT_LIST: {
		void *callback_data[] = { cmd, buf };
		if (cmd->type == CT_TABLE_DYING) {
			res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET_DYING,
					    ct_list_dump_cb, cmd, NULL, callback_data);
			break;
		} else if (cmd->type == CT_TABLE_UNCONFIRMED) {
			res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET_UNCONFIRMED,
					    ct_list_dump_cb, cmd, NULL, callback_data);
			break;
		}

		if (cmd->options & CT_COMPARISON && cmd->options & CT_OPT_ZERO)
			return 15;

		int err = nfct_filter_init(cmd);
		if (err) {
			return err;
		}

		struct nfct_filter_dump *filter_dump = nfct_filter_dump_create();

		if (filter_dump == NULL)
			return 16;

		if (cmd->tmpl.filter_mark_kernel_set) {
			nfct_filter_dump_set_attr(filter_dump, NFCT_FILTER_DUMP_MARK,
						  &cmd->tmpl.filter_mark_kernel);
		}

		nfct_filter_dump_set_attr_u8(filter_dump, NFCT_FILTER_DUMP_L3NUM, cmd->family);

		if (cmd->tmpl.filter_status_kernel_set) {
			nfct_filter_dump_set_attr(filter_dump, NFCT_FILTER_DUMP_STATUS,
						  &cmd->tmpl.filter_status_kernel);
		}

		if (cmd->options & CT_OPT_ZERO) {
			res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET_CTRZERO,
					    ct_list_dump_cb, cmd, filter_dump, callback_data);
		} else {
			res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET, ct_list_dump_cb,
					    cmd, filter_dump, callback_data);
		}

		nfct_filter_dump_destroy(filter_dump);
		break;
	}

	case EXP_LIST: {
		struct nfct_handle *cth;
		cth = nfct_open(EXPECT, 0);
		if (!cth)
			return 17;

		nfexp_callback_register(cth, NFCT_T_ALL, dump_exp_cb, buf);
		res = nfexp_query(cth, NFCT_Q_DUMP, &cmd->family);
		nfct_close(cth);
		break;
	}
	case CT_DELETE: {
		struct nfct_mnl_socket *modifier_sock = init_sock(0);
		void *callback_data[]		      = { cmd, buf, modifier_sock };
		if (modifier_sock == NULL) {
			return 1;
		}

		int err = nfct_filter_init(cmd);
		if (err) {
			return err;
		}

		struct nfct_filter_dump *filter_dump = nfct_filter_dump_create();

		if (filter_dump == NULL)
			return 16;

		if (cmd->tmpl.filter_mark_kernel_set) {
			nfct_filter_dump_set_attr(filter_dump, NFCT_FILTER_DUMP_MARK,
						  &cmd->tmpl.filter_mark_kernel);
		}
		nfct_filter_dump_set_attr_u8(filter_dump, NFCT_FILTER_DUMP_L3NUM, cmd->family);
		res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET, mnl_nfct_delete_cb, cmd,
				    filter_dump, callback_data);
		nfct_filter_dump_destroy(filter_dump);
		break;
	}
	case EXP_DELETE: {
		nfexp_set_attr(cmd->tmpl.exp, ATTR_EXP_EXPECTED, cmd->tmpl.ct);
                
		struct nfct_handle *cth = nfct_open(EXPECT, 0);
		if (!cth)
			return 17;

		res = nfexp_query(cth, NFCT_Q_DESTROY, cmd->tmpl.exp);
		nfct_close(cth);
		break;
	}
	case CT_FLUSH: {
		res = nfct_mnl_request(sock, NFNL_SUBSYS_CTNETLINK, cmd->family, IPCTNL_MSG_CT_DELETE,
				       NLM_F_ACK, NULL, NULL, NULL);
		break;
	}
	case EXP_FLUSH: {
		struct nfct_handle *cth = nfct_open(EXPECT, 0);
		if (!cth)
			return 17;
		res = nfexp_query(cth, NFCT_Q_FLUSH, &cmd->family);
		nfct_close(cth);
                break;
	}
	default:
		return 18;
	}
	if (res < 0) {
                char *msg = calloc(256, sizeof(char));
                snprintf(msg, 256, "%s Return value: %i. Error code: %i", get_err(19), res, errno);
                set_errmsg(msg);
                free(msg);
		return -1;
        }
	return 0;
}