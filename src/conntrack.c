#include "conntrack.h"
#include <libmnl/libmnl.h>
#include <stdlib.h>
#include <libubox/list.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include "conntrack_internal.h"
#include <string.h>

#include <libubox/blobmsg_json.h>
#include <libubus.h>
#include <ubusmsg.h>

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
	puts(buf);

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

static int ct_list_dump_cb(const struct nlmsghdr *nlh, void *data)
{
	unsigned int op_type  = NFCT_O_DEFAULT;
	unsigned int op_flags = 0;
	// struct ct_cmd *cmd    = data;
	struct nf_conntrack *ct;
	char buf[4096];
	// printf("%i\n", cmd->type);
	ct = nfct_new();
	if (ct == NULL)
		return MNL_CB_OK;

	nfct_nlmsg_parse(nlh, ct);

	op_flags = NFCT_OF_SHOW_LAYER3;
	// op_flags |= NFCT_OF_TIMESTAMP;
	op_flags |= NFCT_OF_ID;

	nfct_snprintf_labels(buf, sizeof(buf), ct, NFCT_T_UNKNOWN, op_type, op_flags, NULL);
	parse_line((struct blob_buf *)data, buf);
	// printf("%s\n", buf);

	nfct_destroy(ct);

	return MNL_CB_OK;
}

// Returns 0 on success
int do_list_command(struct ct_cmd *cmd, struct nfct_mnl_socket *sock, struct blob_buf *buf)
{
	(void)cmd;
	(void)sock;
	(void)ct_list_dump_cb;
	int res = 0;
	switch (cmd->command) {
	case CT_LIST:
		switch (cmd->type) {
		case CT_TABLE_DYING:
			res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET_DYING,
					    ct_list_dump_cb, cmd, NULL, buf);
			break;
		case CT_TABLE_UNCONFIRMED:
			res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET_UNCONFIRMED,
					    ct_list_dump_cb, cmd, NULL, buf);
			break;
		case CT_TABLE_CONNTRACK: {
			struct nfct_filter_dump *filter_dump;
			filter_dump = nfct_filter_dump_create();
			if (filter_dump == NULL)
				return -1;
			nfct_filter_dump_set_attr_u8(filter_dump, NFCT_FILTER_DUMP_L3NUM, cmd->family);
			res = nfct_mnl_dump(sock, NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET, ct_list_dump_cb,
					    cmd, filter_dump, buf);
			nfct_filter_dump_destroy(filter_dump);
		}
		default:
			break;
		}
		break;

	case EXP_LIST:
		break;

	default:
		return -3;
	}
	if (res < 0)
		return -2;
	return 0;
}
