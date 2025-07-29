#include "../conntrack.h"
#include "delete_table.h"
#include <string.h>

enum { UPDATE, DELETE, CREATE, UNKNOWN = -1 };

static const int cmd2type[2] = { CT_DELETE, EXP_DELETE };

static const int cmd2bit[] = { 
			       [CT_DELETE]  = CT_DELETE_BIT,
			       [EXP_DELETE] = EXP_DELETE_BIT };

int handle_addr(struct blob_attr *tb[], struct blob_buf *b, struct ubus_context *ctx,
	       struct ubus_request_data *req, struct nfct_mnl_socket *sock, struct ct_cmd *ct_cmd,
	       union ct_address *ad, int *family, unsigned int *options, int tb_idx, char opt)
{
	char *str  = blobmsg_get_string(tb[tb_idx]);
	int status = parse_address(opt, str, ct_cmd, ad, family, options);
	if (status != 1) {
		int err = (status * -1) + 7;
		blobmsg_add_u32(b, "errcode", err);
		blobmsg_add_string(b, "message", errors[err]);
		ubus_send_reply(ctx, req, b->head);
		blob_buf_free(b);
		free_sock(sock);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
	return 0;
}

int modify_table_entry_command(struct ubus_context *ctx, struct ubus_object *obj,
			       struct ubus_request_data *req, const char *method, struct blob_attr *msg)
{
	(void)obj;
	(void)method;
	struct blob_attr *tb[__MAX__MODIFY_TABLE];
	struct blob_buf b = {};
	blob_buf_init(&b, 0);

	blobmsg_parse(modify_table_policy, __MAX__MODIFY_TABLE, tb, blob_data(msg), blob_len(msg));

	// perform setup
	int type = CT_TABLE_CONNTRACK;
	if (tb[MODIFY_TABLE]) {
		char *tablestr = blobmsg_get_string(tb[MODIFY_TABLE]);
		type	       = get_table_type(tablestr);
	}
	if (type < 0) {
		blobmsg_add_u32(&b, "errcode", 3);
		blobmsg_add_string(&b, "message", errors[3]);
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	// init socket and others
	struct nfct_mnl_socket *sock = init_sock(0);
	if (sock == NULL) {
		blobmsg_add_u32(&b, "errcode", 1);
		blobmsg_add_string(&b, "message", errors[1]);
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	struct ct_cmd *ct_cmd = init_ct_cmd();
	if (ct_cmd == NULL) {
		blobmsg_add_u32(&b, "errcode", 2);
		blobmsg_add_string(&b, "message", errors[2]);
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	if (alloc_tmpl_objects(ct_cmd) == 0) {
		blobmsg_add_u32(&b, "errcode", 2);
		blobmsg_add_string(&b, "message", errors[2]);
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	unsigned int command = 0;
	int cmd;
	int protonum = 0, family = AF_UNSPEC;
	unsigned int options = 0;
	union ct_address ad;

	if (type == CT_TABLE_DYING || type == CT_TABLE_UNCONFIRMED) {
		command |= cmd2type[0];
		cmd = cmd2bit[cmd2type[0]];
	} else {
		command |= cmd2type[type];
		cmd = cmd2bit[cmd2type[0]];
	}

	if (tb[MODIFY_TABLE]) {
		char *tablestr = blobmsg_get_string(tb[MODIFY_TABLE]);
		type	       = get_table_type(tablestr);
	}

	if (tb[MODIFY_SOURCE_IP]) {
		int status = handle_addr(tb, &b, ctx, req, sock, ct_cmd, &ad, &family, &options,
					MODIFY_SOURCE_IP, 's');
		if (status != 0) {
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
	}
	if (tb[MODIFY_DEST_IP]) {
		int status = handle_addr(tb, &b, ctx, req, sock, ct_cmd, &ad, &family, &options,
					MODIFY_DEST_IP, 'd');
		if (status != 0) {
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
	}
	if (tb[MODIFY_REPLY_SOURCE_IP]) {
		int status = handle_addr(tb, &b, ctx, req, sock, ct_cmd, &ad, &family, &options,
					MODIFY_REPLY_SOURCE_IP, 'r');
		if (status != 0) {
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
	}
	if (tb[MODIFY_REPLY_DEST_IP]) {
		int status = handle_addr(tb, &b, ctx, req, sock, ct_cmd, &ad, &family, &options,
					MODIFY_REPLY_DEST_IP, 'q');
		if (status != 0) {
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
	}

        if (tb[MODIFY_FAMILY]) {
		options |= CT_OPT_FAMILY;
		char *familystr = blobmsg_get_string(tb[MODIFY_FAMILY]);
		int _family		= get_family(familystr);
                set_family(&family, _family);
	}

	apply_ct_cmd_settings(ct_cmd, command, cmd, options, family, type, protonum, 0, 0);

	// execute the command
	void *cookie = blobmsg_open_array(&b, "entries");
	// do_list_command(ct_cmd, sock, &b);
	blobmsg_close_array(&b, cookie);

	ubus_send_reply(ctx, req, b.head);
	blob_buf_free(&b);

	// close socket
	free_sock(sock);
	return 0;
}