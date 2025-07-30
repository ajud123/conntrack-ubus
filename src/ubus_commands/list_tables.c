#include "list_tables.h"
#include "../conntrack.h"
#include "ubus_cmd_common.h"
#include "../errors.h"
/*
 * This should perform a query for the user provided table, or the `conntrack` table if unspecified
 * it should *not* perform any filtering or take in any extra options, because it performs
 * additional filtering, which can be simply done with the data we already receive. Much more simpler
 */
int list_tables_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
			const char *method, struct blob_attr *msg)
{
	(void)obj;
	(void)method;
	struct blob_attr *tb[__MAX__SETTINGS];
	struct blob_buf b = {};
	blob_buf_init(&b, 0);

	blobmsg_parse(filter_policy, __MAX__SETTINGS, tb, blob_data(msg), blob_len(msg));

	// init socket and others
	struct nfct_mnl_socket *sock = init_sock(0);
	if (sock == NULL) {
		blobmsg_add_u32(&b, "errcode", 1);
		blobmsg_add_string(&b, "message", get_err(1));
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	struct ct_cmd *ct_cmd = init_ct_cmd();
	if (ct_cmd == NULL) {
		blobmsg_add_u32(&b, "errcode", 2);
		blobmsg_add_string(&b, "message", get_err(2));
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
	if (alloc_tmpl_objects(ct_cmd) == 0) {
		blobmsg_add_u32(&b, "errcode", 2);
		blobmsg_add_string(&b, "message", get_err(2));
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	// perform setup
	int type = CT_TABLE_CONNTRACK;
	if (tb[TABLE]) {
		char *tablestr = blobmsg_get_string(tb[TABLE]);
		type	       = get_table_type(tablestr);
	}

	unsigned int command = 0;
	int cmd;
	int protonum = 0, family = AF_UNSPEC;
	unsigned int options = 0;
	union ct_address ad;
        int rc;

	if (type == CT_TABLE_DYING || type == CT_TABLE_UNCONFIRMED || type == CT_TABLE_CONNTRACK) {
		command |= CT_LIST;
		cmd = CT_LIST_BIT;
	} else if (type == CT_TABLE_EXPECT) {
		command |= EXP_LIST;
		cmd = EXP_LIST_BIT;
		if (family == AF_UNSPEC)
			family = AF_INET;
	} else {
		blobmsg_add_u32(&b, "errcode", 3);
		blobmsg_add_string(&b, "message", get_err(3));
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	int retval = decode_tb(tb, &options, &family, &protonum, cmd, &b, ctx, req, sock, ct_cmd, &ad);
	if (retval != 0)
		return retval;

	rc = check_opts(cmd, options);
	if (rc < 0) {
		blobmsg_add_u32(&b, "errcode", 14);
		blobmsg_add_string(&b, "message", get_errmsg());
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
                return UBUS_STATUS_INVALID_ARGUMENT;
	}

	apply_ct_cmd_settings(ct_cmd, command, cmd, options, family, type, protonum, 0, 0);

	// execute the command
	void *cookie   = blobmsg_open_array(&b, "entries");
	rc = do_list_command(ct_cmd, sock, &b);
	blobmsg_close_array(&b, cookie);
	if (rc != 0) {
		blob_buf_free(&b);
		blob_buf_init(&b, 0);
                if(rc > 0){
                        blobmsg_add_u32(&b, "errcode", rc);
                        blobmsg_add_string(&b, "message", get_err(rc));
                } else {
                        blobmsg_add_u32(&b, "errcode", 13);
                        blobmsg_add_string(&b, "message", get_errmsg());
                }
	}

	ubus_send_reply(ctx, req, b.head);
	blob_buf_free(&b);

	// close socket
	free_sock(sock);
	return 0;
}