#include "show_counter.h"
#include "../conntrack.h"
#include "ubus_cmd_common.h"
#include "../conntrack_common.h"
#include "../errors.h"
#include "../log.h"

int show_counter_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
			 const char *method, struct blob_attr *msg)
{
	(void)obj;
	(void)method;
	struct blob_attr *tb[__MAX__C_SETTINGS];
	struct blob_buf b = {};
	blob_buf_init(&b, 0);

	blobmsg_parse(counter_policy, __MAX__C_SETTINGS, tb, blob_data(msg), blob_len(msg));

	// init socket and others
	struct nfct_mnl_socket *sock = init_sock(0);
	if (sock == NULL) {
		blobmsg_add_u32(&b, "errcode", 1);
		const char *errmsg = get_err(1);
		blobmsg_add_string(&b, "message", errmsg);
		write_log(LOG_ERR, "%s", errmsg);
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	// perform setup
	int type = CT_TABLE_CONNTRACK;
	if (tb[C_TABLE]) {
		char *tablestr = blobmsg_get_string(tb[C_TABLE]);
		type	       = get_table_type(tablestr);
	}
	if (type == CT_TABLE_DYING || type == CT_TABLE_UNCONFIRMED) {
		blobmsg_add_u32(&b, "errcode", 23);
		const char *errmsg = get_err(23);
		blobmsg_add_string(&b, "message", errmsg);
		write_log(LOG_ERR, "%s", errmsg);
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_ct_objs(sock, NULL);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
        if (type < 0) {
                blobmsg_add_u32(&b, "errcode", 3);
		const char *errmsg = get_err(3);
		blobmsg_add_string(&b, "message", errmsg);
		write_log(LOG_ERR, "%s", errmsg);
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_ct_objs(sock, NULL);
		return UBUS_STATUS_INVALID_ARGUMENT;
        }

	// execute the command
	struct ct_cmd cmd;
	cmd.command = cmd2type[(int)method[0]][type];
	cmd.cmd	    = bit2cmd(cmd.command);
	int rc	    = do_command(&cmd, sock, &b);

	if (rc != 0) {
		blob_buf_free(&b);
		blob_buf_init(&b, 0);
		if (rc > 0) {
			blobmsg_add_u32(&b, "errcode", rc);
			const char *errmsg = get_err(rc);
			blobmsg_add_string(&b, "message", errmsg);
			write_log(LOG_ERR, "%s", errmsg);
		} else {
			blobmsg_add_u32(&b, "errcode", 13);
			char *errmsg = get_errmsg();
			blobmsg_add_string(&b, "message", errmsg);
			write_log(LOG_ERR, "%s", errmsg);
		}
	} else {
		blobmsg_add_u32(&b, "errcode", 0);
		blobmsg_add_string(&b, "message", get_err(0));
	}

	ubus_send_reply(ctx, req, b.head);
	blob_buf_free(&b);

	// close socket
	free_ct_objs(sock, NULL);
	return 0;
}