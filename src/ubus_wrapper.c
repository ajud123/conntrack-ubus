#include "ubus_wrapper.h"
#include "log.h"

#include <libubox/blobmsg_json.h>
#include <libubus.h>
#include <ubusmsg.h>
#include <getopt.h>
#include <arpa/inet.h>

#include "conntrack.h"

/*
 * Policy for list_table method
 */
enum { LIST_TABLE, LIST_FAMILY, __MAX__LIST_TABLE };

static const struct blobmsg_policy list_table_policy[] = {
	[LIST_TABLE]  = { .name = "table", .type = BLOBMSG_TYPE_STRING },
	[LIST_FAMILY] = { .name = "family", .type = BLOBMSG_TYPE_STRING }
};

/*
 * Policy for settings
 */
// enum {
// 	SRC,
// 	DST,
// 	SPORT,
// 	DPORT,
// 	RSRC,
// 	RDST,
// 	RSPORT,
// 	RDPORT,
// 	PROTO,
// 	FAMILY,
// 	TIMEOUT,
// 	STATUS,
// 	ZONE,
// 	ORIGZONE,
// 	REPLYZONE,
// 	BUFSIZE,
// 	MASK_SRC,
// 	MASK_DEST,
// 	MASK_SPORT,
// 	MASK_DPORT,
// 	__MAX__SETTINGS
// };

// static const struct blobmsg_policy settings_policy[] = {
// 	[SRC]	     = { .name = "src", .type = BLOBMSG_TYPE_STRING },
// 	[DST]	     = { .name = "dst", .type = BLOBMSG_TYPE_STRING },
// 	[SPORT]	     = { .name = "sport", .type = BLOBMSG_TYPE_INT32 },
// 	[DPORT]	     = { .name = "dport", .type = BLOBMSG_TYPE_INT32 },
// 	[RSRC]	     = { .name = "reply_src", .type = BLOBMSG_TYPE_STRING },
// 	[RDST]	     = { .name = "reply_dst", .type = BLOBMSG_TYPE_STRING },
// 	[RSPORT]     = { .name = "reply_sport", .type = BLOBMSG_TYPE_INT32 },
// 	[RDPORT]     = { .name = "reply_dport", .type = BLOBMSG_TYPE_INT32 },
// 	[PROTO]	     = { .name = "protocol", .type = BLOBMSG_TYPE_STRING },
// 	[FAMILY]     = { .name = "family", .type = BLOBMSG_TYPE_STRING },
// 	[TIMEOUT]    = { .name = "timeout", .type = BLOBMSG_TYPE_INT32 },
// 	[STATUS]     = { .name = "status", .type = BLOBMSG_TYPE_STRING },
// 	[ZONE]	     = { .name = "zone", .type = BLOBMSG_TYPE_STRING },
// 	[ORIGZONE]   = { .name = "orig_zone", .type = BLOBMSG_TYPE_STRING },
// 	[REPLYZONE]  = { .name = "reply_zone", .type = BLOBMSG_TYPE_STRING },
// 	[BUFSIZE]    = { .name = "bufsize", .type = BLOBMSG_TYPE_INT32 },
// 	[MASK_SRC]   = { .name = "mask_src", .type = BLOBMSG_TYPE_STRING },
// 	[MASK_DEST]  = { .name = "mask_dst", .type = BLOBMSG_TYPE_STRING },
// 	[MASK_SPORT] = { .name = "mask_sport", .type = BLOBMSG_TYPE_INT32 },
// 	[MASK_DPORT] = { .name = "mask_dport", .type = BLOBMSG_TYPE_INT32 }
// };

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
	struct blob_attr *tb[__MAX__LIST_TABLE];
	struct blob_buf b = {};
	blob_buf_init(&b, 0);

	blobmsg_parse(list_table_policy, __MAX__LIST_TABLE, tb, blob_data(msg), blob_len(msg));

	// init socket and others
	struct nfct_mnl_socket *sock = init_sock(0);
	if (sock == NULL) {
		blobmsg_add_u32(&b, "errcode", 1);
		blobmsg_add_string(&b, "message", "Could not init nfct socket.");
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	struct ct_cmd *ct_cmd = init_ct_cmd();
	if (ct_cmd == NULL) {
		blobmsg_add_u32(&b, "errcode", 2);
		blobmsg_add_string(&b, "message", "init_ct_cmd(): Out of memory.");
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	// perform setup
	int type = CT_TABLE_CONNTRACK;
	if (tb[LIST_TABLE]) {
		char *tablestr = blobmsg_get_string(tb[LIST_TABLE]);
		type	       = get_table_type(tablestr);
	}

	unsigned int command = 0;
	int cmd;
	int protonum = 0, family = AF_UNSPEC;
	unsigned int options = 0;

	if (type == CT_TABLE_DYING || type == CT_TABLE_UNCONFIRMED || type == CT_TABLE_CONNTRACK) {
		command |= CT_LIST;
		cmd = CT_LIST_BIT;
	} else if (type == CT_TABLE_EXPECT) {
		command |= EXP_LIST;
		cmd    = EXP_LIST_BIT;
		family = AF_INET;
	} else {
		blobmsg_add_u32(&b, "errcode", 4);
		blobmsg_add_string(&b, "message", "get_table_type(): Invalid table name.");
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	if (tb[LIST_FAMILY]) {
		options |= CT_OPT_FAMILY;
		char *familystr = blobmsg_get_string(tb[LIST_FAMILY]);
		family		= get_family(familystr);
	}

	if (family < 0) {
		blobmsg_add_u32(&b, "errcode", 3);
		blobmsg_add_string(&b, "message", "get_family(): Unsupported protocol.");
		ubus_send_reply(ctx, req, b.head);
		blob_buf_free(&b);
		free_sock(sock);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	apply_ct_cmd_settings(ct_cmd, command, cmd, options, family, type, protonum, 0, 0);

	// execute the command
	void *cookie = blobmsg_open_array(&b, "entries");
	do_list_command(ct_cmd, sock, &b);
	blobmsg_close_array(&b, cookie);

	ubus_send_reply(ctx, req, b.head);
	blob_buf_free(&b);

	// close socket
	free_sock(sock);
	return 0;
}

/*
 * This structure is used to define the methods of our ubus object
 */

static const struct ubus_method conntrack_methods[] = { UBUS_METHOD("list_table", list_tables_command,
								    list_table_policy) };

/*
 * This structure is used to define the type of our object with methods.
 * */

static struct ubus_object_type conntrack_object_type = UBUS_OBJECT_TYPE("conntrack", conntrack_methods);

/*
 * This structure is used to register our program as an ubus object
 * with our methods and other neccessary data. 
 * */

static struct ubus_object conntrack_object = {
	.name	   = "conntrack",
	.type	   = &conntrack_object_type,
	.methods   = conntrack_methods,
	.n_methods = ARRAY_SIZE(conntrack_methods),
};

int initialise_ubus(struct ubus_context **ctx)
{
	write_log(LOG_INFO, "Initialising uloop...");
	int status = uloop_init();
	if (status != 0) {
		write_log(LOG_CRIT, "Failed to initialize uloop, error code %d", status);
		closelog();
		return status;
	}

	write_log(LOG_INFO, "Connecting to ubus...");
	*ctx = ubus_connect(NULL);
	if (!(*ctx)) {
		write_log(LOG_CRIT, "Failed to connect to ubus.");
		uloop_done();
		closelog();
		return -1;
	}

	ubus_add_uloop(*ctx);
	status = ubus_add_object(*ctx, &conntrack_object);

	if (status != 0) {
		write_log(LOG_CRIT, "Failed to initialize add esp object: %s", ubus_strerror(status));
		write_log(LOG_CRIT, "argument: %x %x", *ctx, &conntrack_object);
		ubus_free(*ctx);
		uloop_done();
		closelog();
		return -2;
	}
	return 0;
}

void run_ubus()
{
	uloop_run();
}

void cleanup_ubus(struct ubus_context *ctx)
{
	ubus_free(ctx);
	uloop_done();
}

void stop_ubus()
{
	uloop_end();
}
