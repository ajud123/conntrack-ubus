#ifndef CT_UBUS_MODIFY_TABLE_ENTRY_CMD
#define CT_UBUS_MODIFY_TABLE_ENTRY_CMD

#include <libubus.h>

/*
 * Policy for list_table method
 */
enum {
	MODIFY_TABLE,
	MODIFY_FAMILY,
	MODIFY_PROTO,
	MODIFY_SOURCE_IP,
	MODIFY_DEST_IP,
	MODIFY_REPLY_SOURCE_IP,
	MODIFY_REPLY_DEST_IP,
	MODIFY_ARGS,
	__MAX__MODIFY_TABLE
};

static const struct blobmsg_policy modify_table_policy[] = {
	[MODIFY_TABLE]		 = { .name = "table", .type = BLOBMSG_TYPE_STRING },
	[MODIFY_FAMILY]		 = { .name = "family", .type = BLOBMSG_TYPE_STRING },
	[MODIFY_PROTO]		 = { .name = "proto", .type = BLOBMSG_TYPE_STRING },
	[MODIFY_SOURCE_IP]	 = { .name = "src_ip", .type = BLOBMSG_TYPE_STRING },
	[MODIFY_DEST_IP]	 = { .name = "dest_ip", .type = BLOBMSG_TYPE_STRING },
	[MODIFY_REPLY_SOURCE_IP] = { .name = "reply_src_ip", .type = BLOBMSG_TYPE_STRING },
	[MODIFY_REPLY_DEST_IP]	 = { .name = "reply_dest_ip", .type = BLOBMSG_TYPE_STRING },
	[MODIFY_ARGS]		 = { .name = "args", .type = BLOBMSG_TYPE_ARRAY }
};

/*
 * This should perform a modification for the user provided entry, or the `conntrack` table if unspecified.
 * It accepts the `args` parameter, which is used for all other arguments that are protocol specific
 */
int modify_table_entry_command(struct ubus_context *ctx, struct ubus_object *obj,
			       struct ubus_request_data *req, const char *method, struct blob_attr *msg);

#endif