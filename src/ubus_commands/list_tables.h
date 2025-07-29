#ifndef CT_UBUS_LIST_TABLE_CMD
#define CT_UBUS_LIST_TABLE_CMD

#include <libubus.h>

// /*
//  * Policy for list_table method
//  */
// enum { LIST_TABLE, LIST_FAMILY, LIST_PROTO, LIST_ARGS, __MAX__LIST_TABLE };

// static const struct blobmsg_policy list_table_policy[] = {
// 	[LIST_TABLE]  = { .name = "table", .type = BLOBMSG_TYPE_STRING },
// 	[LIST_FAMILY] = { .name = "family", .type = BLOBMSG_TYPE_STRING },
// 	[LIST_PROTO]  = { .name = "proto", .type = BLOBMSG_TYPE_STRING },
// 	[LIST_ARGS]   = { .name = "args", .type = BLOBMSG_TYPE_ARRAY }
// };

/*
 * This should perform a query for the user provided table, or the `conntrack` table if unspecified
 * it should *not* perform any filtering or take in any extra options, because it performs
 * additional filtering, which can be simply done with the data we already receive. Much more simpler
 * It accepts the `args` parameter, which is used for all other arguments that are protocol specific
 */
int list_tables_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
			const char *method, struct blob_attr *msg);

#endif