#ifndef CT_UBUS_LIST_TABLE_CMD
#define CT_UBUS_LIST_TABLE_CMD

#include <libubus.h>

/*
 * This should perform a query for the user provided table, or the `conntrack` table if unspecified.
 * It accepts the `args` parameter, which is used for all other arguments that are protocol specific
 */
int list_tables_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
			const char *method, struct blob_attr *msg);

#endif