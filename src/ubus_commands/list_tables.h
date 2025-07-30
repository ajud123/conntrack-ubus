#ifndef CT_UBUS_LIST_TABLE_CMD
#define CT_UBUS_LIST_TABLE_CMD

#include <libubus.h>

int list_tables_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
			const char *method, struct blob_attr *msg);

#endif