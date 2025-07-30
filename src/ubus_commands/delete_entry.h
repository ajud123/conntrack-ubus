#ifndef CT_UBUS_DELETE_ENTRY_CMD
#define CT_UBUS_DELETE_ENTRY_CMD

#include <libubus.h>

int delete_entry_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
			const char *method, struct blob_attr *msg);

#endif