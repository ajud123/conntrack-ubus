#ifndef CT_UBUS_COUNTER_CMD
#define CT_UBUS_COUNTER_CMD

#include <libubus.h>

/*
 * Policy for showing a table entry count
 */
enum { C_TABLE, __MAX__C_SETTINGS };

static const struct blobmsg_policy counter_policy[] = {
	[C_TABLE]	 = { .name = "table", .type = BLOBMSG_TYPE_STRING },
};

int show_counter_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
			const char *method, struct blob_attr *msg);

#endif