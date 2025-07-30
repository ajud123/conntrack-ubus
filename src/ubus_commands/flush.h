#ifndef CT_UBUS_FLUSH_CMD
#define CT_UBUS_FLUSH_CMD

#include <libubus.h>

/*
 * Policy for flushing a table
 */
enum { FL_TABLE, FL_FAMILY, __MAX__FLUSH_SETTINGS };

static const struct blobmsg_policy flush_policy[] = {
	[FL_TABLE]	 = { .name = "table", .type = BLOBMSG_TYPE_STRING },
	[FL_FAMILY] = { .name = "family", .type = BLOBMSG_TYPE_STRING },
};

int flush_command(struct ubus_context *ctx, struct ubus_object *obj, struct ubus_request_data *req,
		  const char *method, struct blob_attr *msg);

#endif