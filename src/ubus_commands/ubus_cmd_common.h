#ifndef CT_UBUS_CMD_COMMON
#define CT_UBUS_CMD_COMMON
#include <libubus.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include "../conntrack_common.h"
/*
 * Policy for filtering
 */
enum {
	TABLE,
	SRC,
	DST,
	RSRC,
	RDST,
	PROTO,
	FAMILY,
	TIMEOUT,
	STATUS,
	ZONE,
	ORIGZONE,
	REPLYZONE,
	MASK_SRC,
	MASK_DEST,
	ARGS,
	__MAX__SETTINGS
};

static const struct blobmsg_policy filter_policy[] = {
	[TABLE]	    = { .name = "table", .type = BLOBMSG_TYPE_STRING },
	[SRC]	    = { .name = "src", .type = BLOBMSG_TYPE_STRING },
	[DST]	    = { .name = "dst", .type = BLOBMSG_TYPE_STRING },
	[RSRC]	    = { .name = "reply_src", .type = BLOBMSG_TYPE_STRING },
	[RDST]	    = { .name = "reply_dst", .type = BLOBMSG_TYPE_STRING },
	[PROTO]	    = { .name = "protocol", .type = BLOBMSG_TYPE_STRING },
	[FAMILY]    = { .name = "family", .type = BLOBMSG_TYPE_STRING },
	[TIMEOUT]   = { .name = "timeout", .type = BLOBMSG_TYPE_INT32 },
	[STATUS]    = { .name = "status", .type = BLOBMSG_TYPE_STRING },
	[ZONE]	    = { .name = "zone", .type = BLOBMSG_TYPE_STRING },
	[ORIGZONE]  = { .name = "orig_zone", .type = BLOBMSG_TYPE_STRING },
	[REPLYZONE] = { .name = "reply_zone", .type = BLOBMSG_TYPE_STRING },
	[MASK_SRC]  = { .name = "mask_src", .type = BLOBMSG_TYPE_STRING },
	[MASK_DEST] = { .name = "mask_dst", .type = BLOBMSG_TYPE_STRING },
	[ARGS]	    = { .name = "args", .type = BLOBMSG_TYPE_ARRAY },
};

int handle_addr(struct blob_attr *tb[], struct blob_buf *b, struct ubus_context *ctx,
	       struct ubus_request_data *req, struct nfct_mnl_socket *sock, struct ct_cmd *ct_cmd,
	       union ct_address *ad, int *family, unsigned int *options, int tb_idx, char opt);

#endif