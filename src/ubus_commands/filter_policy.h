#ifndef CT_UBUS_FILTER_POLICY
#define CT_UBUS_FILTER_POLICY

#include <libubus.h>

/*
 * Policy for filtering
 */
enum {
	TABLE, //done
	SRC, //done
	DST, //done
	RSRC, //done
	RDST, //done
	PROTO, //done
	FAMILY, //done
	TIMEOUT, //done
	ZERO, //done
	ZONE, //done
	ORIGZONE, //done
	REPLYZONE, //done
	STATUS, //done
	MASK_SRC, //done
	MASK_DEST, //done
	ARGS, //done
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
	[ZERO]	    = { .name = "zero", .type = BLOBMSG_TYPE_BOOL },
	[ZONE]	    = { .name = "zone", .type = BLOBMSG_TYPE_INT32 },
	[ORIGZONE]  = { .name = "orig_zone", .type = BLOBMSG_TYPE_INT32 },
	[REPLYZONE] = { .name = "reply_zone", .type = BLOBMSG_TYPE_INT32 },
	[STATUS]    = { .name = "status", .type = BLOBMSG_TYPE_STRING },
	[MASK_SRC]  = { .name = "mask_src", .type = BLOBMSG_TYPE_STRING },
	[MASK_DEST] = { .name = "mask_dst", .type = BLOBMSG_TYPE_STRING },
	[ARGS]	    = { .name = "args", .type = BLOBMSG_TYPE_ARRAY },
};

#endif