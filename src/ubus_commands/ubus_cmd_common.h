#ifndef CT_UBUS_CMD_COMMON
#define CT_UBUS_CMD_COMMON
#include <libubus.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include "../conntrack_common.h"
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
	       struct ubus_request_data *req, struct nfct_mnl_socket *sock, struct nf_conntrack *ct, struct nf_conntrack *mask,
	       union ct_address *ad, int *family, unsigned int *options, int tb_idx, char opt);


// static char commands_v_options[NUMBER_OF_CMD][NUMBER_OF_OPT] =
//s: src ip
//d: dst ip
//r: reply src ip
//q: reply dst ip
//p: protocol
//t: timeout
//u: status
//z: zero? unused.
//e: event mask. unused
//[: tuple src
//]: tuple dst
//{: mask src
//}: mask dst
//a: nat range
//m: mark
//i: id? unused
//f: family
//n: src nat
//g: dst nat
//o: output tpe
//c: secmark
//b: buffer size
//j: any nat
//w: zone
//l: label. unused
//M: labelmap
//<: add label
//>: remove label
//(: orig zone
//): reply zone

// {
// 			/* s d r q p t u z e [ ] { } a m i f n g o c b j w l < > ( ) M */
// 	[CT_LIST_BIT]	= {2,2,2,2,2,0,2,2,0,0,0,2,2,0,2,0,2,2,2,2,2,0,2,2,2,0,0,2,2,2},
// 	[CT_DELETE_BIT]	= {2,2,2,2,2,2,2,0,0,0,0,2,2,0,2,2,2,2,2,2,0,0,0,2,2,0,0,2,2,2},
// 	[CT_FLUSH_BIT]	= {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0},
// 	[EXP_LIST_BIT]	= {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,0,2,0,0,0,0,0,0,0,0,0,0},
// 	[EXP_DELETE_BIT]= {1,1,2,2,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
// 	[EXP_FLUSH_BIT]	= {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
// 	[CT_COUNT_BIT]	= {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
// 	[EXP_COUNT_BIT]	= {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
// };

#endif