#ifndef CT_UBUS_CMD_COMMON
#define CT_UBUS_CMD_COMMON
#include <libubus.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include "filter_policy.h"
#include "../conntrack_common.h"

// see:
// conntrack_common.h:265

static const int optidx2param[NUMBER_OF_OPT] = {
        //start
        [0] = SRC,
        [1] = DST,
        [2] = RSRC,
        [3] = RDST,
        [4] = PROTO,
        [5] = TIMEOUT,
        [6] = STATUS,
        [7] = ZERO, // doesn't do anything, not in conntrack cli, not in this either
        [8] = 0, // event mask (not supported)
        [9] = 0, // tuple src (not supported)
        [10] = 0,// tuple dst (not supported)
        [11] = MASK_SRC,
        [12] = MASK_DEST,
        [13] = 0, // nat range (not supported)
        [14] = 0, // mark
        [15] = 0, // id
        [16] = FAMILY,
        [17] = 0, // src nat
        [18] = 0, // dst nat
        [19] = 0, // output type
        [20] = 0, // secmark
        [21] = 0, // buffer size (not supported)
        [22] = 0, // any nat
        [23] = ZONE,
        [24] = 0, // label
        [25] = 0, // add label (not supported)
        [26] = 0, // remove label (not supported)
        [27] = ORIGZONE,
        [28] = REPLYZONE,
        [29] = 0, // label map
};

int handle_addr(struct blob_attr *tb[], struct blob_buf *b, struct ubus_context *ctx,
		struct ubus_request_data *req, struct nfct_mnl_socket *sock, struct nf_conntrack *ct,
		struct nf_conntrack *mask, union ct_address *ad, int *family, unsigned int *options,
		int tb_idx, char opt);

int decode_tb(struct blob_attr *tb[], unsigned int *options, int *family, int *protonum, int cmd, struct blob_buf *b,
		struct ubus_context *ctx, struct ubus_request_data *req, struct nfct_mnl_socket *sock,
		struct ct_cmd *ct_cmd, union ct_address *ad);

char *check_opts(int cmd, int opts);

#endif