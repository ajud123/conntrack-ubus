#include "ubus_cmd_common.h"
#include "../conntrack.h"
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>

int handle_addr(struct blob_attr *tb[], struct blob_buf *b, struct ubus_context *ctx,
		struct ubus_request_data *req, struct nfct_mnl_socket *sock, struct nf_conntrack *ct,
		struct nf_conntrack *mask, union ct_address *ad, int *family, unsigned int *options,
		int tb_idx, char opt)
{
	char *str  = blobmsg_get_string(tb[tb_idx]);
	int status = parse_address(opt, str, ct, mask, ad, family, options);
	if (status != 1) {
		int err = (status * -1) + 7;
		blobmsg_add_u32(b, "errcode", err);
		blobmsg_add_string(b, "message", errors[err]);
		ubus_send_reply(ctx, req, b->head);
		blob_buf_free(b);
		free_sock(sock);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
	return 0;
}