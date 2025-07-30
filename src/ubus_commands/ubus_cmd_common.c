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

int decode_tb(struct blob_attr *tb[], unsigned int *options, int *family, int *protonum, int cmd,
	      struct blob_buf *b, struct ubus_context *ctx, struct ubus_request_data *req,
	      struct nfct_mnl_socket *sock, struct ct_cmd *ct_cmd, union ct_address *ad)
{
	if (tb[FAMILY]) {
		*options |= CT_OPT_FAMILY;
		char *familystr = blobmsg_get_string(tb[FAMILY]);
		int _family	= get_family(familystr);
		set_family(family, _family);
	}

	if (*family < 0) {
		blobmsg_add_u32(b, "errcode", 4);
		blobmsg_add_string(b, "message", errors[4]);
		ubus_send_reply(ctx, req, b->head);
		blob_buf_free(b);
		free_sock(sock);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	if (tb[PROTO]) {
		*options |= CT_OPT_PROTO;
		char *protostr		    = blobmsg_get_string(tb[PROTO]);
		const struct proto_ent *ent = set_protocol(ct_cmd, protostr);
		if (ent) {
			char *args = verify_protocol_args(ct_cmd, ent, tb, cmd, ARGS);
			if (args) {
				blobmsg_add_u32(b, "errcode", 12);
				blobmsg_add_string(b, "message", args);
				ubus_send_reply(ctx, req, b->head);
				blob_buf_free(b);
				free_sock(sock);
				return UBUS_STATUS_INVALID_ARGUMENT;
			}
			*protonum = ent->protonum;
		} else {
			*protonum = -1;
		}
	}

	if (*protonum < 0) {
		*protonum = 0;
		blobmsg_add_u32(b, "errcode", 5);
		blobmsg_add_string(b, "message", errors[5]);
		ubus_send_reply(ctx, req, b->head);
		blob_buf_free(b);
		free_sock(sock);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
	for (int i = SRC; i <= RDST; i++) {
		if (!tb[i])
			continue;
		int status = handle_addr(tb, b, ctx, req, sock, ct_cmd->tmpl.ct, ct_cmd->tmpl.mask, ad,
					 family, options, i, i);
		if (status != 0)
			return UBUS_STATUS_INVALID_ARGUMENT;
	}
	for (int i = MASK_SRC; i <= MASK_DEST; i++) {
		if (!tb[i])
			continue;
		int status = handle_addr(tb, b, ctx, req, sock, ct_cmd->tmpl.mask, NULL, ad, family, options,
					 i, i);
		if (status != 0) {
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
	}

	if (tb[TIMEOUT]) {
		uint32_t timeout = blobmsg_get_u32(tb[TIMEOUT]);
		*options |= CT_OPT_TIMEOUT;
		nfct_set_attr_u32(ct_cmd->tmpl.ct, ATTR_TIMEOUT, timeout);
		nfexp_set_attr_u32(ct_cmd->tmpl.exp, ATTR_EXP_TIMEOUT, timeout);
	}

	if (tb[ZERO]) {
		bool zero = blobmsg_get_bool(tb[ZERO]);
		if (zero)
			*options |= CT_OPT_ZERO;
	}
	for (int i = ZONE; i <= REPLYZONE; i++) {
		if (tb[i]) {
			uint32_t zone = blobmsg_get_u32(tb[i]);
			if (zone > UINT16_MAX) {
				blobmsg_add_u32(b, "errcode", 14);
				char *errmsg = calloc(256, sizeof(char));
				snprintf(errmsg, 256, "%s Zone outside of accepted range: 0-65535",
					 errors[14]);
				blobmsg_add_string(b, "message", errmsg);
				ubus_send_reply(ctx, req, b->head);
				blob_buf_free(b);
				free_sock(sock);
				free(errmsg);
				return UBUS_STATUS_INVALID_ARGUMENT;
			}
			*options |= opt2type[i];
			nfct_set_attr_u16(ct_cmd->tmpl.ct, opt2attr[i], zone);
		}
	}
	if (tb[STATUS]) {
		unsigned int status = 0;
		char *arg	    = blobmsg_get_string(tb[STATUS]);
		*options |= CT_OPT_STATUS;
		char *errmsg = parse_parameter_mask(arg, &status, &ct_cmd->tmpl.filter_status_kernel.mask);
		if (errmsg != NULL) {
			blobmsg_add_u32(b, "errcode", 14);
			blobmsg_add_string(b, "message", errmsg);
			ubus_send_reply(ctx, req, b->head);
			blob_buf_free(b);
			free_sock(sock);
			free(errmsg);
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
		nfct_set_attr_u32(ct_cmd->tmpl.ct, ATTR_STATUS, status);

		if (ct_cmd->tmpl.filter_status_kernel.mask == 0)
			ct_cmd->tmpl.filter_status_kernel.mask = status;

		ct_cmd->tmpl.filter_status_kernel.val = status;
		ct_cmd->tmpl.filter_status_kernel_set = true;
	}
	return 0;
}

char *check_opts(int cmd, int opts)
{
	for (int i = 0; i < NUMBER_OF_OPT; i++) {
		if (!(opts & (1 << i))) {
			if (commands_v_options[cmd][i] == 1) {
				char *errmsg = calloc(256, sizeof(char));
				strcpy(errmsg, "Missing argument: ");
				int idx = optidx2param[i];
				strcat(errmsg, filter_policy[idx].name);
				return errmsg;
			}
		} else {
			if (commands_v_options[cmd][i] == 0) {
				char *errmsg = calloc(256, sizeof(char));
				strcpy(errmsg, "Illegal argument: ");
				int idx = optidx2param[i];
				strcat(errmsg, filter_policy[idx].name);
				return errmsg;
			}
		}
	}
	return NULL;
}
