#include "ubus_cmd_common.h"
#include "../conntrack.h"
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include "../errors.h"
#include "../log.h"

int handle_addr(struct blob_attr *tb[], struct blob_buf *b, struct ubus_context *ctx,
		struct ubus_request_data *req, struct nf_conntrack *ct,
		struct nf_conntrack *mask, union ct_address *ad, int *family, unsigned int *options,
		int tb_idx, char opt)
{
	char *str  = blobmsg_get_string(tb[tb_idx]);
	int status = parse_address(opt, str, ct, mask, ad, family, options);
	if (status != 1) {
		blobmsg_add_u32(b, "errcode", status);
                const char *errmsg = get_err(status);
		blobmsg_add_string(b, "message", errmsg);
                write_log(LOG_ERR, "%s", errmsg);
		ubus_send_reply(ctx, req, b->head);
		blob_buf_free(b);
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
                const char *errmsg = get_err(4);
		blobmsg_add_string(b, "message", errmsg);
                write_log(LOG_ERR, "%s", errmsg);
		ubus_send_reply(ctx, req, b->head);
		blob_buf_free(b);
		free_ct_objs(sock, ct_cmd);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	if (tb[PROTO]) {
		*options |= CT_OPT_PROTO;
		char *protostr		    = blobmsg_get_string(tb[PROTO]);
		const struct proto_ent *ent = set_protocol(ct_cmd, protostr);
		if (ent) {
			int rc = verify_protocol_args(ct_cmd, ent, tb, cmd, ARGS);
			if (rc) {
				blobmsg_add_u32(b, "errcode", 12);
                                char *errmsg = get_errmsg();
				blobmsg_add_string(b, "message", errmsg);
                                write_log(LOG_ERR, "%s", errmsg);
				ubus_send_reply(ctx, req, b->head);
				blob_buf_free(b);
				free_ct_objs(sock, ct_cmd);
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
                const char *errmsg = get_err(5);
		blobmsg_add_string(b, "message", errmsg);
                write_log(LOG_ERR, "%s", errmsg);
		ubus_send_reply(ctx, req, b->head);
		blob_buf_free(b);
		free_ct_objs(sock, ct_cmd);
		return UBUS_STATUS_INVALID_ARGUMENT;
	}
	for (int i = SRC; i <= RDST; i++) {
		if (!tb[i])
			continue;
		int status = handle_addr(tb, b, ctx, req, ct_cmd->tmpl.ct, ct_cmd->tmpl.mask, ad,
					 family, options, i, i);
		if (status != 0) {
			free_ct_objs(sock, ct_cmd);
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
	}
	for (int i = MASK_SRC; i <= MASK_DEST; i++) {
		if (!tb[i])
			continue;
		int status = handle_addr(tb, b, ctx, req, ct_cmd->tmpl.mask, NULL, ad, family, options,
					 i, i);
		if (status != 0) {
			free_ct_objs(sock, ct_cmd);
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
				char *err = calloc(256, sizeof(char));
				snprintf(err, 256, "%s Zone outside of accepted range: 0-65535", get_err(14));
				blobmsg_add_string(b, "message", err);
                                write_log(LOG_ERR, "%s", err);
				ubus_send_reply(ctx, req, b->head);
				blob_buf_free(b);
				free_ct_objs(sock, ct_cmd);
				free(err);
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
		int rc = parse_parameter_mask(arg, &status, &ct_cmd->tmpl.filter_status_kernel.mask);
		if (rc < 0) {
			blobmsg_add_u32(b, "errcode", 14);
                        char *errmsg = get_errmsg();
			blobmsg_add_string(b, "message", errmsg);
                        write_log(LOG_ERR, "%s", errmsg);
			ubus_send_reply(ctx, req, b->head);
			blob_buf_free(b);
			free_ct_objs(sock, ct_cmd);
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

int check_opts(int cmd, int opts)
{
	for (int i = 0; i < NUMBER_OF_OPT; i++) {
		if (!(opts & (1 << i))) {
			if (commands_v_options[cmd][i] == 1) {
				char *err = calloc(256, sizeof(char));
				int idx	  = optidx2param[i];
				snprintf(err, 256, "Missing argument: %s", filter_policy[idx].name);
				set_errmsg(err);
				return -1;
			}
		} else {
			if (commands_v_options[cmd][i] == 0) {
				char *err = calloc(256, sizeof(char));
				int idx	  = optidx2param[i];
				snprintf(err, 256, "Illegal argument: %s", filter_policy[idx].name);
				set_errmsg(err);
				return -1;
			}
		}
	}
	return 0;
}
