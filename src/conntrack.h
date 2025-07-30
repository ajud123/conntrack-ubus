#ifndef CT_UBUS_CT
#define CT_UBUS_CT

#include "conntrack_common.h"
#include <stddef.h>
#include <libubox/blob.h>

int alloc_tmpl_objects(struct ct_cmd *cmd);
struct nfct_mnl_socket *init_sock(unsigned int events);
struct ct_cmd *init_ct_cmd();
void free_ct_objs(struct nfct_mnl_socket *sock, struct ct_cmd *cmd);

int get_table_type(char *table);
int get_family(char *family);
int set_family(int *family, int new);

int bit2cmd(int command);

void apply_ct_cmd_settings(struct ct_cmd *ct_cmd, unsigned int command, unsigned int cmd,
			   unsigned int options, int family, unsigned int type, int protonum,
			   unsigned int event_mask, size_t socketbuffersize);

int verify_protocol_args(struct ct_cmd *cmd, const struct proto_ent *ent, struct blob_attr *tb[], int command,
			 int arr_idx);

int parse_parameter_mask(const char *arg, unsigned int *status, unsigned int *mask);

const struct proto_ent *set_protocol(struct ct_cmd *cmd, char *proto);

int parse_address(const int opt, const char *address, struct nf_conntrack *ct, struct nf_conntrack *ctmask,
		  union ct_address *ad, int *family, unsigned int *options);

int do_command(struct ct_cmd *cmd, struct nfct_mnl_socket *sock, struct blob_buf *buf);
#endif