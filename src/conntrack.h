#ifndef CT_UBUS_CT
#define CT_UBUS_CT

#include "conntrack_common.h"
#include <stddef.h>
#include <libubox/blob.h>

struct nfct_mnl_socket *init_sock(unsigned int events);
struct ct_cmd *init_ct_cmd();
void free_sock(struct nfct_mnl_socket *sock);

int get_table_type(char *table);
int get_family(char *family);

void apply_ct_cmd_settings(struct ct_cmd *ct_cmd, unsigned int command, unsigned int cmd,
			   unsigned int options, int family, unsigned int type, int protonum,
			   unsigned int event_mask, size_t socketbuffersize);

// commands

int do_list_command(struct ct_cmd *cmd, struct nfct_mnl_socket *sock, struct blob_buf *buf);

#endif