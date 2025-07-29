#ifndef CT_UBUS_CT
#define CT_UBUS_CT

#include "conntrack_common.h"
#include <stddef.h>
#include <libubox/blob.h>

static char *errors[] __attribute__((used)) = {
	[0]  = "Success.",
	[1]  = "Could not init nfct socket.",
	[2]  = "Out of memory.",
	[3]  = "Invalid table name.",
	[4]  = "Unsupported layer 3 protocol.",
	[5]  = "Unsupported layer 4 protocol.",
	[6]  = "Can only update entries in the 'conntrack' table.",
	[7]  = "Invalid modification mode.",
	[8]  = "Can't determine address family.",
	[9]  = "Address family mismatch.",
	[10] = "CIDR notation not allowed.",
	[11] = "Invalid netmask.",
	[12] = "Incorrect protocol args.",
};

int alloc_tmpl_objects(struct ct_cmd *cmd);
struct nfct_mnl_socket *init_sock(unsigned int events);
struct ct_cmd *init_ct_cmd();
void free_sock(struct nfct_mnl_socket *sock);

int get_table_type(char *table);
int get_family(char *family);
int set_family(int *family, int new);

void apply_ct_cmd_settings(struct ct_cmd *ct_cmd, unsigned int command, unsigned int cmd,
			   unsigned int options, int family, unsigned int type, int protonum,
			   unsigned int event_mask, size_t socketbuffersize);

char *verify_protocol_args(struct ct_cmd *cmd, const struct proto_ent *ent, struct blob_attr *tb[], int command,
			 int arr_idx);

const struct proto_ent *set_protocol(struct ct_cmd *cmd, char *proto);

/*
 * @param opt Used for identifying whether CIDR is allowed or not. Must be correctly set to one of the characters
 * as seen in `conntrack_common.h` `opt2maskopt` array
 * @returns
 * 1 if successful.
 * 
 * -1 if can't determine address family.
 * 
 * -2 if the address family does not match previous statements.
 * 
 * -3 if CIDR notation is unavailable for given option
 * 
 * -4 if netmask is invalid
 */
int parse_address(const int opt, const char *address, struct ct_cmd *cmd, union ct_address *ad, int *family,
		  unsigned int *options);

// commands
int do_list_command(struct ct_cmd *cmd, struct nfct_mnl_socket *sock, struct blob_buf *buf);
#endif