#ifndef CT_UBUS_CT
#define CT_UBUS_CT

#include "conntrack_common.h"
#include <stddef.h>
#include <libubox/blob.h>

/*
 * Allocates memory for the template objects stored in the `cmd` argument.
 * Returns 0 if it failed to allocate memory for the objects or `cmd` argument
 * is null
 */
int alloc_tmpl_objects(struct ct_cmd *cmd);

/*
 * Performs the necessary operations for the given socket to be usable
 * by any following operations.
 */
struct nfct_mnl_socket *init_sock(unsigned int events);

/*
 * Allocates and returns a pointer to an `ct_cmd` object.
 */
struct ct_cmd *init_ct_cmd();

/*
 * Used for freeing `nfct_mnl_socket` and `ct_cmd` objects at the end of operation
 * Automatically clears the template objects in the `cmd` argument as well.
 */
void free_ct_objs(struct nfct_mnl_socket *sock, struct ct_cmd *cmd);

/*
 * Gets the conntrack table type integer value from a given string.
 */
int get_table_type(char *table);

/*
 * Gets the layer 3 protocol (i.e IPv4, IPv6).
 */
int get_family(char *family);

/*
 * Checks and sets layer 3 protocol to a new one, if possible. If the new and old
 * protocols are different, returns 0. On success, returns 1.
 */
int set_family(int *family, int new);

/*
 * Converts the given command integer to which bit corresponds to it.
 */
int bit2cmd(int command);

/*
 * Applies all the given properties to the `ct_cmd` object.
 */
void apply_ct_cmd_settings(struct ct_cmd *ct_cmd, unsigned int command, unsigned int cmd,
			   unsigned int options, int family, unsigned int type, int protonum,
			   unsigned int event_mask, size_t socketbuffersize);

/*
 * Ensures that there are no missing or illegal protocol arguments. 
 * On success, returns 0. On failure returns a positive return code which
 * corresponds to an existing return code. Negative return codes mean the
 * error message must be retrieved by `get_errmsg();`
 */
int verify_protocol_args(struct ct_cmd *cmd, const struct proto_ent *ent, struct blob_attr *tb[], int command,
			 int arr_idx);
/*
 * Parses the provided state mask into an integer. On success, returns 0.
 * Otherwise, returns a negative number, meaning the error message must be
 * retrieved by `get_errmsg();`
 */
int parse_parameter_mask(const char *arg, unsigned int *status, unsigned int *mask);

/*
 * Returns the corresponding protocol entry pointer, otherwise NULL
 */
const struct proto_ent *set_protocol(struct ct_cmd *cmd, char *proto);

/*
 * Loads an IP address into the provided conntrack objects. Returns 1 on success,
 * otherwise a corresponding return code.
 */
int parse_address(const int opt, const char *address, struct nf_conntrack *ct, struct nf_conntrack *ctmask,
		  union ct_address *ad, int *family, unsigned int *options);

/*
 * Executes a given conntrack command. On success, returns 0, otherwise a 
 * corresponding return code. If the return code is negative, the error message
 * can be retrieved by calling `get_errmsg();`                 
 */
int do_command(struct ct_cmd *cmd, struct nfct_mnl_socket *sock, struct blob_buf *buf);
#endif