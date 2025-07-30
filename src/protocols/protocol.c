#include "protocol.h"
#include "../conntrack_common.h"
#include <libubus.h>
#include <string.h>
#include "../errors.h"

static int verify_option(const int opt_count, const char *opt_flags[], struct nf_conntrack *ct,
		  struct nf_conntrack *mask, struct nf_conntrack *exptuple, char *field, char *value, struct proto_data *data, int *opts)
{
	int argstate = 0;
	for (int i = 0; i < opt_count; i++) {
		if (strcmp(field, opt_flags[i]) == 0) {
			argstate = data->parse_option(i, value, ct, exptuple, mask);
			if (argstate != 0) {
				break;
			}
                        opts[i] = 1;
		}
	}
	return argstate;
}

// Returns 0 on success, a negative number on failure
int verify(struct blob_attr *tb[], int arr_idx, struct nf_conntrack *ct, struct nf_conntrack *mask,
	   struct nf_conntrack *exptuple, const int opt_count, const char *opt_flags[],
	   char *command_options, struct proto_data *data)
{
	struct blob_attr *cur;
	int rem;

	int current[opt_count];
	memset(current, 0, sizeof(int) * opt_count);
        int state = 0;

	blobmsg_for_each_attr (cur, tb[arr_idx], rem) {
		if (blobmsg_type(cur) == BLOBMSG_TYPE_STRING) {
			char *str = blobmsg_get_string(cur);
			char *pos = strstr(str, " ");
			if (pos != NULL) {
				char *name = malloc((pos - str) * sizeof(char));
				strncpy(name, str, (pos - str));
                                state = verify_option(opt_count, opt_flags, ct, mask, exptuple, name, pos+1, data, current);
                                free(name);
                                if(state != 0)
                                        return state;
			}
		}
	}
        
        // Ensure option rules
        // The following code doesnt like cooperating.
        for(int i = 0; i < opt_count; i++){
                if(command_options[i] == 1 && current[i] == 0){
                        char *err = calloc(256, sizeof(char));
                        snprintf(err, 256, "Missing protocol argument: %s", opt_flags[i]);
                        set_errmsg(err);
                        free(err);
                        return -1;
                }
                else if (command_options[i] == 0 && current[i] != 0){
                        char *err = calloc(256, sizeof(char));
                        snprintf(err, 256, "Invalid argument: %s", opt_flags[i]);
                        set_errmsg(err);
                        free(err);
                        return -1;
                }
        }
        data->finalize(ct);
	return state;
}
