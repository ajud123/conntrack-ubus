#include "protocol.h"
#include "../conntrack_common.h"
#include <libubus.h>
#include <string.h>

static char *verify_option(const int opt_count, const char *opt_flags[], struct nf_conntrack *ct,
		  struct nf_conntrack *mask, struct nf_conntrack *exptuple, char *field, char *value, struct proto_data *data, int *opts)
{
	char *argstate = NULL;
	for (int i = 0; i < opt_count; i++) {
		if (strcmp(field, opt_flags[i]) == 0) {
			argstate = data->parse_option(i, value, ct, exptuple, mask);
			if (argstate != NULL) {
				break;
			}
                        opts[i] = 1;
		}
	}
	return argstate;
}

char *verify(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, struct nf_conntrack *mask,
	   struct nf_conntrack *exptuple, const int opt_count, const char *opt_flags[],
	   char **command_options[], struct proto_data *data)
{
	struct blob_attr *cur;
	int rem;
	(void)cmd;

	int current[opt_count];
	memset(current, 0, sizeof(int) * opt_count);
        char *state = NULL;

	blobmsg_for_each_attr (cur, tb[arr_idx], rem) {
		if (blobmsg_type(cur) == BLOBMSG_TYPE_STRING) {
			char *str = blobmsg_get_string(cur);
			char *pos = strstr(str, " ");
			if (pos != NULL) {
				char *name = malloc((pos - str) * sizeof(char));
				strncpy(name, str, (pos - str));
                                state = verify_option(opt_count, opt_flags, ct, mask, exptuple, name, pos+1, data, current);
                                free(name);
                                if(state != NULL)
                                        return state;
			}
		}
	}
        
        // Ensure option rules
        for(int i = 0; i < opt_count; i++){
                if(*command_options[cmd][i] == 1 && current[i] == 0){
                        state = "Not enough arguments supplied";
                        return state;
                }
                else if (*command_options[cmd][i] == 0 && current[i] != 0){
                        state = "Too many arguments supplied";
                        return state;
                }
        }
        data->finalize(ct);
	return state;
}
