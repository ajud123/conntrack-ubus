#include "dccp.h"
#include <libubus.h>
#include <stdio.h>
#include <string.h>
#include "../conntrack_common.h"
#include "protocol.h"
#include "../errors.h"

#define DCCP_OPT_MAX	10

static const char *dccp_optflags[DCCP_OPT_MAX] = {
	[0] = "sport",
	[1] = "dport",
	[2] = "reply-sport",
	[3] = "reply-dport",
	[4] = "mask-sport",
	[5] = "mask-dport",
	[6] = "state",
	[7] = "tuple-sport",
	[8] = "tuple-dport",
	[9] = "role"
};

static char dccp_commands_v_options[NUMBER_OF_CMD][DCCP_OPT_MAX] =
{
				/* 1 2 3 4 5 6 7 8 9 10 */
	[CT_LIST_BIT]		= {2,2,2,2,0,0,2,0,0,0},
	[CT_DELETE_BIT]		= {2,2,2,2,0,0,2,0,0,0},
	[CT_FLUSH_BIT]		= {0,0,0,0,0,0,0,0,0,0},
	[EXP_LIST_BIT]		= {0,0,0,0,0,0,0,0,0,0},
	[EXP_DELETE_BIT]	= {1,1,1,1,0,0,0,0,0,0},
	[EXP_FLUSH_BIT]		= {0,0,0,0,0,0,0,0,0,0},
};

enum dccp_state {
	DCCP_CONNTRACK_NONE,
	DCCP_CONNTRACK_REQUEST,
	DCCP_CONNTRACK_RESPOND,
	DCCP_CONNTRACK_PARTOPEN,
	DCCP_CONNTRACK_OPEN,
	DCCP_CONNTRACK_CLOSEREQ,
	DCCP_CONNTRACK_CLOSING,
	DCCP_CONNTRACK_TIMEWAIT,
	DCCP_CONNTRACK_IGNORE,
	DCCP_CONNTRACK_INVALID,
	DCCP_CONNTRACK_MAX
};

enum dccp_roles {
	DCCP_CONNTRACK_ROLE_CLIENT,
	DCCP_CONNTRACK_ROLE_SERVER,
	__DCCP_CONNTRACK_ROLE_MAX
};
#define DCCP_ROLE_MAX		(__DCCP_CONNTRACK_ROLE_MAX - 1)

static const char *dccp_states[DCCP_CONNTRACK_MAX] = {
	[DCCP_CONNTRACK_NONE]		= "NONE",
	[DCCP_CONNTRACK_REQUEST]	= "REQUEST",
	[DCCP_CONNTRACK_RESPOND]	= "RESPOND",
	[DCCP_CONNTRACK_PARTOPEN]	= "PARTOPEN",
	[DCCP_CONNTRACK_OPEN]		= "OPEN",
	[DCCP_CONNTRACK_CLOSEREQ]	= "CLOSEREQ",
	[DCCP_CONNTRACK_CLOSING]	= "CLOSING",
	[DCCP_CONNTRACK_TIMEWAIT]	= "TIMEWAIT",
	[DCCP_CONNTRACK_IGNORE]		= "IGNORE",
	[DCCP_CONNTRACK_INVALID]	= "INVALID",
};

static int parse_option(int c, char *optarg,
			 struct nf_conntrack *ct,
			 struct nf_conntrack *exptuple,
			 struct nf_conntrack *mask)
{
        
        switch(c) {
                int i;
                uint16_t port;
	case 0:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_DCCP);
		break;
	case 1:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_DCCP);
		break;
	case 2:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_DCCP);
		break;
	case 3:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_DCCP);
		break;
	case 4:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_DCCP);
		break;
	case 5:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_DCCP);
		break;
	case 6:
		for (i=0; i<DCCP_CONNTRACK_MAX; i++) {
			if (strcmp(optarg, dccp_states[i]) == 0) {
				nfct_set_attr_u8(ct, ATTR_DCCP_STATE, i);
				break;
			}
		}
		if (i == DCCP_CONNTRACK_MAX){
                        set_errmsg("Unknown DCCP state.");
                        return -1;
                }
		break;
	case 7:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, port);
		break;
	case 8:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_DST, port); 
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, port);
		break;
	case 9:
		if (strncasecmp(optarg, "client", strlen(optarg)) == 0) {
			nfct_set_attr_u8(ct, ATTR_DCCP_ROLE,
					 DCCP_CONNTRACK_ROLE_CLIENT);
		} else if (strncasecmp(optarg, "server", strlen(optarg)) == 0) {
			nfct_set_attr_u8(ct, ATTR_DCCP_ROLE,
					 DCCP_CONNTRACK_ROLE_SERVER);
		} else {
                        set_errmsg("Unknown DCCP role.");
                        return -1;
                }
		break;
	}
        return 0;
}

static void finalize(struct nf_conntrack *ct) {
        (void) ct;
}

int verify_dccp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple)
{
        struct proto_data data = {
                .parse_option = parse_option,
                .finalize = finalize
        };
        char **commands_options = calloc(NUMBER_OF_CMD, sizeof(char*));
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                commands_options[i] = calloc(DCCP_OPT_MAX, sizeof(char));
                for(int j = 0; j < DCCP_OPT_MAX; j++)
                        commands_options[i][j] = dccp_commands_v_options[i][j];
        }
        int state = verify(tb, cmd, arr_idx, ct, mask, exptuple, DCCP_OPT_MAX, dccp_optflags, &commands_options, &data);
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                free(commands_options[i]);
        }
        free(commands_options);
        return state;
}