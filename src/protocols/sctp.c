#include "sctp.h"
#include <libubus.h>
#include <stdio.h>
#include <string.h>
#include "../conntrack_common.h"
#include "protocol.h"
#include "../errors.h"

#define SCTP_OPT_MAX	11

static const char *sctp_optflags[SCTP_OPT_MAX] = {
	[0] = "sport",
	[1] = "dport",
	[2] = "reply-sport",
	[3] = "reply-dport",
	[4] = "mask-sport",
	[5] = "mask-dport",
	[6] = "state",
	[7] = "tuple-sport",
	[8] = "tuple-dport",
	[9] = "orig-vtag",
	[10] = "reply-vtag",
};

static char sctp_commands_v_options[NUMBER_OF_CMD][SCTP_OPT_MAX] =
/* Well, it's better than "Re: Sevilla vs Betis" */
{
	[CT_LIST_BIT]		= {2,2,2,2,0,0,2,0,0,0,0},
	[CT_DELETE_BIT]		= {2,2,2,2,0,0,2,0,0,0,0},
	[CT_FLUSH_BIT]		= {0,0,0,0,0,0,0,0,0,0,0},
	[EXP_LIST_BIT]		= {0,0,0,0,0,0,0,0,0,0,0},
	[EXP_DELETE_BIT]	= {1,1,1,1,0,0,0,0,0,0,0},
	[EXP_FLUSH_BIT]		= {0,0,0,0,0,0,0,0,0,0,0},
};

enum sctp_state {
	SCTP_CONNTRACK_NONE,
	SCTP_CONNTRACK_CLOSED,
	SCTP_CONNTRACK_COOKIE_WAIT,
	SCTP_CONNTRACK_COOKIE_ECHOED,
	SCTP_CONNTRACK_ESTABLISHED,
	SCTP_CONNTRACK_SHUTDOWN_SENT,
	SCTP_CONNTRACK_SHUTDOWN_RECD,
	SCTP_CONNTRACK_SHUTDOWN_ACK_SENT,
	SCTP_CONNTRACK_HEARTBEAT_SENT,
	SCTP_CONNTRACK_HEARTBEAT_ACKED,
	SCTP_CONNTRACK_MAX
};

static const char *sctp_states[SCTP_CONNTRACK_MAX] = {
	[SCTP_CONNTRACK_NONE]			= "NONE",
	[SCTP_CONNTRACK_CLOSED]			= "CLOSED",
	[SCTP_CONNTRACK_COOKIE_WAIT]		= "COOKIE_WAIT",
	[SCTP_CONNTRACK_COOKIE_ECHOED]		= "COOKIE_ECHOED",
	[SCTP_CONNTRACK_ESTABLISHED]		= "ESTABLISHED",
	[SCTP_CONNTRACK_SHUTDOWN_SENT]		= "SHUTDOWN_SENT",
	[SCTP_CONNTRACK_SHUTDOWN_RECD]		= "SHUTDOWN_RECD",
	[SCTP_CONNTRACK_SHUTDOWN_ACK_SENT]	= "SHUTDOWN_ACK_SENT",
};

enum dccp_roles {
	DCCP_CONNTRACK_ROLE_CLIENT,
	DCCP_CONNTRACK_ROLE_SERVER,
	__DCCP_CONNTRACK_ROLE_MAX
};

static int parse_option(int c, char *optarg,
			 struct nf_conntrack *ct,
			 struct nf_conntrack *exptuple,
			 struct nf_conntrack *mask)
{
        int i;
	uint16_t port;
	uint32_t vtag;

	switch(c) {
	case 1:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_SCTP);
		break;
	case 2:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_SCTP);
		break;
	case 3:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_SCTP);
		break;
	case 4:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_SCTP);
		break;
	case 5:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_SCTP);
		break;
	case 6:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_SCTP);
		break;
	case 7:
		for (i=0; i<SCTP_CONNTRACK_MAX; i++) {
			if (strcmp(optarg, sctp_states[i]) == 0) {
				nfct_set_attr_u8(ct, ATTR_SCTP_STATE, i);
				break;
			}
		}
		if (i == SCTP_CONNTRACK_MAX) {
                        set_errmsg("Unknown SCTP state.");
                        return -1;
                }
		break;
	case 8:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, port);
		break;
	case 9:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_DST, port); 
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, port);
		break;
	case 10:
		vtag = htonl(atoi(optarg));
		nfct_set_attr_u32(ct, ATTR_SCTP_VTAG_ORIG, vtag); 
		break;
	case 11:
		vtag = htonl(atoi(optarg));
		nfct_set_attr_u32(ct, ATTR_SCTP_VTAG_REPL, vtag); 
		break;
	}
	return 0;
}

static void finalize(struct nf_conntrack *ct) {
        (void) ct;
}

int verify_sctp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple)
{
        struct proto_data data = {
                .parse_option = parse_option,
                .finalize = finalize
        };
        char **commands_options = calloc(NUMBER_OF_CMD, sizeof(char*));
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                commands_options[i] = calloc(SCTP_OPT_MAX, sizeof(char));
                for(int j = 0; j < SCTP_OPT_MAX; j++)
                        commands_options[i][j] = sctp_commands_v_options[i][j];
        }
        int state = verify(tb, cmd, arr_idx, ct, mask, exptuple, SCTP_OPT_MAX, sctp_optflags, &commands_options, &data);
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                free(commands_options[i]);
        }
        free(commands_options);
        return state;
}