#include "udp.h"
#include <libubus.h>
#include <stdio.h>
#include <string.h>
#include "../conntrack_common.h"
#include "protocol.h"

#define UDP_NUMBER_OF_OPT       8

static const char *udp_optflags[UDP_NUMBER_OF_OPT] = {
"sport", "dport", "reply-sport", "reply-dport", "mask-sport",
"mask-dport", "tuple-sport", "tuple-dport"
};

static char udp_commands_v_options[NUMBER_OF_CMD][UDP_NUMBER_OF_OPT] =
{
				/* 1 2 3 4 5 6 7 8 */
	[CT_LIST_BIT]		= {2,2,2,2,0,0,0,0},
	[CT_DELETE_BIT]		= {2,2,2,2,0,0,0,0},
	[CT_FLUSH_BIT]		= {0,0,0,0,0,0,0,0},
	[EXP_LIST_BIT]		= {0,0,0,0,0,0,0,0},
	[EXP_DELETE_BIT]	= {1,1,1,1,0,0,0,0},
	[EXP_FLUSH_BIT]		= {0,0,0,0,0,0,0,0},
};

static char *parse_option(int c, char *optarg,
			 struct nf_conntrack *ct,
			 struct nf_conntrack *exptuple,
			 struct nf_conntrack *mask)
{
	switch(c) {
		uint16_t port;
		case 0:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, port);
			nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_UDP);
			break;
		case 1:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, port);
			nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_UDP);
			break;
		case 2:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, port);
			nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_UDP);
			break;
		case 3:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, port);
			nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_UDP);
			break;
		case 4:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(mask, ATTR_ORIG_PORT_SRC, port);
			nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_UDP);
			break;
		case 5:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(mask, ATTR_ORIG_PORT_DST, port);
			nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_UDP);
			break;
		case 6:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_SRC, port);
			nfct_set_attr_u8(exptuple,
					 ATTR_ORIG_L4PROTO,
					 IPPROTO_UDP);
			break;
		case 7:
			port = htons(atoi(optarg));
			nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_DST, port);
			nfct_set_attr_u8(exptuple,
					 ATTR_ORIG_L4PROTO,
					 IPPROTO_UDP);
			break;
	}
	return NULL;
}

static void finalize(struct nf_conntrack *ct) {
        (void) ct;
}

char *verify_udp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple)
{
        struct proto_data data = {
                .parse_option = parse_option,
                .finalize = finalize
        };
        char **commands_options = calloc(NUMBER_OF_CMD, sizeof(char*));
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                commands_options[i] = calloc(UDP_NUMBER_OF_OPT, sizeof(char));
                for(int j = 0; j < UDP_NUMBER_OF_OPT; j++)
                        commands_options[i][j] = udp_commands_v_options[i][j];
        }
        char *state = verify(tb, cmd, arr_idx, ct, mask, exptuple, UDP_NUMBER_OF_OPT, udp_optflags, &commands_options, &data);
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                free(commands_options[i]);
        }
        free(commands_options);
        return state;
}