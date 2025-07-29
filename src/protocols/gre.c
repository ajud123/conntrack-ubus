#include "gre.h"
#include <libubus.h>
#include <stdio.h>
#include <string.h>
#include "../conntrack_common.h"
#include "protocol.h"

#define GRE_OPT_MAX	8

static const char *gre_optflags[GRE_OPT_MAX] = {
	[0] = "srckey",
	[1] = "dstkey",
	[2] = "reply-key-src",
	[3] = "reply-key-dst",
	[4] = "mask-key-src",
	[5] = "mask-key-dst",
	[6] = "tuple-key-src",
	[7] = "tuple-key-dst"
};

static char gre_commands_v_options[NUMBER_OF_CMD][GRE_OPT_MAX] =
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
	case '1':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_GRE);
		break;
	case '2':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_GRE);
		break;
	case '3':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_GRE);
		break;
	case '4':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_GRE);
		break;
	case '5':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_GRE);
		break;
	case '6':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_GRE);
		break;
	case '7':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, IPPROTO_GRE);
		break;
	case '8':
		port = htons(strtoul(optarg, NULL, 0));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, IPPROTO_GRE);
		break;
	}
	return NULL;
}

static void finalize(struct nf_conntrack *ct) {
        (void) ct;
}

char *verify_gre(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple)
{
        struct proto_data data = {
                .parse_option = parse_option,
                .finalize = finalize
        };
        char **commands_options = calloc(NUMBER_OF_CMD, sizeof(char*));
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                commands_options[i] = calloc(GRE_OPT_MAX, sizeof(char));
                for(int j = 0; j < GRE_OPT_MAX; j++)
                        commands_options[i][j] = gre_commands_v_options[i][j];
        }
        char *state = verify(tb, cmd, arr_idx, ct, mask, exptuple, GRE_OPT_MAX, gre_optflags, &commands_options, &data);
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                free(commands_options[i]);
        }
        free(commands_options);
        return state;
}