#include "icmpv6.h"
#include <libubus.h>
#include <stdio.h>
#include <string.h>
#include "../conntrack_common.h"
#include "protocol.h"

#define ICMPV6_NUMBER_OF_OPT 3

static const char *icmpv6_optflags[ICMPV6_NUMBER_OF_OPT] = {
	"icmpv6-type", "icmpv6-code", "icmpv6-id"
};

static char icmpv6_commands_v_options[NUMBER_OF_CMD][ICMPV6_NUMBER_OF_OPT] =
{
				/* 1 2 3 */
	[CT_LIST_BIT]		= {2,2,2},
	[CT_DELETE_BIT]		= {2,2,2},
	[CT_FLUSH_BIT]		= {0,0,0},
	[EXP_LIST_BIT]		= {0,0,0},
	[EXP_DELETE_BIT]	= {0,0,0},
	[EXP_FLUSH_BIT]		= {0,0,0},
};

static char *parse_option(int c, char *optarg,
			 struct nf_conntrack *ct,
			 struct nf_conntrack *exptuple,
			 struct nf_conntrack *mask)
{
        (void) exptuple;
        (void) mask;
        switch(c) {
		uint8_t tmp;
		uint16_t id;
		case 0:
			tmp = atoi(optarg);
			nfct_set_attr_u8(ct, ATTR_ICMP_TYPE, tmp);
			nfct_set_attr_u8(ct, ATTR_L4PROTO, IPPROTO_ICMPV6);
			if (nfct_attr_is_set(ct, ATTR_REPL_L3PROTO))
				nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_ICMPV6);
			break;
		case 1:
			tmp = atoi(optarg);
			nfct_set_attr_u8(ct, ATTR_ICMP_CODE, tmp);
			nfct_set_attr_u8(ct, ATTR_L4PROTO, IPPROTO_ICMPV6);
			if (nfct_attr_is_set(ct, ATTR_REPL_L3PROTO))
				nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_ICMPV6);
			break;
		case 2:
			id = htons(atoi(optarg));
			nfct_set_attr_u16(ct, ATTR_ICMP_ID, id);
			nfct_set_attr_u8(ct, ATTR_L4PROTO, IPPROTO_ICMPV6);
			if (nfct_attr_is_set(ct, ATTR_REPL_L3PROTO))
				nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_ICMPV6);
			break;
	}
	return NULL;
}

static void finalize(struct nf_conntrack *ct) {
        (void) ct;
}

char *verify_icmpv6(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple)
{
        struct proto_data data = {
                .parse_option = parse_option,
                .finalize = finalize
        };
        char **commands_options = calloc(NUMBER_OF_CMD, sizeof(char*));
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                commands_options[i] = calloc(ICMPV6_NUMBER_OF_OPT, sizeof(char));
                for(int j = 0; j < ICMPV6_NUMBER_OF_OPT; j++)
                        commands_options[i][j] = icmpv6_commands_v_options[i][j];
        }
        char *state = verify(tb, cmd, arr_idx, ct, mask, exptuple, ICMPV6_NUMBER_OF_OPT, icmpv6_optflags, &commands_options, &data);
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                free(commands_options[i]);
        }
        free(commands_options);
        return state;
}