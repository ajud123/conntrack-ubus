#include "tcp.h"
#include <libubus.h>
#include <stdio.h>
#include <string.h>
#include "../conntrack_common.h"
#include "protocol.h"

#define TCP_NUMBER_OF_OPT	9

static const char *tcp_optflags[TCP_NUMBER_OF_OPT] = {
        "sport", 
        "dport", 
        "reply-sport", 
        "reply-dport", 
        "mask-sport",
        "mask-dport", 
        "state", 
        "tuple-sport", 
        "tuple-dport"
};

char tcp_commands_v_options[NUMBER_OF_CMD][TCP_NUMBER_OF_OPT] =
{
				/* 1 2 3 4 5 6 7 8 9 */
	[CT_LIST_BIT]		= {2,2,2,2,0,0,2,0,0},
	[CT_DELETE_BIT]		= {2,2,2,2,0,0,2,0,0},
	[CT_FLUSH_BIT]		= {0,0,0,0,0,0,0,0,0},
	[EXP_LIST_BIT]		= {0,0,0,0,0,0,0,0,0},
	[EXP_DELETE_BIT]	= {1,1,1,1,0,0,0,0,0},
	[EXP_FLUSH_BIT]		= {0,0,0,0,0,0,0,0,0},
};

enum {
	CT_TCP_ORIG_SPORT =	(1 << 0),
	CT_TCP_ORIG_DPORT =	(1 << 1),
	CT_TCP_REPL_SPORT =	(1 << 2),
	CT_TCP_REPL_DPORT =	(1 << 3),
	CT_TCP_MASK_SPORT =	(1 << 4),
	CT_TCP_MASK_DPORT =	(1 << 5),
	CT_TCP_STATE =		(1 << 6),
	CT_TCP_EXPTUPLE_SPORT =	(1 << 7),
	CT_TCP_EXPTUPLE_DPORT =	(1 << 8)
};

static const char *tcp_states[TCP_CONNTRACK_MAX] = {
	[TCP_CONNTRACK_NONE]		= "NONE",
	[TCP_CONNTRACK_SYN_SENT]	= "SYN_SENT",
	[TCP_CONNTRACK_SYN_RECV] 	= "SYN_RECV",
	[TCP_CONNTRACK_ESTABLISHED]	= "ESTABLISHED",
	[TCP_CONNTRACK_FIN_WAIT]	= "FIN_WAIT",
	[TCP_CONNTRACK_CLOSE_WAIT]	= "CLOSE_WAIT",
	[TCP_CONNTRACK_LAST_ACK]	= "LAST_ACK",
	[TCP_CONNTRACK_TIME_WAIT]	= "TIME_WAIT",
	[TCP_CONNTRACK_CLOSE]		= "CLOSE",
	/* Since Linux kernel 2.6.31, LISTEN is SYN_SENT2. */
	[TCP_CONNTRACK_SYN_SENT2]	= "SYN_SENT2"
};

char *parse_option(int c, char *optarg, struct nf_conntrack *ct,
			 struct nf_conntrack *exptuple,
			 struct nf_conntrack *mask){
        uint16_t port;
        int i;

	switch(c) {
	case 0:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_TCP);
		return NULL;
	case 1:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_TCP);
		return NULL;
	case 2:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_TCP);
		return NULL;
	case 3:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, port);
		nfct_set_attr_u8(ct, ATTR_REPL_L4PROTO, IPPROTO_TCP);
		return NULL;
	case 4:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_TCP);
		return NULL;
	case 5:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(mask, ATTR_ORIG_PORT_DST, port);
		nfct_set_attr_u8(mask, ATTR_ORIG_L4PROTO, IPPROTO_TCP);
		return NULL;
	case 6:
		for (i=0; i<TCP_CONNTRACK_MAX; i++) {
			if (strcmp(optarg, tcp_states[i]) == 0) {
				nfct_set_attr_u8(ct, ATTR_TCP_STATE, i);
				break;
			}
		}
		/* For backward compatibility with Linux kernel < 2.6.31. */
		if (strcmp(optarg, "LISTEN") == 0) {
			nfct_set_attr_u8(ct, ATTR_TCP_STATE,
					 TCP_CONNTRACK_LISTEN);
		} else if (i == TCP_CONNTRACK_MAX)
			return "Failed to find a matching state.";
		return NULL;
	case 7:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_SRC, port);
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, IPPROTO_TCP);
		return NULL;
	case 8:
		port = htons(atoi(optarg));
		nfct_set_attr_u16(exptuple, ATTR_ORIG_PORT_DST, port); 
		nfct_set_attr_u8(exptuple, ATTR_ORIG_L4PROTO, IPPROTO_TCP);
		return NULL;
	}
	return "Could not parse TCP option.";
}

void finalize(struct nf_conntrack *ct) {
        	/* Disable TCP window tracking for manually created TCP entries,
	 * otherwise this will not work. */
	uint8_t tcp_flags = IP_CT_TCP_FLAG_BE_LIBERAL |
			    IP_CT_TCP_FLAG_SACK_PERM;

	/* This allows to reopen a new connection directly from TIME-WAIT
	 * as RFC 1122 states. See nf_conntrack_proto_tcp.c for more info. */
	if (nfct_get_attr_u8(ct, ATTR_TCP_STATE) >= TCP_CONNTRACK_TIME_WAIT)
		tcp_flags |= IP_CT_TCP_FLAG_CLOSE_INIT;

	nfct_set_attr_u8(ct, ATTR_TCP_FLAGS_ORIG, tcp_flags);
	nfct_set_attr_u8(ct, ATTR_TCP_MASK_ORIG, tcp_flags);
	nfct_set_attr_u8(ct, ATTR_TCP_FLAGS_REPL, tcp_flags);
	nfct_set_attr_u8(ct, ATTR_TCP_MASK_REPL, tcp_flags);
}

char *verify_tcp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple)
{
        struct proto_data data = {
                .parse_option = parse_option,
                .finalize = finalize
        };
        char **commands_options = calloc(NUMBER_OF_CMD, sizeof(char*));
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                commands_options[i] = calloc(TCP_NUMBER_OF_OPT, sizeof(char));
                for(int j = 0; j < TCP_NUMBER_OF_OPT; j++)
                        commands_options[i][j] = tcp_commands_v_options[i][j];
        }
        char *state = verify(tb, cmd, arr_idx, ct, mask, exptuple, TCP_NUMBER_OF_OPT, tcp_optflags, &commands_options, &data);
        for(int i = 0; i < NUMBER_OF_CMD; i++){
                free(commands_options[i]);
        }
        free(commands_options);
        return state;
}
// int verify_tcp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
//         struct nf_conntrack *mask, struct nf_conntrack *exptuple, unsigned int *flags)
// {
//         struct blob_attr *cur;
//         int rem;
//         (void) cmd;

//         int current[TCP_NUMBER_OF_OPT];
//         memset(current, 0, sizeof(int)*TCP_NUMBER_OF_OPT);

//         blobmsg_for_each_attr(cur, tb[arr_idx], rem){
//                 if(blobmsg_type(cur) == BLOBMSG_TYPE_STRING){
//                         char *str = blobmsg_get_string(cur);
//                         char *pos = strstr(str, " ");
//                         if(pos != NULL){
//                                 char *name = malloc((pos-str)*sizeof(char));
//                                 strncpy(name, str, (pos-str));
//                                 int argstate = 1;
//                                 for(int i = 0; i < TCP_NUMBER_OF_OPT; i++){
//                                         if(strcmp(name, tcp_optflags[i]) == 0){
//                                                 char *value = pos+1;
//                                                 printf("Found matching option '%s' = '%s' (%i)", tcp_optflags[i], value, i);
//                                                 int result = parse_option(i, value, ct, exptuple, mask, flags);
//                                                 fflush(stdout);
//                                                 if (result == 0){
//                                                         printf("Value error %s", value);
//                                                         argstate = 0;
//                                                         break;
//                                                 }
//                                         }
//                                 }
//                                 free(name);
//                                 if(argstate == 0){
//                                         return 0;
//                                 }
//                         }
//                 }
//         }
//         fflush(stdout);
//         // final check
//         for(int i = 0; i < TCP_NUMBER_OF_OPT; i++){
//                 if(tcp_commands_v_options[cmd][i] == 1 && current[i] == 0)
//                         printf("Not enough arguments supplied");
//                 else if (tcp_commands_v_options[cmd][i] == 0 && current[i] != 0)
//                         printf("Too many arguments supplied");

//                 fflush(stdout);

                
//         }

//         	/* Disable TCP window tracking for manually created TCP entries,
// 	 * otherwise this will not work. */
// 	uint8_t tcp_flags = IP_CT_TCP_FLAG_BE_LIBERAL |
// 			    IP_CT_TCP_FLAG_SACK_PERM;

// 	/* This allows to reopen a new connection directly from TIME-WAIT
// 	 * as RFC 1122 states. See nf_conntrack_proto_tcp.c for more info. */
// 	if (nfct_get_attr_u8(ct, ATTR_TCP_STATE) >= TCP_CONNTRACK_TIME_WAIT)
// 		tcp_flags |= IP_CT_TCP_FLAG_CLOSE_INIT;

// 	nfct_set_attr_u8(ct, ATTR_TCP_FLAGS_ORIG, tcp_flags);
// 	nfct_set_attr_u8(ct, ATTR_TCP_MASK_ORIG, tcp_flags);
// 	nfct_set_attr_u8(ct, ATTR_TCP_FLAGS_REPL, tcp_flags);
// 	nfct_set_attr_u8(ct, ATTR_TCP_MASK_REPL, tcp_flags);

// 	return 1;
// }
