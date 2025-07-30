#ifndef CT_UBUS_CT_COMMON
#define CT_UBUS_CT_COMMON
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack_tcp.h>
#include <libubox/list.h>
#include "ubus_commands/filter_policy.h"

struct nfct_mnl_socket;
struct ct_cmd;
struct blob_attr;

struct proto_ent {
	const char *name;
	const int protonum;
	char *(*verify)(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct,
			struct nf_conntrack *mask, struct nf_conntrack *exptuple);
};

union ct_address {
	uint32_t v4;
	uint32_t v6[4];
};

struct u32_mask {
	uint32_t value;
	uint32_t mask;
};

/* These are the template objects that are used to send commands. */
struct ct_tmpl {
	struct nf_conntrack *ct;
	struct nf_expect *exp;
	/* Expectations require the expectation tuple and the mask. */
	struct nf_conntrack *exptuple, *mask;

	/* Allows filtering/setting specific bits in the ctmark */
	struct u32_mask mark;

	/* Allow to filter by mark from kernel-space. */
	struct nfct_filter_dump_mark filter_mark_kernel;
	bool filter_mark_kernel_set;

	/* Allow to filter by status from kernel-space. */
	struct nfct_filter_dump_mark filter_status_kernel;
	bool filter_status_kernel_set;

	/* Allows filtering by ctlabels */
	struct nfct_bitmask *label;

	/* Allows setting/removing specific ctlabels */
	struct nfct_bitmask *label_modify;
};

struct ct_cmd {
	struct list_head list;
	unsigned int command;
	unsigned int cmd;
	unsigned int type;
	unsigned int event_mask;
	int options;
	int family;
	int protonum;
	size_t socketbuffersize;
	struct ct_tmpl tmpl;
};

static const int opt2maskopt[] = {
	[SRC] = MASK_SRC, //source ip
	[DST] = MASK_DEST, // dest ip
	['g'] = 0,	   ['j'] = 0, ['n'] = 0,
	[3]   = 0, // reply source
	[4]   = 0, // reply dest
	['{'] = 0,	   ['}'] = 0,
	['['] = MASK_SRC, // tuple src
	[']'] = MASK_DEST // tuple dest
};

// Table types
enum {
	CT_TABLE_CONNTRACK,
	CT_TABLE_EXPECT,
	CT_TABLE_DYING,
	CT_TABLE_UNCONFIRMED,
};

// All possible commands
enum ct_command {
	CT_NONE = 0,

	CT_LIST_BIT = 0,
	CT_LIST	    = (1 << CT_LIST_BIT),

	CT_DELETE_BIT = 3,
	CT_DELETE     = (1 << CT_DELETE_BIT),

	CT_FLUSH_BIT = 5,
	CT_FLUSH     = (1 << CT_FLUSH_BIT),

	EXP_LIST_BIT = 9,
	EXP_LIST     = (1 << EXP_LIST_BIT),

	EXP_DELETE_BIT = 11,
	EXP_DELETE     = (1 << EXP_DELETE_BIT),

	EXP_FLUSH_BIT = 13,
	EXP_FLUSH     = (1 << EXP_FLUSH_BIT),

	CT_COUNT_BIT = 15,
	CT_COUNT     = (1 << CT_COUNT_BIT),

	EXP_COUNT_BIT = 16,
	EXP_COUNT     = (1 << EXP_COUNT_BIT),

	_CT_BIT_MAX = 20,
};

// All possible options
enum ct_options {
	CT_OPT_ORIG_SRC_BIT = 0,
	CT_OPT_ORIG_SRC	    = (1 << CT_OPT_ORIG_SRC_BIT),

	CT_OPT_ORIG_DST_BIT = 1,
	CT_OPT_ORIG_DST	    = (1 << CT_OPT_ORIG_DST_BIT),

	CT_OPT_ORIG = (CT_OPT_ORIG_SRC | CT_OPT_ORIG_DST),

	CT_OPT_REPL_SRC_BIT = 2,
	CT_OPT_REPL_SRC	    = (1 << CT_OPT_REPL_SRC_BIT),

	CT_OPT_REPL_DST_BIT = 3,
	CT_OPT_REPL_DST	    = (1 << CT_OPT_REPL_DST_BIT),

	CT_OPT_REPL = (CT_OPT_REPL_SRC | CT_OPT_REPL_DST),

	CT_OPT_PROTO_BIT = 4,
	CT_OPT_PROTO	 = (1 << CT_OPT_PROTO_BIT),

	CT_OPT_TUPLE_ORIG = (CT_OPT_ORIG | CT_OPT_PROTO),
	CT_OPT_TUPLE_REPL = (CT_OPT_REPL | CT_OPT_PROTO),

	CT_OPT_TIMEOUT_BIT = 5,
	CT_OPT_TIMEOUT	   = (1 << CT_OPT_TIMEOUT_BIT),

	CT_OPT_STATUS_BIT = 6,
	CT_OPT_STATUS	  = (1 << CT_OPT_STATUS_BIT),

	CT_OPT_ZERO_BIT = 7,
	CT_OPT_ZERO	= (1 << CT_OPT_ZERO_BIT),

	CT_OPT_EVENT_MASK_BIT = 8,
	CT_OPT_EVENT_MASK     = (1 << CT_OPT_EVENT_MASK_BIT),

	CT_OPT_EXP_SRC_BIT = 9,
	CT_OPT_EXP_SRC	   = (1 << CT_OPT_EXP_SRC_BIT),

	CT_OPT_EXP_DST_BIT = 10,
	CT_OPT_EXP_DST	   = (1 << CT_OPT_EXP_DST_BIT),

	CT_OPT_MASK_SRC_BIT = 11,
	CT_OPT_MASK_SRC	    = (1 << CT_OPT_MASK_SRC_BIT),

	CT_OPT_MASK_DST_BIT = 12,
	CT_OPT_MASK_DST	    = (1 << CT_OPT_MASK_DST_BIT),

	CT_OPT_NATRANGE_BIT = 13,
	CT_OPT_NATRANGE	    = (1 << CT_OPT_NATRANGE_BIT),

	CT_OPT_MARK_BIT = 14,
	CT_OPT_MARK	= (1 << CT_OPT_MARK_BIT),

	CT_OPT_ID_BIT = 15,
	CT_OPT_ID     = (1 << CT_OPT_ID_BIT),

	CT_OPT_FAMILY_BIT = 16,
	CT_OPT_FAMILY	  = (1 << CT_OPT_FAMILY_BIT),

	CT_OPT_SRC_NAT_BIT = 17,
	CT_OPT_SRC_NAT	   = (1 << CT_OPT_SRC_NAT_BIT),

	CT_OPT_DST_NAT_BIT = 18,
	CT_OPT_DST_NAT	   = (1 << CT_OPT_DST_NAT_BIT),

	CT_OPT_OUTPUT_BIT = 19,
	CT_OPT_OUTPUT	  = (1 << CT_OPT_OUTPUT_BIT),

	CT_OPT_SECMARK_BIT = 20,
	CT_OPT_SECMARK	   = (1 << CT_OPT_SECMARK_BIT),

	CT_OPT_BUFFERSIZE_BIT = 21,
	CT_OPT_BUFFERSIZE     = (1 << CT_OPT_BUFFERSIZE_BIT),

	CT_OPT_ANY_NAT_BIT = 22,
	CT_OPT_ANY_NAT	   = (1 << CT_OPT_ANY_NAT_BIT),

	CT_OPT_ZONE_BIT = 23,
	CT_OPT_ZONE	= (1 << CT_OPT_ZONE_BIT),

	CT_OPT_LABEL_BIT = 24,
	CT_OPT_LABEL	 = (1 << CT_OPT_LABEL_BIT),

	CT_OPT_ADD_LABEL_BIT = 25,
	CT_OPT_ADD_LABEL     = (1 << CT_OPT_ADD_LABEL_BIT),

	CT_OPT_DEL_LABEL_BIT = 26,
	CT_OPT_DEL_LABEL     = (1 << CT_OPT_DEL_LABEL_BIT),

	CT_OPT_ORIG_ZONE_BIT = 27,
	CT_OPT_ORIG_ZONE     = (1 << CT_OPT_ORIG_ZONE_BIT),

	CT_OPT_REPL_ZONE_BIT = 28,
	CT_OPT_REPL_ZONE     = (1 << CT_OPT_REPL_ZONE_BIT),

	CT_OPT_LABELMAP_BIT = 29,
	CT_OPT_LABELMAP	    = (1 << CT_OPT_LABELMAP_BIT),
};

static const int opt2type[] = {
	[SRC]	    = CT_OPT_ORIG_SRC,
	[DST]	    = CT_OPT_ORIG_DST,
	[RSRC]	    = CT_OPT_REPL_SRC,
	[RDST]	    = CT_OPT_REPL_DST,
	[MASK_SRC]  = CT_OPT_MASK_SRC,
	[MASK_DEST] = CT_OPT_MASK_DST,
	['[']	    = CT_OPT_EXP_SRC,
	[']']	    = CT_OPT_EXP_DST,
	['n']	    = CT_OPT_SRC_NAT,
	['g']	    = CT_OPT_DST_NAT,
	['m']	    = CT_OPT_MARK,
	['c']	    = CT_OPT_SECMARK,
	['i']	    = CT_OPT_ID,
	['j']	    = CT_OPT_ANY_NAT,
	[ZONE]	    = CT_OPT_ZONE,
	['l']	    = CT_OPT_LABEL,
	['<']	    = CT_OPT_ADD_LABEL,
	['>']	    = CT_OPT_DEL_LABEL,
	[ORIGZONE]  = CT_OPT_ORIG_ZONE,
	[REPLYZONE] = CT_OPT_REPL_ZONE,
	['M']	    = CT_OPT_LABELMAP,
};

static const int opt2attr[] = {
	[SRC]	    = ATTR_ORIG_L3PROTO,
	[DST]	    = ATTR_ORIG_L3PROTO,
	['g']	    = ATTR_ORIG_L3PROTO,
	['n']	    = ATTR_ORIG_L3PROTO,
	[RSRC]	    = ATTR_REPL_L3PROTO,
	[RDST]	    = ATTR_REPL_L3PROTO,
	[MASK_SRC]  = ATTR_ORIG_L3PROTO,
	[MASK_DEST] = ATTR_ORIG_L3PROTO,
	['[']	    = ATTR_ORIG_L3PROTO,
	[']']	    = ATTR_ORIG_L3PROTO,
	['m']	    = ATTR_MARK,
	['c']	    = ATTR_SECMARK,
	['i']	    = ATTR_ID,
	[ZONE]	    = ATTR_ZONE,
	['l']	    = ATTR_CONNLABELS,
	['<']	    = ATTR_CONNLABELS,
	['>']	    = ATTR_CONNLABELS,
	[ORIGZONE]  = ATTR_ORIG_ZONE,
	[REPLYZONE] = ATTR_REPL_ZONE,
};

static const int opt2family_attr[][2] = {
	[SRC]	    = { ATTR_ORIG_IPV4_SRC, ATTR_ORIG_IPV6_SRC },
	[DST]	    = { ATTR_ORIG_IPV4_DST, ATTR_ORIG_IPV6_DST },
	['g']	    = { ATTR_DNAT_IPV4, ATTR_DNAT_IPV6 },
	['n']	    = { ATTR_SNAT_IPV4, ATTR_SNAT_IPV6 },
	[RSRC]	    = { ATTR_REPL_IPV4_SRC, ATTR_REPL_IPV6_SRC },
	[RDST]	    = { ATTR_REPL_IPV4_DST, ATTR_REPL_IPV6_DST },
	[MASK_SRC]  = { ATTR_ORIG_IPV4_SRC, ATTR_ORIG_IPV6_SRC },
	[MASK_DEST] = { ATTR_ORIG_IPV4_DST, ATTR_ORIG_IPV6_DST },
	['[']	    = { ATTR_ORIG_IPV4_SRC, ATTR_ORIG_IPV6_SRC },
	[']']	    = { ATTR_ORIG_IPV4_DST, ATTR_ORIG_IPV6_DST },
};

#define NUMBER_OF_CMD _CT_BIT_MAX
#define NUMBER_OF_OPT 30

static const char commands_v_options[NUMBER_OF_CMD][NUMBER_OF_OPT] = {
	                 /* s d r q p t u z e [ ] { } a m i f n g o c b j w l < > ( ) M */
	[CT_LIST_BIT]	 = {2,2,2,2,2,0,2,2,0,0,0,2,2,0,2,0,2,2,2,2,2,0,2,2,2,0,0,2,2,2},
	[CT_DELETE_BIT]	 = {2,2,2,2,2,2,2,0,0,0,0,2,2,0,2,2,2,2,2,2,0,0,0,2,2,0,0,2,2,2},
	[CT_FLUSH_BIT]	 = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0},
	[EXP_LIST_BIT]	 = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,0,2,0,0,0,0,0,0,0,0,0,0},
	[EXP_DELETE_BIT] = {1,1,2,2,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
	[EXP_FLUSH_BIT]	 = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
	[CT_COUNT_BIT]	 = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
	[EXP_COUNT_BIT]	 = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
};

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
	[13] = "Failed to execute command.",
	[14] = "Invalid argument.",
};

#endif