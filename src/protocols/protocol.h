#ifndef CT_UBUS_PROTO
#define CT_UBUS_PROTO

struct blob_attr;
struct nf_conntrack;

struct proto_data {
	char *(*parse_option)(int c, char *optarg, struct nf_conntrack *ct, struct nf_conntrack *exptuple,
			     struct nf_conntrack *mask);
        void (*finalize)(struct nf_conntrack *ct);
};

char *verify(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, struct nf_conntrack *mask,
	     struct nf_conntrack *exptuple, const int opt_count, const char *opt_flags[],
	     char **command_options[], struct proto_data *data);

#endif