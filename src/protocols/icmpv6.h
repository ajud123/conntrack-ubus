#ifndef CT_UBUS_PROTO_ICMPV6
#define CT_UBUS_PROTO_ICMPV6
struct blob_attr;
struct nf_conntrack;

char *verify_icmpv6(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple);

#endif