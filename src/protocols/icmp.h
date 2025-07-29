#ifndef CT_UBUS_PROTO_ICMP
#define CT_UBUS_PROTO_ICMP
struct blob_attr;
struct nf_conntrack;

char *verify_icmp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple);

#endif