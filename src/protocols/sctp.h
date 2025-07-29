#ifndef CT_UBUS_PROTO_SCTP
#define CT_UBUS_PROTO_SCTP
struct blob_attr;
struct nf_conntrack;

char *verify_sctp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple);

#endif