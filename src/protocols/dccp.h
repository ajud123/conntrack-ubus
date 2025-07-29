#ifndef CT_UBUS_PROTO_DCCP
#define CT_UBUS_PROTO_DCCP
struct blob_attr;
struct nf_conntrack;

char *verify_dccp(struct blob_attr *tb[], int cmd, int arr_idx, struct nf_conntrack *ct, 
        struct nf_conntrack *mask, struct nf_conntrack *exptuple);

#endif