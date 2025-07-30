#ifndef CT_UBUS_ERR
#define CT_UBUS_ERR

#include<sys/types.h>

void free_error();
char *get_err(int rc);
void set_errmsg(char *str);
char *get_errmsg();

#endif