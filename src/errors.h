#ifndef CT_UBUS_ERR
#define CT_UBUS_ERR

#include<sys/types.h>

void free_error();

/*
 * Returns a pointer the error message by the given return code.
 */
const char *get_err(int rc);

/*
 * Sets the custom error mesage to the provided string.
 * The string is automatically copied to a different location, thus can be freed by the user.
 * It also automatically clears the previous stored error message, regardless if
 * it was read or not.
 */
void set_errmsg(char *str);

/*
 * Returns a pointer to the stored error message.
 */
char *get_errmsg();

#endif