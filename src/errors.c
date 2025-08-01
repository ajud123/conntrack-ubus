#include "errors.h"
#include <stdlib.h>
#include <string.h>

static const char *errors[] = {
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
        [15] = "Can't use 'zero' with filtering parameters.",
        [16] = "Failed to create NFCT filter dump.",
        [17] = "Failed to open a conntrack handle.",
        [18] = "Command not found.",
        [19] = "Something went wrong.",
        [20] = "Unspecified family.",
        [21] = "Can't use mask-src without src.",
        [22] = "Can't use mask-dst without dst.",
        [23] = "Can't use this function with tables 'dying' and 'unconfirmed'",
}; 
const int max_error = 24;

static char *errmsg = 0;

void free_error()
{
        if(errmsg != NULL){
                free(errmsg);
                errmsg = NULL;
        }
}

const char *get_err(int rc)
{
        if(rc >= max_error){
                return "Invalid return code.";
        }
        return errors[rc];
}

void set_errmsg(char *str){
        free_error();
        errmsg = calloc(256, sizeof(char));
        strcpy(errmsg, str);
}

char *get_errmsg()
{
	return errmsg;
}
