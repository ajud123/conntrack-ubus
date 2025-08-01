#include "utils.h"

#include <unistd.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <string.h>

#include <stdarg.h>
#include <stdio.h>


int append_text(char **dst, char *text, int *allocated, int *used)
{
	int buflen = strlen(text);
	if (*used + buflen > *allocated) {
		char *new = realloc(*dst, *used + buflen);
		if (new == NULL) {
                        free(*dst);
			return 0;
		}
                *dst = new;
		*allocated = *used + buflen;
	}
	*used = *used + buflen;
	strcat(*dst, text);
	return 1;
}