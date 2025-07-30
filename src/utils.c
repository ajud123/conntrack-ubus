#include "utils.h"

#include <unistd.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <string.h>

#include <stdarg.h>
#include <stdio.h>


/*
 * Turns the process into a daemon
 * Returns -1 on failure
 * Returns 1 if the process should exit
 * Returns 0 if the process became a daemon
 */
int become_daemon()
{
	switch (fork()) {
	case -1:
		return -1;
	case 0:
		break;
	default:
		return 1;
	}

	if (setsid() == -1)
		return -1;

	switch (fork()) {
	case -1:
		return -1;
	case 0:
		break;
	default:
		return 1;
	}

	umask(0);
	return 0;
}

/*
 * Replaces all occurences of " with \" within a string.
 * @param input must be null-terminated
 */
char *escape_quotes(char *input)
{
	int maxlen   = strlen(input);
	char *output = malloc(2 * maxlen * sizeof(char) + 1);
	int inpos    = 0;
	int outpos   = 0;
	while (input[inpos] != '\0') {
		if (input[inpos] == '"') {
			output[outpos] = '\\';
			outpos++;
		}
                output[outpos] = input[inpos];
                outpos++;
		inpos++;
	}
        output[outpos] = '\0';
	return output;
}
