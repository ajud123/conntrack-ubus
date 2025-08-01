#ifndef TUYAREPORTER_UTILS
#define TUYAREPORTER_UTILS

/*
 * Appends text to an existing string and automatically reallocates memory if needed
 * On failure returns 0 and frees the *dst pointer, otherwise returns 1.
 */
int append_text(char **dst, char *text, int *allocated, int *used);

#endif