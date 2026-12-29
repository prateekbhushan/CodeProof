#include <stdio.h>
#include <string.h>

void legacy_warn_func(const char *src, int unused_flag) {
    int unused_counter = 0;
    char out[24];
    strcpy(out, src);
}
