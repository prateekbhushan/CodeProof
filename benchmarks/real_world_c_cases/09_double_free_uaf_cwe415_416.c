#include <stdio.h>
#include <stdlib.h>

void branch_double_free(int flag) {
    char *p = (char *)malloc(32);
    if (!p) {
        return;
    }
    if (flag) {
        free(p);
    }
    free(p);
}

void safe_exclusive_free(int flag) {
    char *p = (char *)malloc(32);
    if (!p) {
        return;
    }
    if (flag) {
        free(p);
    } else {
        free(p);
    }
}

void uaf_read_after_free(void) {
    char *p = (char *)malloc(16);
    if (!p) {
        return;
    }
    p[0] = 'x';
    free(p);
    printf("%c\n", *p);
}
