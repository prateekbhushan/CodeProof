#include <stdlib.h>

int *realloc_self_assign_leak(int *buf, size_t n) {
    buf = (int *)realloc(buf, n);
    return buf;
}

int early_return_leak(int fail_fast) {
    char *tmp = (char *)malloc(64);
    if (!tmp) {
        return -1;
    }
    if (fail_fast) {
        return -2;
    }
    free(tmp);
    return 0;
}
