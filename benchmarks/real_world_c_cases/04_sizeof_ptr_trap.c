#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Intentionally unresolvable: exported function taking raw char *dst with no caller. */
void copy_unknown_ptr(char *dst, const char *src) {
    strcpy(dst, src);
}

/* Intentionally unresolvable: dynamic malloc(len) where len is runtime parameter. */
void copy_runtime_heap(size_t len, const char *src) {
    char *heap = (char *)malloc(len);
    if (!heap) {
        return;
    }
    strcpy(heap, src);
    free(heap);
}

/* Resolvable via same-file callers: min(32, 16) = 16 bytes. */
static void copy_via_callers(char *dst, const char *src) {
    strcpy(dst, src);
}

void caller_pair(const char *input) {
    char a[32];
    char b[16];
    copy_via_callers(a, input);
    copy_via_callers(b, input);
}
