#include <string.h>

void missing_nul_full_cap(const char *src) {
    char dst[16];
    strncpy(dst, src, sizeof(dst));
}

void missing_nul_exact_macro(const char *src) {
    char tag[24];
    strncpy(tag, src, 24);
}

void safe_terminated_strncpy(const char *src) {
    char ok[16];
    strncpy(ok, src, sizeof(ok) - 1);
    ok[sizeof(ok) - 1] = '\0';
}
