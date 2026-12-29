#include <stdio.h>
#include <string.h>

void multi_decl_and_cast(const char *src) {
    char a[16], b[32];
    strcpy((char *)a, src);
    sprintf((char *)b, "%s", src);
}

void const_and_volatile_ptr(const char *src) {
    char out[24];
    char *const alias = out;
    strcpy(alias, src);
}

int legacy_kr_helper(dst, src)
char *dst;
const char *src;
{
    char local[20];
    strcpy(local, src);
    return (dst != NULL) ? (int)strlen(local) : -1;
}
