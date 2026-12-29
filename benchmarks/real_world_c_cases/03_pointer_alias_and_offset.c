#include <stdio.h>
#include <string.h>

void alias_copy(const char *src) {
    char buf[32];
    char *p = buf;
    strcpy(p, src);
}

void chained_alias_copy(const char *src) {
    char storage[20];
    char *p = storage;
    char *q = p;
    strcat(q, src);
}

void offset_strcpy(const char *src, size_t off) {
    char buf[64];
    buf[0] = '\0';
    strcpy(buf + off, src);
}

void offset_memcpy(const char *src, size_t n) {
    char buf[48];
    memcpy(buf + 4, src, n);
}
