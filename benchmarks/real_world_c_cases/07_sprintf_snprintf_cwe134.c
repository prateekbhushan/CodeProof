#include <stdio.h>
#include <string.h>

void format_sprintf_overflow(const char *user) {
    char line[32];
    sprintf(line, "user=%s", user);
}

void format_printf_cwe134(const char *user_fmt) {
    printf(user_fmt);
}

void format_fprintf_cwe134(const char *user_fmt) {
    fprintf(stderr, user_fmt);
}

void safe_snprintf_literal(const char *user) {
    char line[32];
    snprintf(line, sizeof(line), "user=%s", user);
}

void unsafe_snprintf_too_large(const char *user) {
    char small[16];
    snprintf(small, 64, "user=%s", user);
}
