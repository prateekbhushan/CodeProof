#include <stdio.h>
#include <string.h>

#define ENABLE_AUDIT 1

void handle_ifdef_sink(const char *msg) {
#ifdef ENABLE_AUDIT
    char audit_buf[24];
    strcpy(audit_buf, msg);
#else
    char audit_buf[12];
    snprintf(audit_buf, sizeof(audit_buf), "%s", msg);
#endif
}

void handle_ifndef_sink(const char *user) {
#ifndef DISABLE_BANNER
    char banner[40];
    sprintf(banner, "hi %s", user);
#endif
}
