#include <stdio.h>
#include <string.h>

static void my_strcpy_log(const char *msg) {
    puts(msg);
}

static void custom_sprintf_helper(const char *tag) {
    puts(tag);
}

void decoys_only(const char *src) {
    char buf[32];
    /* strcpy(buf, src); */
    // sprintf(buf, "%s", src);
    const char *doc1 = "strcpy(buf, src)";
    const char *doc2 = "sprintf(buf, \"%s\", src)";
    my_strcpy_log(doc1);
    custom_sprintf_helper(doc2);
    printf("literal ok\n");
    if (strlen(src) < sizeof(buf)) {
        strcpy(buf, src);
    }
    snprintf(buf, sizeof(buf), "%s", src);
    memcpy(buf, src, sizeof(buf));
}
