#include <stdio.h>
#include <string.h>

void vuln_func(char *str) {
    char buffer[10];
    // Vulnerable sink line:
    // CWE-120 Buffer Overflow
    strcpy(buffer, str);
    printf("Buffer: %s\n", buffer);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        vuln_func(argv[1]);
    }
    return 0;
}
