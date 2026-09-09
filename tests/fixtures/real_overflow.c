#include <stdio.h>
#include <string.h>

void strict_vuln(void) {
    char small_buf[4];
    // Source payload 8 bytes hai, capacity sirf 4 bytes hai
    strcpy(small_buf, "EXCEEDS_BUFFER");
}
