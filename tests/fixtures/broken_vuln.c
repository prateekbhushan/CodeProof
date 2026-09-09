#include <stdio.h>

void broken_func(void) {
    strcpy(NULL, 12345);
}
