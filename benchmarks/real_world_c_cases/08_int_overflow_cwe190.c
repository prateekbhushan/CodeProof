#include <stdint.h>
#include <stdlib.h>

int *alloc_mul_overflow(size_t n) {
    int *arr = (int *)malloc(n * sizeof(int));
    return arr;
}

int *alloc_signed_mul_overflow(int count, int elem_sz) {
    int *buf = (int *)malloc(count * elem_sz);
    return buf;
}

int *alloc_safe_guarded(size_t n) {
    if (n > SIZE_MAX / sizeof(int)) {
        return NULL;
    }
    return (int *)malloc(n * sizeof(int));
}
