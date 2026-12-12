#include "loom.h"
#include <inttypes.h>
#include <stdio.h>

#ifndef SAMPLE
#define SAMPLE 42u
#endif

int main(void) {
    uint32_t x = start(SAMPLE);
    printf("%" PRIu32, x);
    for (unsigned i = 0; i < 4; ++i) {
        x = block(x, i);
        printf(" %" PRIu32, x);
    }
    printf(" %" PRIu32 "\n", finish(x));
    return 0;
}
