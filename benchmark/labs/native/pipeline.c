#include "loom.h"

uint32_t start(uint32_t x) {
    return (x ^ UINT32_C(0x13baf21d)) * UINT32_C(7919);
}

uint32_t finish(uint32_t x) {
    x ^= x >> 13;
    x *= UINT32_C(65537);
    return x ^ (x >> 9);
}

uint32_t block(uint32_t x, unsigned index) {
    for (unsigned j = 0; j < 256; ++j) {
        unsigned k = 256 * index + ((j * 73 + 11) % 256);
        x = stages[k](x);
    }
    return x;
}
