#ifndef LOOM_H
#define LOOM_H
#include <stdint.h>

typedef uint32_t (*step_fn)(uint32_t);
extern const step_fn stages[1024];

uint32_t start(uint32_t x);
uint32_t finish(uint32_t x);
uint32_t block(uint32_t x, unsigned index);
#endif
