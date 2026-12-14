#ifndef COMPILE_SPAN_H
#define COMPILE_SPAN_H
#include <stddef.h>
#include <stdint.h>
typedef struct { const uint8_t *p; size_t n; } span;
#endif
