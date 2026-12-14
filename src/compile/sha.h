#ifndef COMPILE_SHA_H
#define COMPILE_SHA_H
#include <stddef.h>
#include <stdint.h>
void sha1(const uint8_t *p, size_t n, uint8_t out[20]);
void sha256(const uint8_t *p, size_t n, uint8_t out[32]);
#endif
