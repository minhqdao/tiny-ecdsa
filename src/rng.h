#ifndef TECDSA_RNG_H
#define TECDSA_RNG_H

#include <stddef.h>
#include <stdint.h>

/* Fills buf with len bytes from the OS RNG. Returns 0 on success, -1 on
 * failure. Never falls back to a weaker source. */
int rng_fill(uint8_t* buf, size_t len);

#endif
