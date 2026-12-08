#ifndef TECDSA_BIGINT_H
#define TECDSA_BIGINT_H

#include <stddef.h>
#include <stdint.h>

typedef uint32_t limb_t;
typedef uint64_t
    dlimb_t; /* double width: holds a limb product or sum plus carry */
#define LIMB_BITS 32
#define LIMB_BYTES (LIMB_BITS / 8)

/* Limbs needed to hold `bytes` bytes. */
#define NLIMBS(bytes) (((bytes) + LIMB_BYTES - 1) / LIMB_BYTES)

void bigint_zero(limb_t* r, size_t n);

/* Big-endian bytes <-> limbs. Precondition: len <= n * LIMB_BYTES. */
void bigint_from_bytes(limb_t* r, size_t n, const uint8_t* in, size_t len);
void bigint_to_bytes(uint8_t* out, size_t len, const limb_t* a, size_t n);

/* Returns -1 if a < b, 0 if a == b, 1 if a > b. */
int bigint_cmp(const limb_t* a, const limb_t* b, size_t n);

/* r = a + b, returns the carry out (0 or 1). r may alias a or b. */
limb_t bigint_add(limb_t* r, const limb_t* a, const limb_t* b, size_t n);

/* r = a - b, returns the borrow out (1 if a < b). r may alias a or b. */
limb_t bigint_sub(limb_t* r, const limb_t* a, const limb_t* b, size_t n);

/* r = a * b. a and b have n limbs, r has 2n limbs. r must not alias a or b. */
void bigint_mul(limb_t* r, const limb_t* a, const limb_t* b, size_t n);

/* Largest supported size: 521 bits (P-521) = 17 limbs at 32-bit. */
#define BIGINT_MAX_LIMBS NLIMBS(66)

/* r = (a << 1) | bit. Returns the bit shifted out. r may alias a. */
limb_t bigint_shl1(limb_t* r, const limb_t* a, size_t n, limb_t bit);

/* r = take ? a : b, without branching. take must be 0 or 1. */
void bigint_select(limb_t* r, const limb_t* a, const limb_t* b, size_t n,
                   limb_t take);

void bigint_copy(limb_t* r, const limb_t* a, size_t n);

/* Number of significant bits in a (0 for zero). Variable-time: public values
 * only. */
size_t bigint_bitlen(const limb_t* a, size_t n);

/* r = a >> bits, for 0 <= bits < LIMB_BITS. r may alias a. */
void bigint_shr(limb_t* r, const limb_t* a, size_t n, unsigned bits);

/* 1 if a == 0, else 0. Touches every limb. */
int bigint_is_zero(const limb_t* a, size_t n);

#endif
