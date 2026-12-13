#ifndef TECDSA_MODULAR_H
#define TECDSA_MODULAR_H

#include "bigint.h"

/* A modulus together with the constants Montgomery multiplication needs.
 * Build it once with modulus_init. */
typedef struct {
  size_t n;                    /* number of limbs */
  limb_t m[BIGINT_MAX_LIMBS];  /* the modulus */
  limb_t r2[BIGINT_MAX_LIMBS]; /* R^2 mod m, where R = 2^(LIMB_BITS * n) */
  limb_t m0inv;                /* -m^-1 mod 2^LIMB_BITS */
} modulus_t;

/* m has n limbs and must be odd and greater than 1. */
void modulus_init(modulus_t* mod, const limb_t* m, size_t n);

/* The functions below take a raw modulus: m has n limbs, m != 0, n <=
 * BIGINT_MAX_LIMBS. Operands a, b must already be < m. r may alias a or b,
 * except in mod_reduce, where r must not alias a. They work for any modulus,
 * odd or even. */

/* r = a mod m, where a has na limbs (any na). r has n limbs. */
void mod_reduce(limb_t* r, const limb_t* a, size_t na, const limb_t* m,
                size_t n);

void mod_add(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n);
void mod_sub(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n);

/* The functions below use Montgomery multiplication, so they need a modulus_t.
 * Operands must be < mod->m. r may alias a or b. */

/* r = a * b mod m. */
void mod_mul(limb_t* r, const limb_t* a, const limb_t* b, const modulus_t* mod);

/* r = a^-1 mod m, computed as a^(m-2). Requires m prime and > 2.
 * For a == 0 it returns 0. r may alias a. */
void mod_inv(limb_t* r, const limb_t* a, const modulus_t* mod);

#endif
