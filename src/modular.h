#ifndef TECDSA_MODULAR_H
#define TECDSA_MODULAR_H

#include "bigint.h"

/* All functions: m has n limbs, m != 0, n <= BIGINT_MAX_LIMBS.
 * Operands a, b must already be < m. r may alias a or b,
 * except in mod_reduce, where r must not alias a. */

/* r = a mod m, where a has na limbs (any na). r has n limbs. */
void mod_reduce(limb_t* r, const limb_t* a, size_t na, const limb_t* m,
                size_t n);

void mod_add(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n);
void mod_sub(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n);
void mod_mul(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n);

/* r = a^-1 mod m, computed as a^(m-2). Requires m prime, m > 2, 0 < a < m.
 * (For a == 0 it returns 0.) r may alias a. */
void mod_inv(limb_t* r, const limb_t* a, const limb_t* m, size_t n);

#endif
