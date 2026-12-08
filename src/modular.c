#include "modular.h"

#include "util.h"

void mod_reduce(limb_t* r, const limb_t* a, size_t na, const limb_t* m,
                size_t n) {
  limb_t t[BIGINT_MAX_LIMBS];
  bigint_zero(r, n);

  /* Feed in the bits of a from most to least significant. Invariant: r < m. */
  for (size_t i = na * LIMB_BITS; i-- > 0;) {
    limb_t bit = (a[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1;
    limb_t top = bigint_shl1(r, r, n, bit); /* r = 2r + bit, now < 2m */
    limb_t borrow = bigint_sub(t, r, m, n); /* t = r - m */
    /* Subtract if the shift overflowed n limbs, or if r >= m. */
    bigint_select(r, t, r, n, top | (borrow ^ 1));
  }
  secure_zero(t, sizeof t);
}

void mod_add(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n) {
  limb_t t[BIGINT_MAX_LIMBS];
  limb_t carry = bigint_add(r, a, b, n);
  limb_t borrow = bigint_sub(t, r, m, n);
  bigint_select(r, t, r, n, carry | (borrow ^ 1));
  secure_zero(t, sizeof t);
}

void mod_sub(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n) {
  limb_t t[BIGINT_MAX_LIMBS];
  limb_t borrow = bigint_sub(r, a, b, n); /* wrapped around if a < b */
  bigint_add(t, r, m, n);                 /* wrapped value + m is the answer */
  bigint_select(r, t, r, n, borrow);
  secure_zero(t, sizeof t);
}

void mod_mul(limb_t* r, const limb_t* a, const limb_t* b, const limb_t* m,
             size_t n) {
  limb_t t[2 * BIGINT_MAX_LIMBS];
  bigint_mul(t, a, b, n);
  mod_reduce(r, t, 2 * n, m, n);
  secure_zero(t, sizeof t);
}

void mod_inv(limb_t* r, const limb_t* a, const limb_t* m, size_t n) {
  limb_t e[BIGINT_MAX_LIMBS], two[BIGINT_MAX_LIMBS];
  limb_t acc[BIGINT_MAX_LIMBS], t[BIGINT_MAX_LIMBS];

  bigint_zero(two, n);
  two[0] = 2;
  bigint_sub(e, m, two, n); /* e = m - 2 */

  bigint_zero(acc, n);
  acc[0] = 1; /* acc = 1 */

  /* Left-to-right square-and-multiply over every bit of e. */
  for (size_t i = n * LIMB_BITS; i-- > 0;) {
    mod_mul(acc, acc, acc, m, n); /* acc = acc^2 */
    mod_mul(t, acc, a, m, n);     /* t   = acc * a */
    limb_t bit = (e[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1;
    bigint_select(acc, t, acc, n, bit);
  }
  bigint_copy(r, acc, n);
  secure_zero(acc, sizeof acc);
  secure_zero(t, sizeof t);
}
