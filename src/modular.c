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

void modulus_init(modulus_t* mod, const limb_t* m, size_t n) {
  /* inv = m^-1 mod 2^LIMB_BITS by Newton's iteration. For odd m[0] it starts
   * correct to 3 bits, and every step doubles that. */
  limb_t inv = m[0];
  for (int i = 0; i < 5; i++) inv *= 2 - m[0] * inv;

  mod->n = n;
  bigint_zero(mod->m, BIGINT_MAX_LIMBS);
  bigint_copy(mod->m, m, n);
  mod->m0inv = (limb_t)0 - inv;

  /* R^2 mod m: start from 1 and double it 2 * n * LIMB_BITS times. */
  bigint_zero(mod->r2, BIGINT_MAX_LIMBS);
  mod->r2[0] = 1;
  for (size_t i = 0; i < 2 * n * LIMB_BITS; i++)
    mod_add(mod->r2, mod->r2, mod->r2, m, n);
}

/* r = a * b / R mod m (Montgomery product, "CIOS" method). Fixed loop counts
 * and no branches on the data. Requires a, b < m. */
static void mont_mul(limb_t* r, const limb_t* a, const limb_t* b,
                     const modulus_t* mod) {
  size_t n = mod->n;
  const limb_t* m = mod->m;
  limb_t t[BIGINT_MAX_LIMBS + 2], u[BIGINT_MAX_LIMBS];
  limb_t borrow;

  for (size_t i = 0; i < n + 2; i++) t[i] = 0;

  for (size_t i = 0; i < n; i++) {
    dlimb_t c = 0;
    limb_t q;

    /* t += a * b[i] */
    for (size_t j = 0; j < n; j++) {
      c += (dlimb_t)a[j] * b[i] + t[j];
      t[j] = (limb_t)c;
      c >>= LIMB_BITS;
    }
    c += t[n];
    t[n] = (limb_t)c;
    t[n + 1] = (limb_t)(c >> LIMB_BITS);

    /* t = (t + q * m) / 2^LIMB_BITS, where q makes the lowest limb vanish. */
    q = t[0] * mod->m0inv;
    c = ((dlimb_t)q * m[0] + t[0]) >> LIMB_BITS;
    for (size_t j = 1; j < n; j++) {
      c += (dlimb_t)q * m[j] + t[j];
      t[j - 1] = (limb_t)c;
      c >>= LIMB_BITS;
    }
    c += t[n];
    t[n - 1] = (limb_t)c;
    t[n] = t[n + 1] + (limb_t)(c >> LIMB_BITS);
  }

  /* Now t < 2m: subtract m once if t >= m. */
  borrow = bigint_sub(u, t, m, n);
  bigint_select(r, u, t, n, t[n] | (borrow ^ 1));
  secure_zero(t, sizeof t);
  secure_zero(u, sizeof u);
}

void mod_mul(limb_t* r, const limb_t* a, const limb_t* b,
             const modulus_t* mod) {
  limb_t t[BIGINT_MAX_LIMBS];
  mont_mul(t, a, b, mod);       /* a * b / R */
  mont_mul(r, t, mod->r2, mod); /* times R^2 / R, which leaves a * b */
  secure_zero(t, sizeof t);
}

void mod_inv(limb_t* r, const limb_t* a, const modulus_t* mod) {
  size_t n = mod->n;
  limb_t e[BIGINT_MAX_LIMBS], one[BIGINT_MAX_LIMBS], am[BIGINT_MAX_LIMBS];
  limb_t acc[BIGINT_MAX_LIMBS], t[BIGINT_MAX_LIMBS];

  bigint_zero(one, n);
  one[0] = 1;
  bigint_zero(t, n);
  t[0] = 2;
  bigint_sub(e, mod->m, t, n); /* e = m - 2, which is public */

  /* Work in Montgomery form (x * R mod m) so each step is a single product. */
  mont_mul(am, a, mod->r2, mod);    /* a in Montgomery form */
  mont_mul(acc, one, mod->r2, mod); /* 1 in Montgomery form */

  /* Left-to-right square-and-multiply over every bit of e. */
  for (size_t i = n * LIMB_BITS; i-- > 0;) {
    limb_t bit = (e[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1;
    mont_mul(acc, acc, acc, mod);
    mont_mul(t, acc, am, mod);
    bigint_select(acc, t, acc, n, bit);
  }
  mont_mul(r, acc, one, mod); /* back out of Montgomery form */

  secure_zero(am, sizeof am);
  secure_zero(acc, sizeof acc);
  secure_zero(t, sizeof t);
}
