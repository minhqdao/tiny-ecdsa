#include "curve.h"

#include "modular.h"
#include "util.h"

int curve_params_valid(const curve_params* cp) {
  if (!cp || !cp->p || !cp->a || !cp->b || !cp->gx || !cp->gy || !cp->n)
    return 0;
  /* Not NLIMBS(): it would wrap for a huge bytes. */
  return cp->bytes != 0 && cp->bytes <= BIGINT_MAX_LIMBS * LIMB_BYTES;
}

int curve_load(curve_t* c, const curve_params* cp) {
  if (!c || !curve_params_valid(cp)) return 0;

  c->bytes = cp->bytes;
  c->limbs = NLIMBS(cp->bytes);
  c->low_s = cp->low_s;
  bigint_from_bytes(c->p, c->limbs, cp->p, cp->bytes);
  bigint_from_bytes(c->a, c->limbs, cp->a, cp->bytes);
  bigint_from_bytes(c->b, c->limbs, cp->b, cp->bytes);
  bigint_from_bytes(c->gx, c->limbs, cp->gx, cp->bytes);
  bigint_from_bytes(c->gy, c->limbs, cp->gy, cp->bytes);
  bigint_from_bytes(c->order, c->limbs, cp->n, cp->bytes);
  limb_t b2[BIGINT_MAX_LIMBS];
  mod_add(b2, c->b, c->b, c->p, c->limbs);
  mod_add(c->b3, b2, c->b, c->p, c->limbs);
  modulus_init(&c->fp, c->p, c->limbs);
  modulus_init(&c->fn, c->order, c->limbs);
  return 1;
}

int curve_is_on_curve(const curve_t* c, const limb_t* x, const limb_t* y) {
  size_t n = c->limbs;
  limb_t lhs[BIGINT_MAX_LIMBS], rhs[BIGINT_MAX_LIMBS];

  if (bigint_cmp(x, c->p, n) >= 0 || bigint_cmp(y, c->p, n) >= 0) return 0;

  mod_mul(lhs, y, y, &c->fp);       /* y^2 */
  mod_mul(rhs, x, x, &c->fp);       /* x^2 */
  mod_add(rhs, rhs, c->a, c->p, n); /* x^2 + a */
  mod_mul(rhs, rhs, x, &c->fp);     /* x^3 + ax */
  mod_add(rhs, rhs, c->b, c->p, n); /* x^3 + ax + b */
  return bigint_cmp(lhs, rhs, n) == 0;
}

int curve_is_valid_scalar(const curve_t* c, const limb_t* a) {
  int nonzero = !bigint_is_zero(a, c->limbs);
  int below = bigint_cmp(a, c->order, c->limbs) < 0;
  int ok = nonzero & below;      /* no short-circuit: both checks always run */
  ct_declassify(&ok, sizeof ok); /* scalar validity is public data */
  return ok;
}
