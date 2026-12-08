#include "ec.h"

#include "modular.h"

#define MAXL BIGINT_MAX_LIMBS

static void set_one(limb_t* r, size_t n) {
  bigint_zero(r, n);
  r[0] = 1;
}

void ec_set_infinity(const curve_t* c, ec_point* r) {
  set_one(r->x, c->limbs);
  set_one(r->y, c->limbs);
  bigint_zero(r->z, c->limbs);
}

int ec_is_infinity(const curve_t* c, const ec_point* p) {
  limb_t acc = 0;
  for (size_t i = 0; i < c->limbs; i++) acc |= p->z[i];
  return acc == 0;
}

void ec_from_affine(const curve_t* c, ec_point* r, const limb_t* x,
                    const limb_t* y) {
  bigint_copy(r->x, x, c->limbs);
  bigint_copy(r->y, y, c->limbs);
  set_one(r->z, c->limbs);
}

int ec_to_affine(const curve_t* c, limb_t* x, limb_t* y, const ec_point* p) {
  size_t n = c->limbs;
  limb_t zi[MAXL], zi2[MAXL], zi3[MAXL];

  if (ec_is_infinity(c, p)) return 0;
  mod_inv(zi, p->z, c->p, n);
  mod_mul(zi2, zi, zi, c->p, n);
  mod_mul(zi3, zi2, zi, c->p, n);
  mod_mul(x, p->x, zi2, c->p, n); /* x = X / Z^2 */
  mod_mul(y, p->y, zi3, c->p, n); /* y = Y / Z^3 */
  return 1;
}

void ec_double(const curve_t* c, ec_point* r, const ec_point* p) {
  size_t n = c->limbs;
  const limb_t* m = c->p;
  limb_t yy[MAXL], s[MAXL], mm[MAXL], t[MAXL];
  ec_point o;

  mod_mul(yy, p->y, p->y, m, n); /* Y^2 */
  mod_mul(s, p->x, yy, m, n);
  mod_add(s, s, s, m, n);
  mod_add(s, s, s, m, n); /* S = 4 X Y^2 */

  mod_mul(mm, p->x, p->x, m, n);
  mod_add(t, mm, mm, m, n);
  mod_add(mm, t, mm, m, n); /* 3 X^2 */
  mod_mul(t, p->z, p->z, m, n);
  mod_mul(t, t, t, m, n);    /* Z^4 */
  mod_mul(t, t, c->a, m, n); /* a Z^4 */
  mod_add(mm, mm, t, m, n);  /* M = 3 X^2 + a Z^4 */

  mod_mul(o.x, mm, mm, m, n);
  mod_sub(o.x, o.x, s, m, n);
  mod_sub(o.x, o.x, s, m, n); /* X3 = M^2 - 2S */

  mod_mul(yy, yy, yy, m, n); /* Y^4 */
  mod_add(yy, yy, yy, m, n);
  mod_add(yy, yy, yy, m, n);
  mod_add(yy, yy, yy, m, n); /* 8 Y^4 */
  mod_sub(o.y, s, o.x, m, n);
  mod_mul(o.y, mm, o.y, m, n);
  mod_sub(o.y, o.y, yy, m, n); /* Y3 = M (S - X3) - 8 Y^4 */

  mod_mul(o.z, p->y, p->z, m, n);
  mod_add(o.z, o.z, o.z, m, n); /* Z3 = 2 Y Z */

  *r = o;
}

void ec_add(const curve_t* c, ec_point* r, const ec_point* p,
            const ec_point* q) {
  size_t n = c->limbs;
  const limb_t* m = c->p;
  limb_t z1z1[MAXL], z2z2[MAXL], u1[MAXL], u2[MAXL], s1[MAXL], s2[MAXL];
  limb_t h[MAXL], rr[MAXL], hh[MAXL], hhh[MAXL], v[MAXL];
  ec_point o;

  if (ec_is_infinity(c, p)) {
    *r = *q;
    return;
  }
  if (ec_is_infinity(c, q)) {
    *r = *p;
    return;
  }

  mod_mul(z1z1, p->z, p->z, m, n);
  mod_mul(z2z2, q->z, q->z, m, n);
  mod_mul(u1, p->x, z2z2, m, n); /* U1 = X1 Z2^2 */
  mod_mul(u2, q->x, z1z1, m, n); /* U2 = X2 Z1^2 */
  mod_mul(s1, p->y, q->z, m, n);
  mod_mul(s1, s1, z2z2, m, n); /* S1 = Y1 Z2^3 */
  mod_mul(s2, q->y, p->z, m, n);
  mod_mul(s2, s2, z1z1, m, n); /* S2 = Y2 Z1^3 */

  if (bigint_cmp(u1, u2, n) == 0) {
    if (bigint_cmp(s1, s2, n) == 0)
      ec_double(c, r, p); /* P == Q */
    else
      ec_set_infinity(c, r); /* P == -Q */
    return;
  }

  mod_sub(h, u2, u1, m, n);  /* H = U2 - U1 */
  mod_sub(rr, s2, s1, m, n); /* R = S2 - S1 */
  mod_mul(hh, h, h, m, n);
  mod_mul(hhh, h, hh, m, n);
  mod_mul(v, u1, hh, m, n); /* V = U1 H^2 */

  mod_mul(o.x, rr, rr, m, n);
  mod_sub(o.x, o.x, hhh, m, n);
  mod_sub(o.x, o.x, v, m, n);
  mod_sub(o.x, o.x, v, m, n); /* X3 = R^2 - H^3 - 2V */

  mod_sub(o.y, v, o.x, m, n);
  mod_mul(o.y, rr, o.y, m, n);
  mod_mul(s1, s1, hhh, m, n);
  mod_sub(o.y, o.y, s1, m, n); /* Y3 = R (V - X3) - S1 H^3 */

  mod_mul(o.z, p->z, q->z, m, n);
  mod_mul(o.z, o.z, h, m, n); /* Z3 = H Z1 Z2 */

  *r = o;
}

void ec_mul(const curve_t* c, ec_point* r, const limb_t* k, const ec_point* p) {
  ec_point acc;
  ec_set_infinity(c, &acc);

  /* Left-to-right double-and-add. */
  for (size_t i = c->limbs * LIMB_BITS; i-- > 0;) {
    ec_double(c, &acc, &acc);
    if ((k[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1) ec_add(c, &acc, &acc, p);
  }
  *r = acc;
}
