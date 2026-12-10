#include "ec.h"

#include "modular.h"
#include "util.h"

#define MAXL BIGINT_MAX_LIMBS

#define MUL(r, a, b) mod_mul(r, a, b, m, n)
#define ADD(r, a, b) mod_add(r, a, b, m, n)
#define SUB(r, a, b) mod_sub(r, a, b, m, n)

static void set_one(limb_t* r, size_t n) {
  bigint_zero(r, n);
  r[0] = 1;
}

void ec_set_infinity(const curve_t* c, ec_point* r) {
  bigint_zero(r->x, c->limbs);
  set_one(r->y, c->limbs);
  bigint_zero(r->z, c->limbs);
}

int ec_is_infinity(const curve_t* c, const ec_point* p) {
  return bigint_is_zero(p->z, c->limbs);
}

void ec_from_affine(const curve_t* c, ec_point* r, const limb_t* x,
                    const limb_t* y) {
  bigint_copy(r->x, x, c->limbs);
  bigint_copy(r->y, y, c->limbs);
  set_one(r->z, c->limbs);
}

int ec_to_affine(const curve_t* c, limb_t* x, limb_t* y, const ec_point* p) {
  size_t n = c->limbs;
  const limb_t* m = c->p;
  limb_t zi[MAXL];

  int inf = ec_is_infinity(c, p);
  ct_declassify(&inf, sizeof inf); /* infinity only happens for a zero scalar */
  if (inf) return 0;

  mod_inv(zi, p->z, m, n);
  MUL(x, p->x, zi); /* x = X / Z */
  MUL(y, p->y, zi); /* y = Y / Z */
  secure_zero(zi, sizeof zi);
  return 1;
}

/* Complete addition, general a: Algorithm 1 of Renes, Costello, Batina,
 * "Complete addition formulas for prime order elliptic curves" (2015).
 * Curve: Y^2 Z = X^3 + a X Z^2 + b Z^3, with b3 = 3b. */
void ec_add(const curve_t* c, ec_point* r, const ec_point* p,
            const ec_point* q) {
  size_t n = c->limbs;
  const limb_t* m = c->p;
  limb_t t0[MAXL], t1[MAXL], t2[MAXL], t3[MAXL], t4[MAXL], t5[MAXL];
  ec_point o; /* (X3, Y3, Z3); lets r alias p or q */

  MUL(t0, p->x, q->x);  /*  1 */
  MUL(t1, p->y, q->y);  /*  2 */
  MUL(t2, p->z, q->z);  /*  3 */
  ADD(t3, p->x, p->y);  /*  4 */
  ADD(t4, q->x, q->y);  /*  5 */
  MUL(t3, t3, t4);      /*  6 */
  ADD(t4, t0, t1);      /*  7 */
  SUB(t3, t3, t4);      /*  8 */
  ADD(t4, p->x, p->z);  /*  9 */
  ADD(t5, q->x, q->z);  /* 10 */
  MUL(t4, t4, t5);      /* 11 */
  ADD(t5, t0, t2);      /* 12 */
  SUB(t4, t4, t5);      /* 13 */
  ADD(t5, p->y, p->z);  /* 14 */
  ADD(o.x, q->y, q->z); /* 15 */
  MUL(t5, t5, o.x);     /* 16 */
  ADD(o.x, t1, t2);     /* 17 */
  SUB(t5, t5, o.x);     /* 18 */
  MUL(o.z, c->a, t4);   /* 19 */
  MUL(o.x, c->b3, t2);  /* 20 */
  ADD(o.z, o.x, o.z);   /* 21 */
  SUB(o.x, t1, o.z);    /* 22 */
  ADD(o.z, t1, o.z);    /* 23 */
  MUL(o.y, o.x, o.z);   /* 24 */
  ADD(t1, t0, t0);      /* 25 */
  ADD(t1, t1, t0);      /* 26 */
  MUL(t2, c->a, t2);    /* 27 */
  MUL(t4, c->b3, t4);   /* 28 */
  ADD(t1, t1, t2);      /* 29 */
  SUB(t2, t0, t2);      /* 30 */
  MUL(t2, c->a, t2);    /* 31 */
  ADD(t4, t4, t2);      /* 32 */
  MUL(t0, t1, t4);      /* 33 */
  ADD(o.y, o.y, t0);    /* 34 */
  MUL(t0, t5, t4);      /* 35 */
  MUL(o.x, t3, o.x);    /* 36 */
  SUB(o.x, o.x, t0);    /* 37 */
  MUL(t0, t3, t1);      /* 38 */
  MUL(o.z, t5, o.z);    /* 39 */
  ADD(o.z, o.z, t0);    /* 40 */

  *r = o;
  secure_zero(&o, sizeof o);
  secure_zero(t0, sizeof t0);
  secure_zero(t1, sizeof t1);
  secure_zero(t2, sizeof t2);
  secure_zero(t3, sizeof t3);
  secure_zero(t4, sizeof t4);
  secure_zero(t5, sizeof t5);
}

void ec_double(const curve_t* c, ec_point* r, const ec_point* p) {
  ec_add(c, r, p, p); /* complete: P + P just works */
}

/* r = a if take == 1, else b. */
static void ec_select(const curve_t* c, ec_point* r, const ec_point* a,
                      const ec_point* b, limb_t take) {
  bigint_select(r->x, a->x, b->x, c->limbs, take);
  bigint_select(r->y, a->y, b->y, c->limbs, take);
  bigint_select(r->z, a->z, b->z, c->limbs, take);
}

void ec_mul(const curve_t* c, ec_point* r, const limb_t* k, const ec_point* p) {
  ec_point acc, sum;
  ec_set_infinity(c, &acc);

  /* Double-and-add-always: every bit does one double and one add; the bit
   * only chooses which result to keep. The loop count is fixed by the
   * limb count, so leading zeros cost the same as any other bit. */
  for (size_t i = c->limbs * LIMB_BITS; i-- > 0;) {
    limb_t bit = (k[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1;
    ec_double(c, &acc, &acc);
    ec_add(c, &sum, &acc, p);
    ec_select(c, &acc, &sum, &acc, bit);
  }
  *r = acc;
  secure_zero(&acc, sizeof acc);
  secure_zero(&sum, sizeof sum);
}

#undef MUL
#undef ADD
#undef SUB
