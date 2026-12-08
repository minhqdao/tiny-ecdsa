#include "ec.h"
#include "test.h"

#define M BIGINT_MAX_LIMBS

static curve_t c;

static int affine_eq(const ec_point* a, const ec_point* b) {
  limb_t ax[M], ay[M], bx[M], by[M];
  int ia = ec_to_affine(&c, ax, ay, a);
  int ib = ec_to_affine(&c, bx, by, b);
  if (!ia || !ib) return ia == ib;
  return bigint_cmp(ax, bx, c.limbs) == 0 && bigint_cmp(ay, by, c.limbs) == 0;
}

static void mul_small(ec_point* r, limb_t k, const ec_point* p) {
  limb_t kk[M];
  bigint_zero(kk, c.limbs);
  kk[0] = k;
  ec_mul(&c, r, kk, p);
}

static int on_curve(const ec_point* p) {
  limb_t x[M], y[M];
  return ec_to_affine(&c, x, y, p) && curve_is_on_curve(&c, x, y);
}

/* 2G for P-256 from the published test vectors. If ONLY this test fails,
 * suspect a typo in these bytes; check them against the standard. */
static const uint8_t G2X[32] = {0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E,
                                0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A, 0xC3,
                                0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35,
                                0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66, 0x99, 0x78};
static const uint8_t G2Y[32] = {0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40,
                                0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74, 0x30, 0xDB,
                                0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29,
                                0x9E, 0x04, 0xB7, 0x9D, 0x22, 0x78, 0x73, 0xD1};

static void test_double_vector(void) {
  ec_point g, r;
  limb_t x[M], y[M], ex[M], ey[M];

  ec_from_affine(&c, &g, c.gx, c.gy);
  ec_double(&c, &r, &g);
  CHECK(ec_to_affine(&c, x, y, &r));

  bigint_from_bytes(ex, c.limbs, G2X, 32);
  bigint_from_bytes(ey, c.limbs, G2Y, 32);
  CHECK(bigint_cmp(x, ex, c.limbs) == 0);
  CHECK(bigint_cmp(y, ey, c.limbs) == 0);
}

static void test_consistency(void) {
  ec_point g, g2, g3, g5, g6, t;
  ec_from_affine(&c, &g, c.gx, c.gy);

  mul_small(&g2, 2, &g);
  mul_small(&g3, 3, &g);
  mul_small(&g5, 5, &g);
  mul_small(&g6, 6, &g);
  CHECK(on_curve(&g2) && on_curve(&g3) && on_curve(&g5) && on_curve(&g6));

  ec_add(&c, &t, &g2, &g);
  CHECK(affine_eq(&t, &g3)); /* 2G + G  = 3G */
  ec_add(&c, &t, &g2, &g3);
  CHECK(affine_eq(&t, &g5)); /* 2G + 3G = 5G */
  ec_add(&c, &t, &g3, &g3);
  CHECK(affine_eq(&t, &g6)); /* 3G + 3G = 6G (doubling path) */
  ec_double(&c, &t, &g3);
  CHECK(affine_eq(&t, &g6));
  mul_small(&t, 2, &g3);
  CHECK(affine_eq(&t, &g6)); /* 2(3G) = 6G */
  mul_small(&t, 3, &g2);
  CHECK(affine_eq(&t, &g6)); /* 3(2G) = 6G */
}

static void test_infinity(void) {
  ec_point g, o, neg_g, t;
  limb_t y[M];

  ec_from_affine(&c, &g, c.gx, c.gy);
  ec_set_infinity(&c, &o);

  ec_add(&c, &t, &o, &g);
  CHECK(affine_eq(&t, &g)); /* O + G = G */
  ec_add(&c, &t, &g, &o);
  CHECK(affine_eq(&t, &g)); /* G + O = G */
  ec_double(&c, &t, &o);
  CHECK(ec_is_infinity(&c, &t));

  bigint_sub(y, c.p, c.gy, c.limbs); /* -G = (gx, p - gy) */
  ec_from_affine(&c, &neg_g, c.gx, y);
  ec_add(&c, &t, &g, &neg_g);
  CHECK(ec_is_infinity(&c, &t)); /* G + (-G) = O */
}

/* Validates the group order constant and the whole stack end to end. */
static void test_order(void) {
  ec_point g, r, neg_g;
  limb_t nm1[M], one[M], y[M];

  ec_from_affine(&c, &g, c.gx, c.gy);

  ec_mul(&c, &r, c.order, &g);
  CHECK(ec_is_infinity(&c, &r)); /* n G = O */

  bigint_zero(one, c.limbs);
  one[0] = 1;
  bigint_sub(nm1, c.order, one, c.limbs);
  ec_mul(&c, &r, nm1, &g);
  bigint_sub(y, c.p, c.gy, c.limbs);
  ec_from_affine(&c, &neg_g, c.gx, y);
  CHECK(affine_eq(&r, &neg_g)); /* (n-1) G = -G */
}

static void test_edge_cases(void) {
  ec_point g, o, r;
  limb_t zero[M], one[M];

  ec_from_affine(&c, &g, c.gx, c.gy);
  ec_set_infinity(&c, &o);
  bigint_zero(zero, c.limbs);
  bigint_zero(one, c.limbs);
  one[0] = 1;

  ec_mul(&c, &r, zero, &g);
  CHECK(ec_is_infinity(&c, &r)); /* 0 * G = O */
  ec_mul(&c, &r, one, &g);
  CHECK(affine_eq(&r, &g)); /* 1 * G = G */
  mul_small(&r, 7, &o);
  CHECK(ec_is_infinity(&c, &r)); /* 7 * O = O */
  ec_add(&c, &r, &o, &o);
  CHECK(ec_is_infinity(&c, &r)); /* O + O = O */

  ec_add(&c, &r, &g, &g); /* G + G = 2G */
  mul_small(&o, 2, &g);
  CHECK(affine_eq(&r, &o));
}

int main(void) {
  curve_load(&c, &tecdsa_p256);
  test_double_vector();
  test_consistency();
  test_infinity();
  test_order();
  test_edge_cases();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("ec: all tests passed");
  return 0;
}
