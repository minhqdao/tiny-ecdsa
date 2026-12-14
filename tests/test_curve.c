#include <string.h>

#include "curve.h"
#include "test.h"

static void test_bad_params(void) {
  curve_t c, before;
  curve_params bad;
  uint8_t big[BIGINT_MAX_LIMBS * LIMB_BYTES];

  CHECK(!curve_load(&c, NULL));
  CHECK(!curve_load(NULL, &tecdsa_p256));

  bad = tecdsa_p256;
  bad.bytes = 0;
  CHECK(!curve_load(&c, &bad));

  bad = tecdsa_p256;
  bad.bytes = SIZE_MAX; /* NLIMBS() would wrap */
  CHECK(!curve_load(&c, &bad));

  memset(big, 0xFF, sizeof big);
  bad = tecdsa_p256;
  bad.bytes = sizeof big + 1; /* one byte past the largest curve we can hold */
  bad.p = big;
  memset(&c, 0xA5, sizeof c);
  memcpy(&before, &c, sizeof c);
  CHECK(!curve_load(&c, &bad));
  CHECK(memcmp(&c, &before, sizeof c) == 0); /* c is left untouched */

  bad = tecdsa_p256;
  bad.bytes = sizeof big; /* exactly the limit, so it loads */
  bad.p = bad.a = bad.b = bad.gx = bad.gy = bad.n = big;
  CHECK(curve_load(&c, &bad));

  bad = tecdsa_p256;
  bad.n = NULL;
  CHECK(!curve_load(&c, &bad));
}

static void test_p256_points(void) {
  curve_t c;
  limb_t y[BIGINT_MAX_LIMBS];
  size_t n;

  curve_load(&c, &tecdsa_p256);
  n = c.limbs;

  /* Montgomery needs odd moduli. */
  CHECK(c.p[0] & 1);
  CHECK(c.order[0] & 1);

  /* The generator satisfies the curve equation. */
  CHECK(curve_is_on_curve(&c, c.gx, c.gy));

  /* So does its negation (gx, p - gy). */
  bigint_sub(y, c.p, c.gy, n);
  CHECK(curve_is_on_curve(&c, c.gx, y));

  /* A perturbed y is off the curve. */
  bigint_copy(y, c.gy, n);
  y[0] ^= 1;
  CHECK(!curve_is_on_curve(&c, c.gx, y));

  /* Coordinates must be reduced: x = p is rejected. */
  CHECK(!curve_is_on_curve(&c, c.p, c.gy));
}

int main(void) {
  test_bad_params();
  test_p256_points();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("curve: all tests passed");
  return 0;
}
