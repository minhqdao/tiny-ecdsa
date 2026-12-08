#include "curve.h"
#include "test.h"

static void test_p256_points(void) {
  curve_t c;
  limb_t y[BIGINT_MAX_LIMBS];
  size_t n;

  curve_load(&c, &tecdsa_p256);
  n = c.limbs;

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
  test_p256_points();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("curve: all tests passed");
  return 0;
}
