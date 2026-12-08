#include <string.h>

#include "modular.h"
#include "test.h"

enum { N = NLIMBS(32) };

static int equals_small(const limb_t* r, limb_t v) {
  if (r[0] != v) return 0;
  for (size_t i = 1; i < N; i++)
    if (r[i] != 0) return 0;
  return 1;
}

static void set_small(limb_t* r, limb_t v) {
  bigint_zero(r, N);
  r[0] = v;
}

static const uint8_t P256_P[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

/* Small modulus: results can be checked by hand. */
static void test_small(void) {
  limb_t m[N], a[N], b[N], r[N], wide[2 * N];
  set_small(m, 97);

  bigint_zero(wide, 2 * N);
  wide[0] = 1000;
  mod_reduce(r, wide, 2 * N, m, N);
  CHECK(equals_small(r, 30)); /* 1000 = 10*97 + 30 */

  set_small(a, 90);
  set_small(b, 20);
  mod_add(r, a, b, m, N);
  CHECK(equals_small(r, 13)); /* 110 - 97 */
  mod_sub(r, b, a, m, N);
  CHECK(equals_small(r, 27)); /* -70 + 97 */
  mod_mul(r, a, b, m, N);
  CHECK(equals_small(r, 54)); /* 1800 = 18*97 + 54 */
}

/* The real P-256 prime: exercises full-width carries and wraparound. */
static void test_p256(void) {
  limb_t p[N], zero[N], one[N], pm1[N], r[N], wide[2 * N];
  bigint_from_bytes(p, N, P256_P, 32);
  bigint_zero(zero, N);
  set_small(one, 1);
  bigint_sub(pm1, p, one, N);

  mod_add(r, pm1, one, p, N);
  CHECK(bigint_cmp(r, zero, N) == 0); /* (p-1) + 1 = 0 */

  mod_sub(r, zero, one, p, N);
  CHECK(bigint_cmp(r, pm1, N) == 0); /* 0 - 1 = p-1 */

  mod_mul(r, pm1, pm1, p, N);
  CHECK(equals_small(r, 1)); /* (-1)^2 = 1 */

  bigint_zero(wide, 2 * N);
  memcpy(wide, p, sizeof p);
  mod_reduce(r, wide, 2 * N, p, N);
  CHECK(bigint_cmp(r, zero, N) == 0); /* p mod p = 0 */
}

static void test_inv_small(void) {
  limb_t m[N], a[N], inv[N], r[N];
  set_small(m, 97);

  set_small(a, 3);
  mod_inv(inv, a, m, N);
  CHECK(equals_small(inv, 65)); /* 3 * 65 = 195 = 2*97 + 1 */

  /* a * a^-1 = 1 for a sample of values, including m-1 */
  for (limb_t v = 1; v <= 16; v++) {
    set_small(a, v);
    mod_inv(inv, a, m, N);
    mod_mul(r, a, inv, m, N);
    CHECK(equals_small(r, 1));
  }
  set_small(a, 96);
  mod_inv(inv, a, m, N);
  CHECK(equals_small(inv, 96)); /* (-1)^-1 = -1 */
}

static void test_inv_p256(void) {
  limb_t p[N], a[N], inv[N], r[N];
  uint8_t pattern[32];
  bigint_from_bytes(p, N, P256_P, 32);

  for (int i = 0; i < 32; i++) pattern[i] = (uint8_t)(i * 7 + 3);
  bigint_from_bytes(a, N, pattern, 32); /* arbitrary value, < p */

  mod_inv(inv, a, p, N);
  mod_mul(r, a, inv, p, N);
  CHECK(equals_small(r, 1)); /* a * a^-1 = 1 */
}

int main(void) {
  test_small();
  test_p256();
  test_inv_small();
  test_inv_p256();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("modular: all tests passed");
  return 0;
}
