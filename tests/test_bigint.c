#include <stdio.h>
#include <string.h>

#include "bigint.h"
#include "test.h"

enum { N = NLIMBS(32) }; /* 8 limbs: 256 bits */

static void test_bytes_roundtrip(void) {
  uint8_t in[32], out[32];
  limb_t a[N];
  for (int i = 0; i < 32; i++) in[i] = (uint8_t)(i + 1);

  bigint_from_bytes(a, N, in, 32);
  CHECK(a[0] == 0x1D1E1F20u); /* least significant limb: last 4 bytes */
  CHECK(a[N - 1] == 0x01020304u);

  bigint_to_bytes(out, 32, a, N);
  CHECK(memcmp(in, out, 32) == 0);
}

static void test_cmp(void) {
  limb_t zero[N], one[N];
  bigint_zero(zero, N);
  bigint_zero(one, N);
  one[0] = 1;

  CHECK(bigint_cmp(one, zero, N) == 1);
  CHECK(bigint_cmp(zero, one, N) == -1);
  CHECK(bigint_cmp(one, one, N) == 0);
}

static void test_add_sub(void) {
  limb_t zero[N], one[N], max[N], r[N];
  bigint_zero(zero, N);
  bigint_zero(one, N);
  one[0] = 1;
  for (size_t i = 0; i < N; i++) max[i] = ~(limb_t)0;

  /* 2^256 - 1 + 1 wraps to 0 with carry, rippling through all limbs */
  CHECK(bigint_add(r, max, one, N) == 1);
  CHECK(bigint_cmp(r, zero, N) == 0);

  /* 0 - 1 wraps to 2^256 - 1 with borrow */
  CHECK(bigint_sub(r, zero, one, N) == 1);
  CHECK(bigint_cmp(r, max, N) == 0);

  /* no carry, no borrow in the ordinary case */
  CHECK(bigint_add(r, one, one, N) == 0);
  CHECK(r[0] == 2);
  CHECK(bigint_sub(r, r, one, N) == 0);
  CHECK(bigint_cmp(r, one, N) == 0);
}

static void test_mul(void) {
  limb_t a[N], b[N], r[2 * N];

  /* 0x10000 * 0x10000 = 2^32: carry into the second limb */
  bigint_zero(a, N);
  bigint_zero(b, N);
  a[0] = 0x10000u;
  b[0] = 0x10000u;
  bigint_mul(r, a, b, N);
  CHECK(r[0] == 0 && r[1] == 1);
  for (size_t i = 2; i < 2 * N; i++) CHECK(r[i] == 0);

  /* (2^256 - 1)^2 = (2^256 - 2) * 2^256 + 1 */
  for (size_t i = 0; i < N; i++) a[i] = b[i] = ~(limb_t)0;
  bigint_mul(r, a, b, N);
  CHECK(r[0] == 1);
  for (size_t i = 1; i < N; i++) CHECK(r[i] == 0);
  CHECK(r[N] == ~(limb_t)0 - 1);
  for (size_t i = N + 1; i < 2 * N; i++) CHECK(r[i] == ~(limb_t)0);
}

static void test_shr_bitlen(void) {
  limb_t a[N], r[N];
  bigint_zero(a, N);
  CHECK(bigint_bitlen(a, N) == 0);
  a[0] = 1;
  CHECK(bigint_bitlen(a, N) == 1);

  a[0] = 0x80000000u;
  a[1] = 1; /* 2^32 + 2^31 */
  CHECK(bigint_bitlen(a, N) == 33);
  bigint_shr(r, a, N, 4); /* 0x18000000 */
  CHECK(r[0] == 0x18000000u && r[1] == 0);
}

int main(void) {
  test_bytes_roundtrip();
  test_cmp();
  test_add_sub();
  test_mul();
  test_shr_bitlen();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("bigint: all tests passed");
  return 0;
}
