#include <string.h>

#include "modular.h"
#include "test.h"

enum { N = NLIMBS(32) };

static const uint8_t P256_P[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static const uint8_t P256_N[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17,
    0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51};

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

/* Small modulus: results can be checked by hand. */
static void test_small(void) {
  limb_t m[N], a[N], b[N], r[N], wide[2 * N];
  modulus_t mod;
  set_small(m, 97);
  modulus_init(&mod, m, N);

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
  mod_mul(r, a, b, &mod);
  CHECK(equals_small(r, 54)); /* 1800 = 18*97 + 54 */
}

/* The real P-256 prime: exercises full-width carries and wraparound. */
static void test_p256(void) {
  limb_t p[N], zero[N], one[N], pm1[N], r[N], wide[2 * N];
  modulus_t mod;
  bigint_from_bytes(p, N, P256_P, 32);
  modulus_init(&mod, p, N);
  bigint_zero(zero, N);
  set_small(one, 1);
  bigint_sub(pm1, p, one, N);

  mod_add(r, pm1, one, p, N);
  CHECK(bigint_cmp(r, zero, N) == 0); /* (p-1) + 1 = 0 */

  mod_sub(r, zero, one, p, N);
  CHECK(bigint_cmp(r, pm1, N) == 0); /* 0 - 1 = p-1 */

  mod_mul(r, pm1, pm1, &mod);
  CHECK(equals_small(r, 1)); /* (-1)^2 = 1 */

  bigint_zero(wide, 2 * N);
  memcpy(wide, p, sizeof p);
  mod_reduce(r, wide, 2 * N, p, N);
  CHECK(bigint_cmp(r, zero, N) == 0); /* p mod p = 0 */
}

static void test_inv_small(void) {
  limb_t m[N], a[N], inv[N], r[N];
  modulus_t mod;
  set_small(m, 97);
  modulus_init(&mod, m, N);

  set_small(a, 3);
  mod_inv(inv, a, &mod);
  CHECK(equals_small(inv, 65)); /* 3 * 65 = 195 = 2*97 + 1 */

  set_small(a, 3);
  mod_inv(a, a, &mod); /* r may alias a */
  CHECK(equals_small(a, 65));

  set_small(a, 0);
  mod_inv(inv, a, &mod);
  CHECK(bigint_is_zero(inv, N)); /* documented convention: 0^-1 = 0 */

  /* a * a^-1 = 1 for a sample of values, including m-1 */
  for (limb_t v = 1; v <= 16; v++) {
    set_small(a, v);
    mod_inv(inv, a, &mod);
    mod_mul(r, a, inv, &mod);
    CHECK(equals_small(r, 1));
  }
  set_small(a, 96);
  mod_inv(inv, a, &mod);
  CHECK(equals_small(inv, 96)); /* (-1)^-1 = -1 */
}

static void test_inv_p256(void) {
  limb_t p[N], a[N], inv[N], r[N];
  modulus_t mod;
  uint8_t pattern[32];
  bigint_from_bytes(p, N, P256_P, 32);
  modulus_init(&mod, p, N);

  for (int i = 0; i < 32; i++) pattern[i] = (uint8_t)(i * 7 + 3);
  bigint_from_bytes(a, N, pattern, 32); /* arbitrary value, < p */

  mod_inv(inv, a, &mod);
  mod_mul(r, a, inv, &mod);
  CHECK(equals_small(r, 1)); /* a * a^-1 = 1 */
}

/* --- Montgomery multiplication against the slow, obviously correct method ---
 */

static limb_t rng_state = 0x12345678u;

static limb_t next_limb(void) { /* xorshift32: deterministic test data */
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 17;
  rng_state ^= rng_state << 5;
  return rng_state;
}

/* A pseudo-random value below m. */
static void random_below(limb_t* r, const limb_t* m, size_t n) {
  limb_t raw[BIGINT_MAX_LIMBS];
  for (size_t i = 0; i < n; i++) raw[i] = next_limb();
  mod_reduce(r, raw, n, m, n);
}

/* mod_mul must agree with full multiplication followed by bit-by-bit reduction.
 */
static void check_mul_against_reference(const limb_t* m, size_t n, int rounds) {
  modulus_t mod;
  limb_t a[BIGINT_MAX_LIMBS], b[BIGINT_MAX_LIMBS], r[BIGINT_MAX_LIMBS];
  limb_t t[BIGINT_MAX_LIMBS];
  limb_t ref[BIGINT_MAX_LIMBS], wide[2 * BIGINT_MAX_LIMBS];
  limb_t edge[4][BIGINT_MAX_LIMBS];
  limb_t one[BIGINT_MAX_LIMBS];

  modulus_init(&mod, m, n);

  /* edge values: 0, 1, m - 1, m - 2 */
  bigint_zero(one, n);
  one[0] = 1;
  bigint_zero(edge[0], n);
  bigint_copy(edge[1], one, n);
  bigint_sub(edge[2], m, one, n);
  bigint_sub(edge[3], edge[2], one, n);

  for (int i = 0; i < 4; i++) {
    for (int j = 0; j < 4; j++) {
      bigint_mul(wide, edge[i], edge[j], n);
      mod_reduce(ref, wide, 2 * n, m, n);
      mod_mul(r, edge[i], edge[j], &mod);
      CHECK(bigint_cmp(r, ref, n) == 0);
    }
  }
  for (int i = 0; i < rounds; i++) {
    random_below(a, m, n);
    random_below(b, m, n);
    bigint_mul(wide, a, b, n);
    mod_reduce(ref, wide, 2 * n, m, n);
    mod_mul(r, a, b, &mod);
    CHECK(bigint_cmp(r, ref, n) == 0);

    bigint_copy(t, a, n); /* r may alias either input */
    mod_mul(t, t, b, &mod);
    CHECK(bigint_cmp(t, ref, n) == 0);

    bigint_copy(t, b, n);
    mod_mul(t, a, t, &mod);
    CHECK(bigint_cmp(t, ref, n) == 0);

    bigint_copy(t, a, n); /* r == a == b: squaring */
    mod_mul(t, t, t, &mod);
    bigint_mul(wide, a, a, n);
    mod_reduce(r, wide, 2 * n, m, n);
    CHECK(bigint_cmp(t, r, n) == 0);
  }
}

static void test_mul_reference(void) {
  limb_t p[N], order[N], m[3], tiny[1];

  bigint_from_bytes(p, N, P256_P, 32);
  bigint_from_bytes(order, N, P256_N, 32);
  check_mul_against_reference(p, N, 200);
  check_mul_against_reference(order, N, 200);

  /* other sizes and moduli that are odd but not prime: 1 limb, 3 limbs */
  tiny[0] = 4294967291u; /* 2^32 - 5 */
  check_mul_against_reference(tiny, 1, 100);
  m[0] = 0xFFFFFFEFu;
  m[1] = 0xFFFFFFFFu;
  m[2] = 0xFFFFFFFFu; /* 2^96 - 17 */
  check_mul_against_reference(m, 3, 100);
  m[0] = 0x00000001u;
  m[1] = 0x80000000u;
  m[2] = 0x00000003u; /* an odd modulus with a small top limb */
  check_mul_against_reference(m, 3, 100);
}

static void test_inv_order(void) {
  limb_t order[N], a[N], inv[N], r[N];
  modulus_t mod;
  bigint_from_bytes(order, N, P256_N, 32);
  modulus_init(&mod, order, N);

  for (int i = 0; i < 10; i++) {
    random_below(a, order, N);
    if (bigint_is_zero(a, N)) continue;
    mod_inv(inv, a, &mod);
    mod_mul(r, a, inv, &mod);
    CHECK(equals_small(r, 1));
  }
}

int main(void) {
  test_small();
  test_p256();
  test_inv_small();
  test_inv_p256();
  test_mul_reference();
  test_inv_order();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("modular: all tests passed");
  return 0;
}
