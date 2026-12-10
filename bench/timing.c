/* Timing sanity check (see `make timing`).
 *
 * Times the same operation on scalars with very different bit patterns. With
 * constant-time code the slowest/fastest ratio stays close to 1. This is a
 * sanity check, not a proof, and timings on a busy machine are noisy, so
 * don't gate CI on it.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "curve.h"
#include "ecdsa.h"
#include "tecdsa.h"

#define PATTERNS 4
#define ROUNDS 5
#define SCALAR_BYTES TECDSA_P256_PRIVATE_KEY_BYTES

typedef void (*op_fn)(const uint8_t* scalar);

static const char* const kNames[PATTERNS] = {"1", "single high bit",
                                             "alternating bits", "mostly ones"};
static uint8_t g_patterns[PATTERNS][SCALAR_BYTES];

static void derive_public_key(const uint8_t* scalar) {
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  tecdsa_pubkey_from_priv(&tecdsa_p256, pub, scalar);
}

/* Full signing path. The nonce comes from the key, so it varies as well. */
static void sign_with_key(const uint8_t* scalar) {
  uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
  uint8_t digest[TECDSA_SHA256_DIGEST_BYTES] = {0x42};
  tecdsa_sign(&tecdsa_p256, sig, scalar, digest, sizeof digest);
}

/* Signing with an explicit nonce, to reach extreme nonces such as 1. */
static void sign_with_nonce(const uint8_t* scalar) {
  curve_t c;
  limb_t d[BIGINT_MAX_LIMBS], k[BIGINT_MAX_LIMBS], e[BIGINT_MAX_LIMBS];
  limb_t r[BIGINT_MAX_LIMBS], s[BIGINT_MAX_LIMBS];
  uint8_t key[SCALAR_BYTES];
  uint8_t digest[TECDSA_SHA256_DIGEST_BYTES] = {0x42};

  memset(key, 0x55, sizeof key);
  curve_load(&c, &tecdsa_p256);
  bigint_from_bytes(d, c.limbs, key, sizeof key);
  bigint_from_bytes(k, c.limbs, scalar, SCALAR_BYTES);
  ecdsa_hash_to_int(&c, e, digest, sizeof digest);
  ecdsa_sign_with_k(&c, r, s, d, k, e);
}

static void run(const char* title, op_fn op) {
  double best[PATTERNS], lo, hi;
  int p, round;

  for (p = 0; p < PATTERNS; p++) best[p] = 1e9;
  for (round = 0; round < ROUNDS; round++) {
    for (p = 0; p < PATTERNS; p++) {
      clock_t start = clock();
      double t;
      op(g_patterns[p]);
      t = (double)(clock() - start) / CLOCKS_PER_SEC;
      if (t < best[p]) best[p] = t;
    }
  }

  printf("%s\n", title);
  lo = hi = best[0];
  for (p = 0; p < PATTERNS; p++) {
    printf("  %-18s %8.1f ms\n", kNames[p], best[p] * 1000.0);
    if (best[p] < lo) lo = best[p];
    if (best[p] > hi) hi = best[p];
  }
  printf("  slowest / fastest = %.3f\n\n", hi / lo);
}

int main(void) {
  memset(g_patterns, 0, sizeof g_patterns);
  g_patterns[0][SCALAR_BYTES - 1] = 1; /* almost all leading zeros */
  g_patterns[1][0] = 0x80;             /* one set bit, at the top  */
  memset(g_patterns[2], 0xAA, SCALAR_BYTES);
  memset(g_patterns[3], 0xFF, SCALAR_BYTES);
  g_patterns[3][0] = 0x7F; /* nearly all bits set      */

  run("public key derivation", derive_public_key);
  run("signing (nonce derived from key)", sign_with_key);
  run("signing (explicit nonce)", sign_with_nonce);
  return 0;
}
