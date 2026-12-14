#include <stdio.h>
#include <string.h>

#include "curve.h" /* internal: curve constants for known-answer checks */
#include "tecdsa.h"
#include "test.h"

#define CURVE (&tecdsa_p256)

static void unhex(uint8_t* out, const char* hex) {
  size_t n = strlen(hex) / 2;
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
}

/* RFC 6979 A.2.5, message "sample" (same values as test_ecdsa.c). */
#define V_D "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"
#define V_UX "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
#define V_UY "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
#define V_R "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
#define V_S "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"

static void test_entropy_known_answers(void) {
  uint8_t ent[TECDSA_P256_ENTROPY_BYTES];
  uint8_t priv[32], pub[65], expect[32];

  /* zero entropy -> d = 1 -> public key is the base point G */
  memset(ent, 0, sizeof ent);
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv, pub) == TECDSA_OK);
  memset(expect, 0, 32);
  expect[31] = 1;
  CHECK(memcmp(priv, expect, 32) == 0);
  CHECK(pub[0] == 0x04);
  CHECK(memcmp(pub + 1, tecdsa_p256.gx, 32) == 0);
  CHECK(memcmp(pub + 33, tecdsa_p256.gy, 32) == 0);

  /* entropy = n - 2, n - 1, n  ->  d = n - 1, 1, 2   (n ends in ...0x51) */
  memset(ent, 0, 8);
  memcpy(ent + 8, tecdsa_p256.n, 32);

  ent[39] = 0x4F; /* n - 2 */
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv, pub) == TECDSA_OK);
  memcpy(expect, tecdsa_p256.n, 32);
  expect[31] = 0x50; /* n - 1 */
  CHECK(memcmp(priv, expect, 32) == 0);

  ent[39] = 0x50; /* n - 1 */
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv, pub) == TECDSA_OK);
  memset(expect, 0, 32);
  expect[31] = 1;
  CHECK(memcmp(priv, expect, 32) == 0);

  ent[39] = 0x51; /* n */
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv, pub) == TECDSA_OK);
  expect[31] = 2;
  CHECK(memcmp(priv, expect, 32) == 0);
}

static void test_keygen_consistency(void) {
  uint8_t ent[40], priv[32], pub[65], priv2[32], pub2[65], pub3[65];

  for (int i = 0; i < 40; i++) ent[i] = (uint8_t)(i * 37 + 11);
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv, pub) == TECDSA_OK);

  /* deterministic */
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv2, pub2) == TECDSA_OK);
  CHECK(memcmp(priv, priv2, 32) == 0 && memcmp(pub, pub2, 65) == 0);

  /* different entropy, different key */
  ent[0] ^= 1;
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv2, pub2) == TECDSA_OK);
  CHECK(memcmp(priv, priv2, 32) != 0);

  /* pubkey_from_priv agrees with keygen */
  CHECK(tecdsa_pubkey_from_priv(CURVE, pub3, priv) == TECDSA_OK);
  CHECK(memcmp(pub, pub3, 65) == 0);

  /* invalid private keys: 0 and n */
  memset(priv2, 0, 32);
  CHECK(tecdsa_pubkey_from_priv(CURVE, pub3, priv2) == TECDSA_ERR_INVALID_ARG);
  memcpy(priv2, tecdsa_p256.n, 32);
  CHECK(tecdsa_pubkey_from_priv(CURVE, pub3, priv2) == TECDSA_ERR_INVALID_ARG);
}

static void test_sign_verify_vector(void) {
  uint8_t priv[32], pub[65], expect_pub[65], sig[64], expect_sig[64],
      digest[32];

  unhex(priv, V_D);
  expect_pub[0] = 0x04;
  unhex(expect_pub + 1, V_UX);
  unhex(expect_pub + 33, V_UY);
  unhex(expect_sig, V_R V_S);
  tecdsa_sha256((const uint8_t*)"sample", 6, digest);

  CHECK(tecdsa_pubkey_from_priv(CURVE, pub, priv) == TECDSA_OK);
  CHECK(memcmp(pub, expect_pub, 65) == 0);

  CHECK(tecdsa_sign(CURVE, sig, priv, digest, sizeof digest) == TECDSA_OK);
  CHECK(memcmp(sig, expect_sig, 64) == 0);
  CHECK(tecdsa_verify(CURVE, sig, pub, digest, sizeof digest) == TECDSA_OK);

  sig[10] ^= 1; /* tampered signature */
  CHECK(tecdsa_verify(CURVE, sig, pub, digest, sizeof digest) ==
        TECDSA_ERR_BAD_SIGNATURE);
  sig[10] ^= 1;

  digest[0] ^= 1; /* different message */
  CHECK(tecdsa_verify(CURVE, sig, pub, digest, sizeof digest) ==
        TECDSA_ERR_BAD_SIGNATURE);
  digest[0] ^= 1;

  memset(sig, 0, 64); /* r = s = 0 */
  CHECK(tecdsa_verify(CURVE, sig, pub, digest, sizeof digest) ==
        TECDSA_ERR_BAD_SIGNATURE);
}

static void test_invalid_input(void) {
  uint8_t priv[32], pub[65], sig[64], digest[32] = {1};

  unhex(priv, V_D);
  CHECK(tecdsa_pubkey_from_priv(CURVE, pub, priv) == TECDSA_OK);
  CHECK(tecdsa_sign(CURVE, sig, priv, digest, sizeof digest) == TECDSA_OK);

  pub[0] = 0x02; /* not the uncompressed form */
  CHECK(tecdsa_verify(CURVE, sig, pub, digest, sizeof digest) ==
        TECDSA_ERR_INVALID_ARG);
  pub[0] = 0x04;
  pub[64] ^= 1; /* point not on the curve */
  CHECK(tecdsa_verify(CURVE, sig, pub, digest, sizeof digest) ==
        TECDSA_ERR_INVALID_ARG);
  pub[64] ^= 1;

  CHECK(tecdsa_verify(CURVE, NULL, pub, digest, sizeof digest) ==
        TECDSA_ERR_INVALID_ARG);
  CHECK(tecdsa_verify(NULL, sig, pub, digest, sizeof digest) ==
        TECDSA_ERR_INVALID_ARG);
  CHECK(tecdsa_sign(CURVE, sig, NULL, digest, sizeof digest) ==
        TECDSA_ERR_INVALID_ARG);

  memset(priv, 0, 32); /* private key 0 */
  CHECK(tecdsa_sign(CURVE, sig, priv, digest, sizeof digest) ==
        TECDSA_ERR_INVALID_ARG);
}

#ifndef TECDSA_NO_OS_RNG
/* The OS-RNG entry point sizes its entropy buffer from params->bytes, so it
 * has to reject bad parameters before it draws any. */
static void test_keygen_bad_curve(void) {
  curve_params bad = tecdsa_p256;
  uint8_t priv[32], pub[65];

  bad.bytes = BIGINT_MAX_LIMBS * LIMB_BYTES + 1;
  CHECK(tecdsa_keygen(&bad, priv, pub) == TECDSA_ERR_INVALID_ARG);
}

static void test_os_keygen(void) {
  uint8_t p1[32], q1[65], p2[32], q2[65], sig[64], digest[32];

  CHECK(tecdsa_keygen(CURVE, p1, q1) == TECDSA_OK);
  CHECK(tecdsa_keygen(CURVE, p2, q2) == TECDSA_OK);
  CHECK(memcmp(p1, p2, 32) != 0); /* two draws differ */

  tecdsa_sha256((const uint8_t*)"os keygen", 9, digest);
  CHECK(tecdsa_sign(CURVE, sig, p1, digest, sizeof digest) == TECDSA_OK);
  CHECK(tecdsa_verify(CURVE, sig, q1, digest, sizeof digest) == TECDSA_OK);
  CHECK(tecdsa_verify(CURVE, sig, q2, digest, sizeof digest) ==
        TECDSA_ERR_BAD_SIGNATURE);
}
#endif

int main(void) {
  test_entropy_known_answers();
  test_keygen_consistency();
  test_sign_verify_vector();
  test_invalid_input();
#ifndef TECDSA_NO_OS_RNG
  test_keygen_bad_curve();
  test_os_keygen();
#endif
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("api: all tests passed");
  return 0;
}
