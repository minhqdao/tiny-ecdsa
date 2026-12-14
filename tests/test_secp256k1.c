/* secp256k1 checks that don't need a vector file: curve arithmetic against
 * values computed with OpenSSL, and known-answer signatures. The signing
 * vectors are three published RFC 6979 secp256k1 vectors; they list the low-s
 * form of each signature, while tiny-ecdsa returns the s that RFC 6979 produces
 * (which is the high one for all three), so the constants here carry that s. */
#include <stdio.h>
#include <string.h>

#include "curve.h"
#include "ec.h"
#include "tecdsa.h"
#include "test.h"

#define CURVE (&tecdsa_secp256k1)
#define M BIGINT_MAX_LIMBS

static curve_t c;

static void unhex(uint8_t* out, const char* hex) {
  size_t n = strlen(hex) / 2;
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
}

static void from_hex(limb_t* r, const char* hex) {
  uint8_t b[32];
  unhex(b, hex);
  bigint_from_bytes(r, c.limbs, b, 32);
}

static int affine_is(const ec_point* p, const char* x_hex, const char* y_hex) {
  limb_t x[M], y[M], ex[M], ey[M];
  if (!ec_to_affine(&c, x, y, p)) return 0;
  from_hex(ex, x_hex);
  from_hex(ey, y_hex);
  return bigint_cmp(x, ex, c.limbs) == 0 && bigint_cmp(y, ey, c.limbs) == 0;
}

static void mul_small(ec_point* r, limb_t k, const ec_point* p) {
  limb_t kk[M];
  bigint_zero(kk, c.limbs);
  kk[0] = k;
  ec_mul(&c, r, kk, p);
}

static void test_curve_points(void) {
  limb_t y[M];

  /* Montgomery needs odd moduli. */
  CHECK(c.p[0] & 1);
  CHECK(c.order[0] & 1);

  CHECK(curve_is_on_curve(&c, c.gx, c.gy));
  bigint_sub(y, c.p, c.gy, c.limbs); /* -G */
  CHECK(curve_is_on_curve(&c, c.gx, y));
  bigint_copy(y, c.gy, c.limbs);
  y[0] ^= 1;
  CHECK(!curve_is_on_curve(&c, c.gx, y));   /* perturbed y */
  CHECK(!curve_is_on_curve(&c, c.p, c.gy)); /* x must be reduced */
}

static void test_arithmetic(void) {
  ec_point g, g2, g3, t, neg_g, r;
  limb_t one[M], nm1[M], y[M];

  ec_from_affine(&c, &g, c.gx, c.gy);

  ec_double(&c, &g2, &g);
  CHECK(affine_is(
      &g2, "C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5",
      "1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A"));
  mul_small(&g3, 3, &g);
  CHECK(affine_is(
      &g3, "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
      "388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672"));

  ec_add(&c, &t, &g2, &g); /* 2G + G = 3G */
  CHECK(affine_is(
      &t, "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
      "388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672"));

  /* n * G = infinity, (n - 1) * G = -G: checks the group order and the whole
   * stack */
  ec_mul(&c, &r, c.order, &g);
  CHECK(ec_is_infinity(&c, &r));
  bigint_zero(one, c.limbs);
  one[0] = 1;
  bigint_sub(nm1, c.order, one, c.limbs);
  ec_mul(&c, &r, nm1, &g);
  bigint_sub(y, c.p, c.gy, c.limbs);
  ec_from_affine(&c, &neg_g, c.gx, y);
  ec_add(&c, &t, &r, &g); /* (n-1)G + G = infinity */
  CHECK(ec_is_infinity(&c, &t));
  ec_add(&c, &t, &g, &neg_g);
  CHECK(ec_is_infinity(&c, &t));
}

/* SEC1 uncompressed, 0x04 || Gx || Gy, for d = 1. */
static const char* const PUB_G =
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

static void check_signature(const char* priv_hex, const char* pub_hex,
                            const char* digest_hex, const char* sig_hex) {
  uint8_t priv[32], pub[65], expect_pub[65], digest[32], sig[64],
      expect_sig[64];

  unhex(priv, priv_hex);
  unhex(expect_pub, pub_hex);
  unhex(digest, digest_hex);
  unhex(expect_sig, sig_hex);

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
}

static void test_signatures(void) {
  /* d = 1, message "Satoshi Nakamoto" */
  check_signature(
      "0000000000000000000000000000000000000000000000000000000000000001",
      PUB_G,
      "a0dc65ffca799873cbea0ac274015b9526505daaaed385155425f7337704883e",
      "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
      "dbbd3162d46e9f9bef7feb87c16dc13b4f6568a87f4e83f728e2443ba586675c");

  /* d = 1, message "All those moments will be lost in time, like tears in
   * rain. Time to die..." */
  check_signature(
      "0000000000000000000000000000000000000000000000000000000000000001",
      PUB_G,
      "7d1833f54854ac51659521afcd0ec6dca2ce2351429614bfa28a756b1b3c637f",
      "8600dbd41e348fe5c9465ab92d23e3db8b98b873beecd930736488696438cb6b"
      "ab8019bbd8b6924cc4099fe625340ffb1eaac34bf4477daa39d0835429094520");

  /* The second key, message "Alan Turing" */
  check_signature(
      "f8b8af8ce3c7cca5e300d33939540c10d45ce001b8f252bfbc57ba0342904181",
      "0492df7b245b81aa637ab4e867c8d511008f79161a97d64f2ac709600352f7acbc"
      "e9bfdf1b13fa0cb1de4521e5386cde3a1cd26c5ab584989d07bbed58a5419f62",
      "4ba38d48a60f1b29e9eb726eaff08b2e83d8d81e031666fee50e85900d7dc1ef",
      "7063ae83e7f62bbb171798131b4a0564b956930092b33b07b395615d9ec7e15c"
      "a72033e1ff5ca1ea8d0c99001cb45f0272d3be7525d3049c0d9e98dc7582b857");
}

static void test_keygen(void) {
  uint8_t ent[TECDSA_SECP256K1_ENTROPY_BYTES], priv[32], pub[65], expect[65];

  /* zero entropy -> d = 1 -> the public key is the base point */
  memset(ent, 0, sizeof ent);
  CHECK(tecdsa_keygen_from_entropy(CURVE, ent, priv, pub) == TECDSA_OK);
  unhex(expect, PUB_G);
  CHECK(memcmp(pub, expect, 65) == 0);
  CHECK(priv[31] == 1);

#ifndef TECDSA_NO_OS_RNG
  {
    uint8_t p1[32], q1[65], sig[64], digest[32] = {7};
    CHECK(tecdsa_keygen(CURVE, p1, q1) == TECDSA_OK);
    CHECK(tecdsa_sign(CURVE, sig, p1, digest, sizeof digest) == TECDSA_OK);
    CHECK(tecdsa_verify(CURVE, sig, q1, digest, sizeof digest) == TECDSA_OK);
    CHECK(tecdsa_verify(&tecdsa_p256, sig, q1, digest, sizeof digest) !=
          TECDSA_OK); /* a secp256k1 key is not a P-256 key */
  }
#endif
}

int main(void) {
  curve_load(&c, &tecdsa_secp256k1);
  test_curve_points();
  test_arithmetic();
  test_signatures();
  test_keygen();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("secp256k1: all tests passed");
  return 0;
}
