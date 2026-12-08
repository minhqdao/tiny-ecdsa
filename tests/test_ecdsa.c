#include <stdio.h>
#include <string.h>

#include "ec.h"
#include "ecdsa.h"
#include "rfc6979.h"
#include "sha256.h"
#include "test.h"

#define M BIGINT_MAX_LIMBS

static curve_t c;

static void from_hex(limb_t* r, const char* hex) {
  uint8_t b[BIGINT_MAX_LIMBS * LIMB_BYTES];
  size_t len = strlen(hex) / 2;
  for (size_t i = 0; i < len; i++) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    b[i] = (uint8_t)v;
  }
  bigint_from_bytes(r, c.limbs, b, len);
}

static void small(limb_t* r, limb_t v) {
  bigint_zero(r, c.limbs);
  r[0] = v;
}

static void pubkey(limb_t* x, limb_t* y, const limb_t* d) {
  ec_point g, q;
  ec_from_affine(&c, &g, c.gx, c.gy);
  ec_mul(&c, &q, d, &g);
  ec_to_affine(&c, x, y, &q);
}

/* RFC 6979 A.2.5: P-256, SHA-256, message "sample". If ONLY this test
 * fails, suspect a typo in these strings; compare them with the RFC. */
#define V_D "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"
#define V_UX "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
#define V_UY "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
#define V_E "AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF"
#define V_K "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60"
#define V_R "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
#define V_S "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"

static void test_rfc6979_vector(void) {
  limb_t d[M], k[M], e[M], r[M], s[M], er[M], es[M], ux[M], uy[M], x[M], y[M];

  from_hex(d, V_D);
  from_hex(k, V_K);
  from_hex(e, V_E);
  from_hex(ux, V_UX);
  from_hex(uy, V_UY);
  from_hex(er, V_R);
  from_hex(es, V_S);

  pubkey(x, y, d); /* public key = d*G */
  CHECK(bigint_cmp(x, ux, c.limbs) == 0);
  CHECK(bigint_cmp(y, uy, c.limbs) == 0);

  CHECK(ecdsa_sign_with_k(&c, r, s, d, k, e) == ECDSA_OK);
  CHECK(bigint_cmp(r, er, c.limbs) == 0);
  CHECK(bigint_cmp(s, es, c.limbs) == 0);

  CHECK(ecdsa_verify(&c, ux, uy, er, es, e) == ECDSA_OK);
}

static void test_roundtrip_and_rejects(void) {
  limb_t d[M], k[M], e[M], e2[M], r[M], s[M], t[M], qx[M], qy[M], q2x[M],
      q2y[M];
  ec_point g, q, q2;

  small(d, 12345);
  small(k, 67890);
  small(e, 424242);
  pubkey(qx, qy, d);

  CHECK(ecdsa_sign_with_k(&c, r, s, d, k, e) == ECDSA_OK);
  CHECK(ecdsa_verify(&c, qx, qy, r, s, e) == ECDSA_OK);

  small(e2, 424243); /* wrong message */
  CHECK(ecdsa_verify(&c, qx, qy, r, s, e2) == ECDSA_ERR_BAD_SIGNATURE);

  bigint_copy(t, r, c.limbs);
  t[0] ^= 1; /* tampered r */
  CHECK(ecdsa_verify(&c, qx, qy, t, s, e) == ECDSA_ERR_BAD_SIGNATURE);
  bigint_copy(t, s, c.limbs);
  t[0] ^= 1; /* tampered s */
  CHECK(ecdsa_verify(&c, qx, qy, r, t, e) == ECDSA_ERR_BAD_SIGNATURE);

  ec_from_affine(&c, &g, c.gx, c.gy); /* wrong key: 2*Q */
  ec_from_affine(&c, &q, qx, qy);
  ec_double(&c, &q2, &q);
  ec_to_affine(&c, q2x, q2y, &q2);
  CHECK(ecdsa_verify(&c, q2x, q2y, r, s, e) == ECDSA_ERR_BAD_SIGNATURE);

  /* Out-of-range parts are rejected outright. */
  small(t, 0);
  CHECK(ecdsa_verify(&c, qx, qy, t, s, e) == ECDSA_ERR_INVALID_ARG); /* r = 0 */
  CHECK(ecdsa_verify(&c, qx, qy, r, t, e) == ECDSA_ERR_INVALID_ARG); /* s = 0 */
  CHECK(ecdsa_verify(&c, qx, qy, c.order, s, e) ==
        ECDSA_ERR_INVALID_ARG); /* r = n */
  CHECK(ecdsa_verify(&c, qx, qy, r, c.order, e) ==
        ECDSA_ERR_INVALID_ARG); /* s = n */

  bigint_copy(t, qy, c.limbs);
  t[0] ^= 1; /* off-curve key */
  CHECK(ecdsa_verify(&c, qx, t, r, s, e) == ECDSA_ERR_INVALID_ARG);

  small(t, 0); /* bad private key / nonce */
  CHECK(ecdsa_sign_with_k(&c, r, s, t, k, e) == ECDSA_ERR_INVALID_ARG);
  CHECK(ecdsa_sign_with_k(&c, r, s, d, t, e) == ECDSA_ERR_INVALID_ARG);
  CHECK(ecdsa_sign_with_k(&c, r, s, c.order, k, e) == ECDSA_ERR_INVALID_ARG);
}

static void test_hash_to_int(void) {
  uint8_t h[64];
  limb_t e[M], x[M];
  for (int i = 0; i < 64; i++) h[i] = (uint8_t)(i + 1);

  ecdsa_hash_to_int(&c, e, h, 32); /* exact fit */
  bigint_from_bytes(x, c.limbs, h, 32);
  CHECK(bigint_cmp(e, x, c.limbs) == 0);

  ecdsa_hash_to_int(&c, e, h, 64); /* longer: leftmost 256 bits */
  CHECK(bigint_cmp(e, x, c.limbs) == 0);

  ecdsa_hash_to_int(&c, e, h, 4); /* shorter: plain integer */
  CHECK(e[0] == 0x01020304u);
  for (size_t i = 1; i < c.limbs; i++) CHECK(e[i] == 0);
}

/* RFC 6979 A.2.5, message "test". Same caveat as above about typos. */
#define V_K2 "D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0"
#define V_R2 "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367"
#define V_S2 "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083"

static void check_deterministic(const char* msg, const char* hk, const char* hr,
                                const char* hs) {
  limb_t d[M], k[M], e[M], ek[M], r[M], s[M], er[M], es[M], ux[M], uy[M];
  uint8_t digest[SHA256_DIGEST_LEN];
  rfc6979_state st;

  sha256((const uint8_t*)msg, strlen(msg), digest);
  from_hex(d, V_D);
  from_hex(ux, V_UX);
  from_hex(uy, V_UY);
  from_hex(ek, hk);
  from_hex(er, hr);
  from_hex(es, hs);

  rfc6979_init(&st, &c, d, digest, sizeof digest);
  rfc6979_next(&st, &c, k);
  CHECK(bigint_cmp(k, ek, c.limbs) == 0); /* nonce matches the RFC */

  CHECK(ecdsa_sign(&c, r, s, d, digest, sizeof digest) == ECDSA_OK);
  CHECK(bigint_cmp(r, er, c.limbs) == 0);
  CHECK(bigint_cmp(s, es, c.limbs) == 0);

  ecdsa_hash_to_int(&c, e, digest, sizeof digest);
  CHECK(ecdsa_verify(&c, ux, uy, r, s, e) == ECDSA_OK);
}

static void test_deterministic_sign(void) {
  check_deterministic("sample", V_K, V_R, V_S);
  check_deterministic("test", V_K2, V_R2, V_S2);
}

static void test_nonce_stream(void) {
  rfc6979_state st;
  limb_t d[M], k1[M], k2[M];
  uint8_t h[SHA256_DIGEST_LEN] = {1, 2, 3};

  small(d, 12345);
  rfc6979_init(&st, &c, d, h, sizeof h);
  rfc6979_next(&st, &c, k1);
  rfc6979_next(&st, &c, k2);

  CHECK(curve_is_valid_scalar(&c, k1));
  CHECK(curve_is_valid_scalar(&c, k2));
  CHECK(bigint_cmp(k1, k2, c.limbs) != 0); /* retries give fresh nonces */
}

int main(void) {
  curve_load(&c, &tecdsa_p256);
  test_hash_to_int();
  test_rfc6979_vector();
  test_roundtrip_and_rejects();
  test_deterministic_sign();
  test_nonce_stream();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("ecdsa: all tests passed");
  return 0;
}
