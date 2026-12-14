#include "ecdsa.h"

#include "ec.h"
#include "modular.h"
#include "rfc6979.h"
#include "util.h"

#define MAXL BIGINT_MAX_LIMBS

void ecdsa_hash_to_int(const curve_t* c, limb_t* e, const uint8_t* hash,
                       size_t hash_len) {
  size_t qlen = bigint_bitlen(c->order, c->limbs);
  size_t qbytes = (qlen + 7) / 8;
  size_t len = hash_len < qbytes ? hash_len : qbytes;

  bigint_from_bytes(e, c->limbs, hash, len);
  if (hash_len >= qbytes) {
    /* Keep only the leftmost qlen bits of what we loaded. */
    bigint_shr(e, e, c->limbs, (unsigned)(qbytes * 8 - qlen));
  }
}

int ecdsa_sign_with_k(const curve_t* c, limb_t* r, limb_t* s, const limb_t* d,
                      const limb_t* k, const limb_t* e) {
  size_t n = c->limbs;
  limb_t x[MAXL], y[MAXL], t[MAXL], u[MAXL], kinv[MAXL];
  ec_point g, kg;

  if (!curve_is_valid_scalar(c, d) || !curve_is_valid_scalar(c, k))
    return ECDSA_ERR_INVALID_ARG;

  /* r = x-coordinate of k*G, mod order */
  ec_from_affine(c, &g, c->gx, c->gy);
  ec_mul(c, &kg, k, &g);
  if (!ec_to_affine(c, x, y, &kg)) return ECDSA_ERR_BAD_NONCE;
  mod_reduce(r, x, n, c->order, n);
  ct_declassify(r, n * sizeof(limb_t)); /* r is half of the public signature */
  if (bigint_is_zero(r, n)) return ECDSA_ERR_BAD_NONCE;

  /* s = k^-1 (e + r*d) mod order */
  mod_reduce(t, e, n, c->order, n);
  mod_mul(u, r, d, &c->fn);
  mod_add(t, t, u, c->order, n);
  mod_inv(kinv, k, &c->fn);
  mod_mul(s, kinv, t, &c->fn);
  secure_zero(t, sizeof t);
  secure_zero(u, sizeof u);
  secure_zero(kinv, sizeof kinv);
  ct_declassify(s, n * sizeof(limb_t)); /* so is s */
  if (bigint_is_zero(s, n)) return ECDSA_ERR_BAD_NONCE;

  /* Low-s normalization (BIP-62 / EIP-2) on curves that ask for it: if
   * s > n/2, replace s by n - s. The branch below depends only on the
   * public curve flag; the select itself is branchless, and s was already
   * declassified above. n - s stays in [1, n/2] because s was in [1, n-1]. */
  if (c->low_s) {
    limb_t half[MAXL], ns[MAXL];
    bigint_shr(half, c->order, n, 1);      /* floor(n/2); n is odd here */
    mod_sub(ns, c->order, s, c->order, n); /* n - s */
    bigint_select(s, ns, s, n, (limb_t)(bigint_cmp(s, half, n) > 0));
    secure_zero(half, sizeof half);
    secure_zero(ns, sizeof ns);
  }
  return ECDSA_OK;
}

int ecdsa_verify(const curve_t* c, const limb_t* qx, const limb_t* qy,
                 const limb_t* r, const limb_t* s, const limb_t* e) {
  size_t n = c->limbs;
  limb_t w[MAXL], et[MAXL], u1[MAXL], u2[MAXL], x[MAXL], y[MAXL], v[MAXL];
  ec_point g, q, a, b, sum;

  if (!curve_is_valid_scalar(c, r) || !curve_is_valid_scalar(c, s))
    return ECDSA_ERR_INVALID_ARG;
  /* On-curve suffices for cofactor-1 curves like P-256. Curves with
   * cofactor > 1 would also need a subgroup check here. */
  if (!curve_is_on_curve(c, qx, qy)) return ECDSA_ERR_INVALID_ARG;

  mod_inv(w, s, &c->fn);
  mod_reduce(et, e, n, c->order, n);
  mod_mul(u1, et, w, &c->fn);      /* u1 = e / s */
  mod_mul(u2, r, w, &c->fn);       /* u2 = r / s */

  ec_from_affine(c, &g, c->gx, c->gy);
  ec_from_affine(c, &q, qx, qy);
  ec_mul(c, &a, u1, &g);
  ec_mul(c, &b, u2, &q);
  ec_add(c, &sum, &a, &b); /* u1 G + u2 Q */
  if (!ec_to_affine(c, x, y, &sum)) return ECDSA_ERR_BAD_SIGNATURE;

  mod_reduce(v, x, n, c->order, n);
  return bigint_cmp(v, r, n) == 0 ? ECDSA_OK : ECDSA_ERR_BAD_SIGNATURE;
}

int ecdsa_sign(const curve_t* c, limb_t* r, limb_t* s, const limb_t* d,
               const uint8_t* hash, size_t hash_len) {
  limb_t e[MAXL], k[MAXL];
  rfc6979_state st;
  int rc;

  if (!curve_is_valid_scalar(c, d)) return ECDSA_ERR_INVALID_ARG;

  ecdsa_hash_to_int(c, e, hash, hash_len);
  rfc6979_init(&st, c, d, hash, hash_len);
  do {
    rfc6979_next(&st, c, k);
    rc = ecdsa_sign_with_k(c, r, s, d, k, e);
  } while (rc == ECDSA_ERR_BAD_NONCE);

  secure_zero(k, sizeof k);
  secure_zero(&st, sizeof st);
  return rc;
}
