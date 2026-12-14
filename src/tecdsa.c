#include "tecdsa.h"

#include <string.h>

#include "curve.h"
#include "ec.h"
#include "ecdsa.h"
#include "modular.h"
#include "sha256.h"
#include "util.h"
#ifndef TECDSA_NO_OS_RNG
#include "rng.h"
#endif

#define MAXL BIGINT_MAX_LIMBS
#define MAXBYTES (MAXL * LIMB_BYTES)
#define ENTROPY_EXTRA 8

size_t tecdsa_privkey_size(const tecdsa_curve* c) { return c->bytes; }
size_t tecdsa_pubkey_size(const tecdsa_curve* c) { return 1 + 2 * c->bytes; }
size_t tecdsa_sig_size(const tecdsa_curve* c) { return 2 * c->bytes; }
size_t tecdsa_entropy_size(const tecdsa_curve* c) {
  return c->bytes + ENTROPY_EXTRA;
}

/* ---- helpers ---------------------------------------------------------- */

static void encode_pubkey(const curve_t* c, uint8_t* out, const limb_t* x,
                          const limb_t* y) {
  out[0] = 0x04;
  bigint_to_bytes(out + 1, c->bytes, x, c->limbs);
  bigint_to_bytes(out + 1 + c->bytes, c->bytes, y, c->limbs);
}

/* Returns 1 if `in` is a valid uncompressed point on the curve. */
static int decode_pubkey(const curve_t* c, limb_t* x, limb_t* y,
                         const uint8_t* in) {
  if (in[0] != 0x04) return 0;
  bigint_from_bytes(x, c->limbs, in + 1, c->bytes);
  bigint_from_bytes(y, c->limbs, in + 1 + c->bytes, c->bytes);
  return curve_is_on_curve(c, x, y);
}

/* d*G in affine coordinates. Returns 0 for infinity (impossible for valid d).
 */
static int derive_pubkey(const curve_t* c, limb_t* x, limb_t* y,
                         const limb_t* d) {
  ec_point g, q;
  ec_from_affine(c, &g, c->gx, c->gy);
  ec_mul(c, &q, d, &g);
  return ec_to_affine(c, x, y, &q);
}

static int load_private(const curve_t* c, limb_t* d, const uint8_t* priv) {
  bigint_from_bytes(d, c->limbs, priv, c->bytes);
  return curve_is_valid_scalar(c, d);
}

/* ---- key generation --------------------------------------------------- */

int tecdsa_keygen_from_entropy(const tecdsa_curve* params,
                               const uint8_t* entropy, uint8_t* priv,
                               uint8_t* pub) {
  curve_t c;
  limb_t wide[NLIMBS(MAXBYTES + ENTROPY_EXTRA)];
  limb_t d[MAXL], nm1[MAXL], one[MAXL], x[MAXL], y[MAXL];
  size_t elen, ewords;
  int ok;

  if (!params || !entropy || !priv || !pub) return TECDSA_ERR_INVALID_ARG;
  if (!curve_load(&c, params)) return TECDSA_ERR_INVALID_ARG;
  elen = c.bytes + ENTROPY_EXTRA;
  ewords = NLIMBS(elen);

  /* d = (entropy mod (n - 1)) + 1, which lies in [1, n - 1] */
  bigint_from_bytes(wide, ewords, entropy, elen);
  bigint_zero(one, c.limbs);
  one[0] = 1;
  bigint_sub(nm1, c.order, one, c.limbs);
  mod_reduce(d, wide, ewords, nm1, c.limbs);
  bigint_add(d, d, one, c.limbs);

  ok = derive_pubkey(&c, x, y, d);
  if (ok) {
    bigint_to_bytes(priv, c.bytes, d, c.limbs);
    encode_pubkey(&c, pub, x, y);
  }
  secure_zero(wide, sizeof wide);
  secure_zero(d, sizeof d);
  return ok ? TECDSA_OK : TECDSA_ERR_INVALID_ARG;
}

#ifndef TECDSA_NO_OS_RNG
int tecdsa_keygen(const tecdsa_curve* params, uint8_t* priv, uint8_t* pub) {
  uint8_t entropy[MAXBYTES + ENTROPY_EXTRA];
  int rc;

  if (!params || !priv || !pub) return TECDSA_ERR_INVALID_ARG;
  /* Before rng_fill: entropy is sized for the largest curve we accept. */
  if (!curve_params_valid(params)) return TECDSA_ERR_INVALID_ARG;
  if (rng_fill(entropy, params->bytes + ENTROPY_EXTRA) != 0)
    return TECDSA_ERR_RNG;

  rc = tecdsa_keygen_from_entropy(params, entropy, priv, pub);
  secure_zero(entropy, sizeof entropy);
  return rc;
}
#endif

int tecdsa_pubkey_from_priv(const tecdsa_curve* params, uint8_t* pub,
                            const uint8_t* priv) {
  curve_t c;
  limb_t d[MAXL], x[MAXL], y[MAXL];
  int ok;

  if (!params || !pub || !priv) return TECDSA_ERR_INVALID_ARG;
  if (!curve_load(&c, params)) return TECDSA_ERR_INVALID_ARG;

  ok = load_private(&c, d, priv) && derive_pubkey(&c, x, y, d);
  if (ok) encode_pubkey(&c, pub, x, y);
  secure_zero(d, sizeof d);
  return ok ? TECDSA_OK : TECDSA_ERR_INVALID_ARG;
}

/* ---- sign / verify ---------------------------------------------------- */

int tecdsa_sign(const tecdsa_curve* params, uint8_t* sig, const uint8_t* priv,
                const uint8_t* hash, size_t hash_len) {
  curve_t c;
  limb_t d[MAXL], r[MAXL], s[MAXL];
  int rc;

  if (!params || !sig || !priv || !hash) return TECDSA_ERR_INVALID_ARG;
  if (!curve_load(&c, params)) return TECDSA_ERR_INVALID_ARG;

  bigint_from_bytes(d, c.limbs, priv, c.bytes);
  rc = ecdsa_sign(&c, r, s, d, hash, hash_len); /* rejects invalid d */
  if (rc == ECDSA_OK) {
    bigint_to_bytes(sig, c.bytes, r, c.limbs);
    bigint_to_bytes(sig + c.bytes, c.bytes, s, c.limbs);
  }
  secure_zero(d, sizeof d);
  return rc == ECDSA_OK ? TECDSA_OK : TECDSA_ERR_INVALID_ARG;
}

int tecdsa_verify(const tecdsa_curve* params, const uint8_t* sig,
                  const uint8_t* pub, const uint8_t* hash, size_t hash_len) {
  curve_t c;
  limb_t r[MAXL], s[MAXL], qx[MAXL], qy[MAXL], e[MAXL];

  if (!params || !sig || !pub || !hash) return TECDSA_ERR_INVALID_ARG;
  if (!curve_load(&c, params)) return TECDSA_ERR_INVALID_ARG;

  if (!decode_pubkey(&c, qx, qy, pub)) return TECDSA_ERR_INVALID_ARG;
  bigint_from_bytes(r, c.limbs, sig, c.bytes);
  bigint_from_bytes(s, c.limbs, sig + c.bytes, c.bytes);
  ecdsa_hash_to_int(&c, e, hash, hash_len);

  /* With the key already validated, any failure here is a bad signature. */
  return ecdsa_verify(&c, qx, qy, r, s, e) == ECDSA_OK
             ? TECDSA_OK
             : TECDSA_ERR_BAD_SIGNATURE;
}

void tecdsa_sha256(const uint8_t* data, size_t len,
                   uint8_t out[TECDSA_SHA256_DIGEST_BYTES]) {
  sha256(data, len, out);
}
