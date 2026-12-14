#ifndef TECDSA_CURVE_H
#define TECDSA_CURVE_H

#include "bigint.h"
#include "modular.h"

/* Curve y^2 = x^3 + ax + b over GF(p), base point G of prime order `order`.
 * Raw constants: big-endian, exactly `bytes` bytes each. */
typedef struct tecdsa_curve {
  const char* name;
  size_t bytes;
  const uint8_t *p, *a, *b, *gx, *gy, *n;
  int low_s; /* 1: signing normalizes s to the low-s form (s <= n/2),
             * as Bitcoin (BIP-62) and Ethereum (EIP-2) require for
             * secp256k1. Verification accepts both forms either way. */
} curve_params;

/* Working form: constants converted to limbs. */
typedef struct {
  size_t bytes;
  size_t limbs;
  limb_t p[BIGINT_MAX_LIMBS];
  limb_t a[BIGINT_MAX_LIMBS];
  limb_t b[BIGINT_MAX_LIMBS];
  limb_t b3[BIGINT_MAX_LIMBS]; /* 3*b mod p, used by the complete addition
                                  formula */
  limb_t gx[BIGINT_MAX_LIMBS];
  limb_t gy[BIGINT_MAX_LIMBS];
  limb_t order[BIGINT_MAX_LIMBS];
  modulus_t fp; /* arithmetic mod p */
  modulus_t fn; /* arithmetic mod the group order */
  int low_s;    /* copied from curve_params; public curve configuration */
} curve_t;

extern const curve_params tecdsa_p256;
extern const curve_params tecdsa_secp256k1;

/* 1 if params is non-NULL, complete and small enough for the fixed-size
 * buffers, else 0. Not a curve-validity check: the values are not examined. */
int curve_params_valid(const curve_params* params);

/* Fills c from params. Returns 0 and leaves c untouched if params is not
 * valid. */
int curve_load(curve_t* c, const curve_params* params);

/* 1 if (x, y) is a valid affine point on the curve (coordinates < p), else 0.
 */
int curve_is_on_curve(const curve_t* c, const limb_t* x, const limb_t* y);

/* 1 if 0 < a < order, else 0. */
int curve_is_valid_scalar(const curve_t* c, const limb_t* a);

#endif
