#ifndef TECDSA_EC_H
#define TECDSA_EC_H

#include "curve.h"

/* Projective point: affine (x, y) = (X/Z, Y/Z). Infinity is (0 : 1 : 0),
 * recognized by Z == 0.
 *
 * ec_add and ec_double use the complete formulas of Renes-Costello-Batina,
 * which are valid for every pair of points on a curve of prime order, with
 * no special cases and no secret-dependent branches. (Curves with cofactor
 * > 1 would need all points to lie in the prime-order subgroup.) */
typedef struct {
  limb_t x[BIGINT_MAX_LIMBS];
  limb_t y[BIGINT_MAX_LIMBS];
  limb_t z[BIGINT_MAX_LIMBS];
} ec_point;

void ec_set_infinity(const curve_t* c, ec_point* r);
int ec_is_infinity(const curve_t* c, const ec_point* p);

void ec_from_affine(const curve_t* c, ec_point* r, const limb_t* x,
                    const limb_t* y);

/* Writes affine coordinates; returns 0 (and writes nothing) for infinity. */
int ec_to_affine(const curve_t* c, limb_t* x, limb_t* y, const ec_point* p);

/* r may alias p or q in all of these. */
void ec_double(const curve_t* c, ec_point* r, const ec_point* p);
void ec_add(const curve_t* c, ec_point* r, const ec_point* p,
            const ec_point* q);

/* r = k * p. k has c->limbs limbs. Constant-time in the value of k. */
void ec_mul(const curve_t* c, ec_point* r, const limb_t* k, const ec_point* p);

#endif
