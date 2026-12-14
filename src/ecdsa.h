#ifndef TECDSA_ECDSA_H
#define TECDSA_ECDSA_H

#include "curve.h"

enum {
  ECDSA_OK = 0,
  ECDSA_ERR_INVALID_ARG = -1,  /* key, nonce or signature part out of range */
  ECDSA_ERR_BAD_NONCE = -2,    /* r == 0 or s == 0: pick another k */
  ECDSA_ERR_BAD_SIGNATURE = -3 /* signature does not verify */
};

/* Convert a message digest to an integer e (bits2int from RFC 6979):
 * the leftmost bitlen(order) bits of the hash. e has c->limbs limbs; it may
 * still be >= order, and the functions below reduce it. */
void ecdsa_hash_to_int(const curve_t* c, limb_t* e, const uint8_t* hash,
                       size_t hash_len);

/* Signs digest e with private key d using nonce k (both in [1, order-1]).
 * r and s are outputs and must not alias the inputs. If the curve sets
 * low_s, s is normalized to the low-s form (s <= order/2). */
int ecdsa_sign_with_k(const curve_t* c, limb_t* r, limb_t* s, const limb_t* d,
                      const limb_t* k, const limb_t* e);

/* Verifies signature (r, s) over digest e for public key (qx, qy). */
int ecdsa_verify(const curve_t* c, const limb_t* qx, const limb_t* qy,
                 const limb_t* r, const limb_t* s, const limb_t* e);

/* Signs a message digest with private key d. The nonce is derived
 * deterministically (RFC 6979), so no randomness is needed.
 * r and s are outputs and must not alias the inputs. */
int ecdsa_sign(const curve_t* c, limb_t* r, limb_t* s, const limb_t* d,
               const uint8_t* hash, size_t hash_len);

#endif
