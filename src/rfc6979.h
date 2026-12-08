#ifndef TECDSA_RFC6979_H
#define TECDSA_RFC6979_H

#include "curve.h"
#include "sha256.h"

/* HMAC-DRBG state (HMAC-SHA-256). */
typedef struct {
  uint8_t k[SHA256_DIGEST_LEN];
  uint8_t v[SHA256_DIGEST_LEN];
} rfc6979_state;

/* Seed from private key d and message digest. */
void rfc6979_init(rfc6979_state* st, const curve_t* c, const limb_t* d,
                  const uint8_t* hash, size_t hash_len);

/* Produce the next candidate nonce, always in [1, order-1]. The first call
 * gives the RFC 6979 nonce; later calls give the retry sequence. */
void rfc6979_next(rfc6979_state* st, const curve_t* c, limb_t* k);

#endif
