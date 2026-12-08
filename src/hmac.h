#ifndef TECDSA_HMAC_H
#define TECDSA_HMAC_H

#include "sha256.h"

typedef struct {
  sha256_ctx inner, outer;
} hmac_ctx;

void hmac_sha256_init(hmac_ctx* ctx, const uint8_t* key, size_t keylen);
void hmac_sha256_update(hmac_ctx* ctx, const uint8_t* data, size_t len);
void hmac_sha256_final(hmac_ctx* ctx, uint8_t out[SHA256_DIGEST_LEN]);

/* One-shot convenience. */
void hmac_sha256(const uint8_t* key, size_t keylen, const uint8_t* msg,
                 size_t msglen, uint8_t out[SHA256_DIGEST_LEN]);

#endif
