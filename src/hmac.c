#include "hmac.h"

#include <string.h>

#include "util.h"

void hmac_sha256_init(hmac_ctx* ctx, const uint8_t* key, size_t keylen) {
  uint8_t k[SHA256_BLOCK_LEN] = {0};
  uint8_t pad[SHA256_BLOCK_LEN];

  /* Keys longer than a block are hashed first; shorter ones are zero-padded. */
  if (keylen > SHA256_BLOCK_LEN)
    sha256(key, keylen, k);
  else if (keylen > 0)
    memcpy(k, key, keylen);

  for (size_t i = 0; i < SHA256_BLOCK_LEN; i++) pad[i] = k[i] ^ 0x36;
  sha256_init(&ctx->inner);
  sha256_update(&ctx->inner, pad, SHA256_BLOCK_LEN);

  for (size_t i = 0; i < SHA256_BLOCK_LEN; i++) pad[i] = k[i] ^ 0x5c;
  sha256_init(&ctx->outer);
  sha256_update(&ctx->outer, pad, SHA256_BLOCK_LEN);

  secure_zero(k, sizeof k);
  secure_zero(pad, sizeof pad);
}

void hmac_sha256_update(hmac_ctx* ctx, const uint8_t* data, size_t len) {
  sha256_update(&ctx->inner, data, len);
}

void hmac_sha256_final(hmac_ctx* ctx, uint8_t out[SHA256_DIGEST_LEN]) {
  uint8_t inner[SHA256_DIGEST_LEN];
  sha256_final(&ctx->inner, inner);
  sha256_update(&ctx->outer, inner, SHA256_DIGEST_LEN);
  sha256_final(&ctx->outer, out);
  secure_zero(inner, sizeof inner);
}

void hmac_sha256(const uint8_t* key, size_t keylen, const uint8_t* msg,
                 size_t msglen, uint8_t out[SHA256_DIGEST_LEN]) {
  hmac_ctx ctx;
  hmac_sha256_init(&ctx, key, keylen);
  hmac_sha256_update(&ctx, msg, msglen);
  hmac_sha256_final(&ctx, out);
}
