#ifndef TECDSA_SHA256_H
#define TECDSA_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_LEN 32
#define SHA256_BLOCK_LEN 64

typedef struct {
  uint32_t state[8];
  uint8_t buf[SHA256_BLOCK_LEN];
  size_t buflen;  /* bytes currently in buf */
  uint64_t total; /* total bytes hashed so far */
} sha256_ctx;

void sha256_init(sha256_ctx* ctx);
void sha256_update(sha256_ctx* ctx, const uint8_t* data, size_t len);
void sha256_final(sha256_ctx* ctx, uint8_t out[SHA256_DIGEST_LEN]);

/* One-shot convenience. */
void sha256(const uint8_t* data, size_t len, uint8_t out[SHA256_DIGEST_LEN]);

#endif
