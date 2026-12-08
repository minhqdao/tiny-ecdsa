#include "rfc6979.h"

#include <string.h>

#include "ecdsa.h"
#include "hmac.h"
#include "modular.h"
#include "util.h"

#define MAXL BIGINT_MAX_LIMBS
#define MAXBYTES (MAXL * LIMB_BYTES)

/* K = HMAC_K(V || sep [|| xb || hb]);  V = HMAC_K(V). */
static void update_kv(rfc6979_state* st, uint8_t sep, const uint8_t* xb,
                      const uint8_t* hb, size_t rlen) {
  hmac_ctx h;
  hmac_sha256_init(&h, st->k, SHA256_DIGEST_LEN);
  hmac_sha256_update(&h, st->v, SHA256_DIGEST_LEN);
  hmac_sha256_update(&h, &sep, 1);
  if (xb != NULL) {
    hmac_sha256_update(&h, xb, rlen);
    hmac_sha256_update(&h, hb, rlen);
  }
  hmac_sha256_final(&h, st->k);
  hmac_sha256(st->k, SHA256_DIGEST_LEN, st->v, SHA256_DIGEST_LEN, st->v);
}

void rfc6979_init(rfc6979_state* st, const curve_t* c, const limb_t* d,
                  const uint8_t* hash, size_t hash_len) {
  uint8_t xb[MAXBYTES], hb[MAXBYTES];
  limb_t z[MAXL], z2[MAXL];
  size_t rlen = (bigint_bitlen(c->order, c->limbs) + 7) / 8;

  /* int2octets(d) and bits2octets(hash) */
  bigint_to_bytes(xb, rlen, d, c->limbs);
  ecdsa_hash_to_int(c, z, hash, hash_len);
  mod_reduce(z2, z, c->limbs, c->order, c->limbs);
  bigint_to_bytes(hb, rlen, z2, c->limbs);

  memset(st->v, 0x01, sizeof st->v);
  memset(st->k, 0x00, sizeof st->k);
  update_kv(st, 0x00, xb, hb, rlen);
  update_kv(st, 0x01, xb, hb, rlen);

  secure_zero(xb, sizeof xb);
  secure_zero(hb, sizeof hb);
  secure_zero(z, sizeof z);
  secure_zero(z2, sizeof z2);
}

void rfc6979_next(rfc6979_state* st, const curve_t* c, limb_t* k) {
  uint8_t t[MAXBYTES + SHA256_DIGEST_LEN];
  size_t qlen = bigint_bitlen(c->order, c->limbs);

  for (;;) {
    size_t tlen = 0;
    int ok;

    /* Collect at least qlen bits of output. */
    while (tlen * 8 < qlen) {
      hmac_sha256(st->k, SHA256_DIGEST_LEN, st->v, SHA256_DIGEST_LEN, st->v);
      memcpy(t + tlen, st->v, SHA256_DIGEST_LEN);
      tlen += SHA256_DIGEST_LEN;
    }
    ecdsa_hash_to_int(c, k, t, tlen);
    ok = curve_is_valid_scalar(c, k);

    /* Advance the generator. Needed after a rejected candidate, and it
     * leaves the state ready for the next call after an accepted one. */
    update_kv(st, 0x00, NULL, NULL, 0);
    if (ok) break;
  }
  secure_zero(t, sizeof t);
}
