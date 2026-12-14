/* Writes one valid (public key, signature, digest) tuple per curve so the
 * fuzzer has a starting point that reaches the full verification path.
 *
 * Without it, random bytes essentially never decode to a point on the curve,
 * so every run stops at the first check and the fuzzer learns nothing about
 * the arithmetic behind it. A seed for one curve does not help the other: its
 * public key is not on the second curve either. The key comes from fixed
 * entropy, so the seeds are reproducible.
 *
 *   seed <p256|secp256k1> <output-file>
 */

#include <stdio.h>
#include <string.h>

#include "tecdsa.h"

static const tecdsa_curve* find_curve(const char* name) {
  if (strcmp(name, "p256") == 0) return &tecdsa_p256;
  if (strcmp(name, "secp256k1") == 0) return &tecdsa_secp256k1;
  return NULL;
}

int main(int argc, char** argv) {
  const tecdsa_curve* curve = argc > 1 ? find_curve(argv[1]) : NULL;
  /* Both curves use 32-byte keys, 65-byte public keys and 64-byte signatures.
   */
  uint8_t entropy[TECDSA_P256_ENTROPY_BYTES];
  uint8_t priv[TECDSA_P256_PRIVATE_KEY_BYTES];
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
  uint8_t hash[TECDSA_SHA256_DIGEST_BYTES];
  uint8_t out[TECDSA_P256_PUBLIC_KEY_BYTES + TECDSA_P256_SIGNATURE_BYTES +
              TECDSA_SHA256_DIGEST_BYTES];
  const char* msg = "tiny-ecdsa fuzz seed";
  FILE* f;
  size_t n = 0;
  size_t i;

  if (curve == NULL || argc != 3) {
    fprintf(stderr, "usage: %s <p256|secp256k1> <output-file>\n", argv[0]);
    return 2;
  }

  for (i = 0; i < sizeof entropy; i++) entropy[i] = (uint8_t)(i + 1);
  if (tecdsa_keygen_from_entropy(curve, entropy, priv, pub) != TECDSA_OK)
    return 1;

  tecdsa_sha256((const uint8_t*)msg, strlen(msg), hash);
  if (tecdsa_sign(curve, sig, priv, hash, sizeof hash) != TECDSA_OK) return 1;

  /* Never write a seed the library cannot verify. */
  if (tecdsa_verify(curve, sig, pub, hash, sizeof hash) != TECDSA_OK) {
    fprintf(stderr, "seed does not verify\n");
    return 1;
  }

  memcpy(out + n, pub, sizeof pub);
  n += sizeof pub;
  memcpy(out + n, sig, sizeof sig);
  n += sizeof sig;
  memcpy(out + n, hash, sizeof hash);
  n += sizeof hash;

  f = fopen(argv[2], "wb");
  if (!f) {
    perror(argv[2]);
    return 1;
  }
  if (fwrite(out, 1, n, f) != n) {
    fclose(f);
    return 1;
  }
  fclose(f);
  printf("wrote %zu-byte seed to %s\n", n, argv[2]);
  return 0;
}
