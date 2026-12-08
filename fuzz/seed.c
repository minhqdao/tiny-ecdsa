/* Writes one valid (public key, signature, digest) tuple so the fuzzer has a
 * starting point that reaches the full verification path.
 *
 * Without it, random bytes essentially never decode to a point on the curve,
 * so every run stops at the first check and the fuzzer learns nothing about
 * the arithmetic behind it. The key comes from fixed entropy, so the seed is
 * reproducible.
 */

#include <stdio.h>
#include <string.h>

#include "tecdsa.h"

int main(int argc, char** argv) {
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

  if (argc != 2) {
    fprintf(stderr, "usage: %s <output-file>\n", argv[0]);
    return 2;
  }

  for (i = 0; i < sizeof entropy; i++) entropy[i] = (uint8_t)(i + 1);
  if (tecdsa_keygen_from_entropy(&tecdsa_p256, entropy, priv, pub) != TECDSA_OK)
    return 1;

  tecdsa_sha256((const uint8_t*)msg, strlen(msg), hash);
  if (tecdsa_sign(&tecdsa_p256, sig, priv, hash, sizeof hash) != TECDSA_OK)
    return 1;

  /* Never write a seed the library cannot verify. */
  if (tecdsa_verify(&tecdsa_p256, sig, pub, hash, sizeof hash) != TECDSA_OK) {
    fprintf(stderr, "seed does not verify\n");
    return 1;
  }

  memcpy(out + n, pub, sizeof pub);
  n += sizeof pub;
  memcpy(out + n, sig, sizeof sig);
  n += sizeof sig;
  memcpy(out + n, hash, sizeof hash);
  n += sizeof hash;

  f = fopen(argv[1], "wb");
  if (!f) {
    perror(argv[1]);
    return 1;
  }
  if (fwrite(out, 1, n, f) != n) {
    fclose(f);
    return 1;
  }
  fclose(f);
  printf("wrote %zu-byte seed to %s\n", n, argv[1]);
  return 0;
}
