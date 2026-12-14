/* Writes reproducible seeds for both fuzz harnesses.
 *
 * Verification seeds are valid (public key, signature, digest) tuples: random
 * bytes essentially never decode to a point, so without them fuzz_verify
 * stops at the first check and learns nothing about the arithmetic. A seed for
 * one curve does not help the other.
 *
 * Signing seeds are full-length harness inputs: selector byte, entropy, digest.
 * Without one, libFuzzer keeps every input short and only ever exercises the
 * zero-length digest path.
 *
 *   seed <p256|secp256k1> <output-file>          verification seed
 *   seed sign-<p256|secp256k1> <output-file>     signing seed
 */

#include <stdio.h>
#include <string.h>

#include "tecdsa.h"

#define ENTROPY_BYTES TECDSA_P256_ENTROPY_BYTES
#define DIGEST_BYTES TECDSA_SHA256_DIGEST_BYTES

/* Selectors must match the order of fuzz_sign.c's curve list. */
typedef struct {
  const char* name;
  const tecdsa_curve* curve;
  uint8_t selector;
} curve_entry;

static const curve_entry curves[] = {
    {"p256", &tecdsa_p256, 0},
    {"secp256k1", &tecdsa_secp256k1, 1},
};

#define NCURVES (sizeof curves / sizeof curves[0])

static const curve_entry* find_curve(const char* name) {
  size_t i;
  for (i = 0; i < NCURVES; i++)
    if (strcmp(name, curves[i].name) == 0) return &curves[i];
  return NULL;
}

static int write_seed(const char* path, const uint8_t* out, size_t n) {
  FILE* f = fopen(path, "wb");
  if (!f) {
    perror(path);
    return 1;
  }
  if (fwrite(out, 1, n, f) != n) {
    fclose(f);
    return 1;
  }
  fclose(f);
  printf("wrote %zu-byte seed to %s\n", n, path);
  return 0;
}

int main(int argc, char** argv) {
  const curve_entry* entry;
  const tecdsa_curve* curve;
  const char* name;
  uint8_t entropy[ENTROPY_BYTES];
  uint8_t priv[TECDSA_P256_PRIVATE_KEY_BYTES];
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
  uint8_t hash[DIGEST_BYTES];
  uint8_t out[TECDSA_P256_PUBLIC_KEY_BYTES + TECDSA_P256_SIGNATURE_BYTES +
              DIGEST_BYTES];
  const char* msg = "tiny-ecdsa fuzz seed";
  int sign_mode;
  size_t i;

  if (argc != 3) {
    fprintf(stderr,
            "usage: %s <p256|secp256k1> <output-file>\n"
            "       %s sign-<p256|secp256k1> <output-file>\n",
            argv[0], argv[0]);
    return 2;
  }

  sign_mode = strncmp(argv[1], "sign-", 5) == 0;
  name = sign_mode ? argv[1] + 5 : argv[1];
  entry = find_curve(name);
  if (!entry) {
    fprintf(stderr, "unknown curve: %s\n", name);
    return 2;
  }
  curve = entry->curve;

  for (i = 0; i < sizeof entropy; i++) entropy[i] = (uint8_t)(i + 1);
  tecdsa_sha256((const uint8_t*)msg, strlen(msg), hash);

  if (sign_mode) {
    size_t n = 0;

    out[n++] = entry->selector;
    memcpy(out + n, entropy, sizeof entropy);
    n += sizeof entropy;
    memcpy(out + n, hash, sizeof hash);
    n += sizeof hash;

    /* Never write a seed the harness cannot use. */
    if (tecdsa_keygen_from_entropy(curve, entropy, priv, pub) != TECDSA_OK ||
        tecdsa_sign(curve, sig, priv, hash, sizeof hash) != TECDSA_OK ||
        tecdsa_verify(curve, sig, pub, hash, sizeof hash) != TECDSA_OK) {
      fprintf(stderr, "seed does not round-trip\n");
      return 1;
    }
    return write_seed(argv[2], out, n);
  }

  if (tecdsa_keygen_from_entropy(curve, entropy, priv, pub) != TECDSA_OK)
    return 1;
  if (tecdsa_sign(curve, sig, priv, hash, sizeof hash) != TECDSA_OK) return 1;
  /* Never write a seed the library cannot verify. */
  if (tecdsa_verify(curve, sig, pub, hash, sizeof hash) != TECDSA_OK) {
    fprintf(stderr, "seed does not verify\n");
    return 1;
  }

  {
    size_t n = 0;
    memcpy(out + n, pub, sizeof pub);
    n += sizeof pub;
    memcpy(out + n, sig, sizeof sig);
    n += sizeof sig;
    memcpy(out + n, hash, sizeof hash);
    n += sizeof hash;
    return write_seed(argv[2], out, n);
  }
}
