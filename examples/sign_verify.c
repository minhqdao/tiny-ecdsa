#include <stdio.h>
#include <string.h>

#include "tecdsa.h"

static void print_hex(const char* label, const uint8_t* p, size_t n) {
  printf("%-10s", label);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

int main(void) {
  uint8_t priv[TECDSA_P256_PRIVATE_KEY_BYTES];
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
  uint8_t digest[TECDSA_SHA256_DIGEST_BYTES];
  const char* msg = "Hello, tiny-ecdsa!";

  if (tecdsa_keygen(&tecdsa_p256, priv, pub) != TECDSA_OK) {
    fprintf(stderr, "key generation failed\n");
    return 1;
  }

  tecdsa_sha256((const uint8_t*)msg, strlen(msg), digest);
  if (tecdsa_sign(&tecdsa_p256, sig, priv, digest, sizeof digest) !=
      TECDSA_OK) {
    fprintf(stderr, "signing failed\n");
    return 1;
  }

  print_hex("public:", pub, sizeof pub);
  print_hex("signature:", sig, sizeof sig);
  printf("verify:    %s\n", tecdsa_verify(&tecdsa_p256, sig, pub, digest,
                                          sizeof digest) == TECDSA_OK
                                ? "valid"
                                : "INVALID");

  digest[0] ^= 1; /* a different message must not verify */
  printf("tampered:  %s\n", tecdsa_verify(&tecdsa_p256, sig, pub, digest,
                                          sizeof digest) == TECDSA_OK
                                ? "valid (BUG!)"
                                : "rejected");
  return 0;
}
