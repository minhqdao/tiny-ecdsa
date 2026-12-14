/* Constant-time check, run under Valgrind (see `make ctcheck`).
 *
 * The key-generation entropy and the private key are marked as uninitialized.
 * Memcheck then reports any branch or memory address that depends on them,
 * which is what constant-time code must not do. Values that are public by
 * design are marked as defined again inside the library (ct_declassify).
 */
#include <stddef.h>
#ifdef TECDSA_CTCHECK
#include <valgrind/memcheck.h>
#else
#define VALGRIND_MAKE_MEM_DEFINED(p, n) ((void)(p), (void)(n))
#define VALGRIND_MAKE_MEM_UNDEFINED(p, n) ((void)(p), (void)(n))
#endif

#include "tecdsa.h"

static int check_curve(const tecdsa_curve* curve) {
  /* Sized for the curves we have; the check below fails rather than
   * overflowing if a curve with bigger parameters is ever added. */
  uint8_t entropy[TECDSA_P256_ENTROPY_BYTES];
  uint8_t priv[TECDSA_P256_PRIVATE_KEY_BYTES];
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
  uint8_t digest[TECDSA_SHA256_DIGEST_BYTES];
  size_t i;

  if (tecdsa_privkey_size(curve) != sizeof priv ||
      tecdsa_pubkey_size(curve) != sizeof pub ||
      tecdsa_sig_size(curve) != sizeof sig ||
      tecdsa_entropy_size(curve) != sizeof entropy)
    return 1;

  for (i = 0; i < sizeof entropy; i++) entropy[i] = (uint8_t)(i * 7 + 1);
  for (i = 0; i < sizeof digest; i++) digest[i] = (uint8_t)(i + 1);

  /* Key generation from secret entropy. */
  VALGRIND_MAKE_MEM_UNDEFINED(entropy, sizeof entropy);
  if (tecdsa_keygen_from_entropy(curve, entropy, priv, pub) != TECDSA_OK)
    return 1;

  /* Signing with a secret key. */
  VALGRIND_MAKE_MEM_UNDEFINED(priv, sizeof priv);
  if (tecdsa_sign(curve, sig, priv, digest, sizeof digest) != TECDSA_OK)
    return 1;
  return 0;
}

int main(void) {
  return check_curve(&tecdsa_p256) == 0 && check_curve(&tecdsa_secp256k1) == 0
             ? 0
             : 1;
}
