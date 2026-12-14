/* libFuzzer harness for key generation and signing.
 *
 * Input layout:
 *   [0]       curve selector: index into the curve list below
 *   [1, 41)   entropy for tecdsa_keygen_from_entropy
 *   [41, ...) digest bytes, any length
 *
 * Every input is valid: key generation accepts arbitrary entropy and signing
 * accepts any digest length. Short inputs are zero-padded so the fuzzer does
 * not fill the corpus with cases that never reach the arithmetic. One curve
 * per input keeps the cost to one keygen, one sign and one verify.
 *
 * Build and run with `make fuzz-sign`.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "curve.h"
#include "tecdsa.h"

/* Both curves use the same fixed sizes. */
#define ENTROPY_OFF 1
#define ENTROPY_BYTES TECDSA_P256_ENTROPY_BYTES
#define HASH_OFF (ENTROPY_OFF + ENTROPY_BYTES)
#define PRIV_BYTES TECDSA_P256_PRIVATE_KEY_BYTES
#define PUB_BYTES TECDSA_P256_PUBLIC_KEY_BYTES
#define SIG_BYTES TECDSA_P256_SIGNATURE_BYTES

/* Order is the contract with fuzz/seed.c's curve table. */
static const tecdsa_curve* const curves[] = {&tecdsa_p256, &tecdsa_secp256k1};

#define NCURVES (sizeof curves / sizeof curves[0])

static void require(int ok) {
  if (!ok) abort();
}

/* Curves that request low-s (currently secp256k1) must emit s <= floor(n/2).
 * Plain ECDSA verification would accept the high-s form too. */
static void check_low_s(const curve_t* c, const uint8_t* sig) {
  limb_t half[BIGINT_MAX_LIMBS], s[BIGINT_MAX_LIMBS];

  bigint_shr(half, c->order, c->limbs, 1);
  bigint_from_bytes(s, c->limbs, sig + c->bytes, c->bytes);
  require(bigint_cmp(s, half, c->limbs) <= 0);
}

static void check_curve(const tecdsa_curve* curve, const uint8_t* entropy,
                        const uint8_t* hash, size_t hash_len) {
  curve_t c;
  uint8_t priv[PRIV_BYTES], pub[PUB_BYTES], sig[SIG_BYTES];

  require(curve_load(&c, curve));
  require(c.bytes == PRIV_BYTES);
  require(tecdsa_keygen_from_entropy(curve, entropy, priv, pub) == TECDSA_OK);
  require(tecdsa_sign(curve, sig, priv, hash, hash_len) == TECDSA_OK);
  require(tecdsa_verify(curve, sig, pub, hash, hash_len) == TECDSA_OK);
  if (c.low_s) check_low_s(&c, sig);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  /* One byte past the fields so the zero-length digest pointer is real. */
  uint8_t padded[HASH_OFF + 1];
  const uint8_t* entropy;
  const uint8_t* hash;
  size_t hash_len = 0;
  uint8_t selector;

  if (size <= HASH_OFF) {
    memset(padded, 0, sizeof padded);
    if (size) memcpy(padded, data, size);
    selector = padded[0];
    entropy = padded + ENTROPY_OFF;
    hash = padded + HASH_OFF;
  } else {
    selector = data[0];
    entropy = data + ENTROPY_OFF;
    hash = data + HASH_OFF;
    hash_len = size - HASH_OFF;
  }

  check_curve(curves[selector % NCURVES], entropy, hash, hash_len);
  return 0;
}
