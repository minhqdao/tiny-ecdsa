/* libFuzzer harness for tecdsa_verify.
 *
 * Input layout:
 *   [0, 65)    public key, SEC1 uncompressed: 0x04 || X || Y
 *   [65, 129)  signature: r || s, big-endian
 *   [129, ...) digest bytes, any length
 *
 * Verification is the only entry point that consumes untrusted input, so it is
 * the one worth fuzzing: anything that crashes here is reachable from the
 * network. The interesting paths are the key decoder (prefix byte, range
 * check, curve equation) and the range checks on r and s.
 *
 * Every input is checked against both curves. They share the code but not the
 * constants, so the same bytes exercise different modular arithmetic.
 *
 * Build and run with `make fuzz`.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "tecdsa.h"

/* Both curves use 65-byte keys and 64-byte signatures. */
#define PUB_OFF 0
#define SIG_OFF TECDSA_P256_PUBLIC_KEY_BYTES
#define HASH_OFF (SIG_OFF + TECDSA_P256_SIGNATURE_BYTES)

static void check(const tecdsa_curve* curve, const uint8_t* buf,
                  size_t digest_len) {
  tecdsa_verify(curve, buf + SIG_OFF, buf + PUB_OFF, buf + HASH_OFF,
                digest_len);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  /* One byte past the fields so the zero-length digest pointer below is a real
   * byte rather than a one-past-the-end pointer. */
  uint8_t padded[HASH_OFF + 1];

  /* Inputs no longer than the fixed fields are zero-padded rather than dropped.
   * An early return would give the fuzzer a free branch: cheap to hit, worth
   * no coverage, and it fills the corpus with inputs that never reach the
   * decoder. The padding also keeps the digest pointer below off the end. */
  if (size <= HASH_OFF) {
    memset(padded, 0, sizeof padded);
    if (size) memcpy(padded, data, size);
    check(&tecdsa_p256, padded, 0);
    check(&tecdsa_secp256k1, padded, 0);
    return 0;
  }

  check(&tecdsa_p256, data, size - HASH_OFF);
  check(&tecdsa_secp256k1, data, size - HASH_OFF);
  return 0;
}
