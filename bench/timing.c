#include <stdio.h>
#include <string.h>
#include <time.h>

#include "tecdsa.h"

#define KEYS 4
#define ROUNDS 5

static double seconds(const uint8_t* priv) {
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  clock_t t0 = clock();
  tecdsa_pubkey_from_priv(&tecdsa_p256, pub, priv);
  return (double)(clock() - t0) / CLOCKS_PER_SEC;
}

int main(void) {
  uint8_t keys[KEYS][TECDSA_P256_PRIVATE_KEY_BYTES];
  const char* names[KEYS] = {"d = 1", "single high bit", "alternating bits",
                             "mostly ones"};
  double best[KEYS], lo, hi;

  memset(keys, 0, sizeof keys);
  keys[0][31] = 1;           /* almost all leading zeros */
  keys[1][0] = 0x80;         /* one set bit, at the top   */
  memset(keys[2], 0xAA, 32); /* half the bits set         */
  memset(keys[3], 0xFF, 32);
  keys[3][0] = 0x7F; /* nearly all bits set       */

  for (int k = 0; k < KEYS; k++) best[k] = 1e9;
  for (int round = 0; round < ROUNDS; round++) {
    for (int k = 0; k < KEYS; k++) {
      double t = seconds(keys[k]);
      if (t < best[k]) best[k] = t;
    }
  }

  lo = hi = best[0];
  for (int k = 0; k < KEYS; k++) {
    printf("%-18s %8.1f ms\n", names[k], best[k] * 1000.0);
    if (best[k] < lo) lo = best[k];
    if (best[k] > hi) hi = best[k];
  }
  printf("slowest / fastest = %.3f\n", hi / lo);
  return 0;
}
