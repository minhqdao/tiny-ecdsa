/* Operating-system randomness. The only file with platform-specific code. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1 /* makes getrandom() visible under -std=c99 */
#endif

#include "rng.h"

#if defined(_WIN32)

#include <bcrypt.h>
#include <windows.h>

int rng_fill(uint8_t* buf, size_t len) {
  return BCryptGenRandom(NULL, buf, (ULONG)len,
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0
             ? 0
             : -1;
}

#elif defined(__linux__)

#include <errno.h>
#include <sys/random.h>
#include <sys/types.h>

int rng_fill(uint8_t* buf, size_t len) {
  while (len > 0) {
    ssize_t n = getrandom(buf, len, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    buf += n;
    len -= (size_t)n;
  }
  return 0;
}

#elif defined(__APPLE__)

#include <sys/random.h>
#include <unistd.h>

int rng_fill(uint8_t* buf, size_t len) {
  while (len > 0) {
    size_t n = len > 256 ? 256 : len; /* getentropy() limit */
    if (getentropy(buf, n) != 0) return -1;
    buf += n;
    len -= n;
  }
  return 0;
}

#else

#include <stdio.h>

int rng_fill(uint8_t* buf, size_t len) {
  FILE* f = fopen("/dev/urandom", "rb");
  size_t got;
  if (f == NULL) return -1;
  got = fread(buf, 1, len, f);
  fclose(f);
  return got == len ? 0 : -1;
}

#endif
