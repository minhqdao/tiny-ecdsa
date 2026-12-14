/* Statistical timing check (dudect-style, see `make dudect`).
 *
 * Every sample runs one operation on a secret from one of two classes: a
 * fixed secret and one of a pool of random ones. The two classes get exactly
 * n samples each, in shuffled order. If the timing
 * depends on the secret, Welch's t-test separates the classes. Full-sample
 * |t| >= 4.5 is a leak; so is |t| > 10 in a sliding window.
 *
 * This is statistical evidence, not a proof: it needs a quiet machine, and at
 * the default sample count it resolves differences of about 0.5% of the
 * runtime on my machine. `make ctcheck` covers the structural side.
 *
 *   dudect [sign|keygen] [samples-per-class]
 */

#define _POSIX_C_SOURCE 200809L

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "tecdsa.h"

#define POOL 32     /* random secrets to cycle through */
#define CROP 0.99   /* keep the fastest 99% of each class */
#define WINDOW 500  /* samples per sliding t-test */
#define STEP 50     /* recompute it every STEP samples */
#define WARMUP 100  /* unmeasured calls before collecting */
#define THRESHOLD 4.5
#define WINDOW_THRESHOLD 10.0
#define DEFAULT_N 2000
#define MAX_SAMPLES 1000000UL

typedef struct {
  const char* name;
  size_t secret_bytes;
  int raw; /* the secret is entropy, not a private key */
  void (*op)(const uint8_t* secret);
} test_t;

static const tecdsa_curve* g_curve;
static uint64_t g_rng = 0x9E3779B97F4A7C15ull;
static volatile uint8_t g_sink;

static void require(int ok) {
  if (!ok) abort();
}

static uint64_t next_rand(void) {
  uint64_t z = (g_rng += 0x9E3779B97F4A7C15ull);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
  return z ^ (z >> 31);
}

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* The key is the secret, so the digest is fixed. */
static void op_sign(const uint8_t* key) {
  static const uint8_t digest[TECDSA_SHA256_DIGEST_BYTES] = {0x42};
  uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
  require(tecdsa_sign(g_curve, sig, key, digest, sizeof digest) == TECDSA_OK);
  g_sink ^= sig[0];
}

static void op_keygen(const uint8_t* entropy) {
  uint8_t priv[TECDSA_P256_PRIVATE_KEY_BYTES];
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  require(tecdsa_keygen_from_entropy(g_curve, entropy, priv, pub) == TECDSA_OK);
  g_sink ^= pub[0];
}

/* Turns a tag into a secret: entropy itself, or the key derived from it. */
static void make_secret(const test_t* t, uint8_t* dst, uint64_t tag) {
  uint8_t entropy[TECDSA_P256_ENTROPY_BYTES];
  uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
  size_t i;

  for (i = 0; i < sizeof entropy; i++)
    entropy[i] = (uint8_t)(tag >> (8 * (i % 8))) ^ (uint8_t)i;

  if (t->raw) {
    memcpy(dst, entropy, t->secret_bytes);
    return;
  }
  require(tecdsa_keygen_from_entropy(g_curve, entropy, dst, pub) == TECDSA_OK);
}

static double mean(const double* x, size_t n) {
  double s = 0;
  size_t i;
  for (i = 0; i < n; i++) s += x[i];
  return s / (double)n;
}

static double variance(const double* x, size_t n, double m) {
  double s = 0;
  size_t i;
  for (i = 0; i < n; i++) s += (x[i] - m) * (x[i] - m);
  return s / (double)(n - 1);
}

static double welch(const double* a, size_t na, const double* b, size_t nb) {
  double ma = mean(a, na), mb = mean(b, nb);
  double va = variance(a, na, ma), vb = variance(b, nb, mb);
  return (ma - mb) / sqrt(va / (double)na + vb / (double)nb);
}

static int cmp_double(const void* pa, const void* pb) {
  double a = *(const double*)pa, b = *(const double*)pb;
  return (a > b) - (a < b);
}

/* Drops the slowest 1%: OS interrupts, not the code. Sorting is harmless
 * because only the mean and the variance are used afterwards. */
static size_t crop(double* x, size_t n) {
  qsort(x, n, sizeof *x, cmp_double);
  return (size_t)((double)n * CROP);
}

static int run(const test_t* t, const char* label, size_t n) {
  double* a = malloc(n * sizeof *a);
  double* b = malloc(n * sizeof *b);
  uint8_t* order = malloc(2 * n);
  uint8_t* pool = malloc(POOL * t->secret_bytes);
  uint8_t fixed[TECDSA_P256_ENTROPY_BYTES];
  size_t na = 0, nb = 0, i;
  double max_t = 0, tv;
  int fail;

  if (!a || !b || !order || !pool) {
    fprintf(stderr, "out of memory\n");
    exit(1);
  }

  make_secret(t, fixed, 0);
  for (i = 0; i < POOL; i++)
    make_secret(t, pool + i * t->secret_bytes, next_rand());
  /* Warm both classes so neither gets a cache/predictor head start. */
  for (i = 0; i < WARMUP; i++)
    t->op(i & 1 ? pool + ((i / 2) % POOL) * t->secret_bytes : fixed);

  /* Exactly n of each class, so neither array can overflow, then shuffle so
   * the class still doesn't correlate with time. */
  for (i = 0; i < n; i++) order[i] = 0;
  for (i = n; i < 2 * n; i++) order[i] = 1;
  for (i = 2 * n; i > 1; i--) {
    size_t j = (size_t)(next_rand() % i);
    uint8_t tmp = order[i - 1];
    order[i - 1] = order[j];
    order[j] = tmp;
  }

  for (i = 0; i < 2 * n; i++) {
    int cls = order[i];
    const uint8_t* secret =
        cls ? pool + (size_t)((next_rand() >> 32) % POOL) * t->secret_bytes
            : fixed;
    uint64_t start = now_ns();
    t->op(secret);
    if (cls) b[nb++] = (double)(now_ns() - start);
    else a[na++] = (double)(now_ns() - start);
  }

  for (i = WINDOW; i <= na && i <= nb; i += STEP) {
    tv = fabs(welch(a + i - WINDOW, WINDOW, b + i - WINDOW, WINDOW));
    if (tv > max_t) max_t = tv;
  }

  na = crop(a, na);
  nb = crop(b, nb);
  tv = welch(a, na, b, nb);

  fail = fabs(tv) >= THRESHOLD || max_t > WINDOW_THRESHOLD;
  printf("%-24s %4zu/%-4zu  t = %6.2f  max|t| = %5.2f  %s\n", label, na, nb, tv,
         max_t, fail ? "FAIL" : "ok");

  free(a);
  free(b);
  free(order);
  free(pool);
  return fail;
}

int main(int argc, char** argv) {
  static const struct {
    const char* name;
    const tecdsa_curve* curve;
  } curves[] = {{"P-256", &tecdsa_p256}, {"secp256k1", &tecdsa_secp256k1}};
  static const test_t tests[] = {
      {"signing", TECDSA_P256_PRIVATE_KEY_BYTES, 0, op_sign},
      {"keygen", TECDSA_P256_ENTROPY_BYTES, 1, op_keygen},
  };
  const char* what = argc > 1 ? argv[1] : "sign";
  const test_t* test = NULL;
  size_t n = DEFAULT_N, i, j;
  int failed = 0;

  if (*what)
    for (i = 0; i < sizeof tests / sizeof tests[0]; i++)
      if (strncmp(what, tests[i].name, strlen(what)) == 0) test = &tests[i];
  if (argc > 2) {
    char* end;
    unsigned long parsed = strtoul(argv[2], &end, 10);
    if (*end != '\0' || parsed > MAX_SAMPLES) {
      fprintf(stderr, "invalid sample count: %s\n", argv[2]);
      return 2;
    }
    n = (size_t)parsed;
  }
  if (!test || n < 2 * WINDOW) {
    fprintf(stderr, "usage: %s [sign|keygen] [samples-per-class %d..%lu]\n",
            argv[0], 2 * WINDOW, MAX_SAMPLES);
    return 2;
  }

  printf("dudect: %zu samples per class, slowest %d%% discarded\n\n", n,
         (int)((1.0 - CROP) * 100));

  for (j = 0; j < sizeof curves / sizeof curves[0]; j++) {
    char label[64];
    g_curve = curves[j].curve;
    snprintf(label, sizeof label, "%s %s", curves[j].name, test->name);
    if (run(test, label, n)) failed = 1;
  }

  printf("\n%s (|t| >= %.1f or max|t| > %.1f means the timing depends on the "
         "secret)\n",
         failed ? "LEAK" : "no timing difference detected", THRESHOLD,
         WINDOW_THRESHOLD);
  return failed;
}
