/* Helper for tests/interop.py (see `make interop`).
 *
 *   interop sign <in> <out>   in:  "entropy digest" per line, hex
 *                             out: "priv pub digest sig" per line, hex
 *   interop verify <in>       in:  "valid|invalid pub digest sig" per line, hex
 *                             exits with status 1 if tecdsa_verify disagrees
 */
#include <stdio.h>
#include <string.h>

#include "tecdsa.h"

#define LINE_SIZE 1024

static int hex_digit(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decodes exactly n bytes of hex. Returns 0 on success, -1 otherwise. */
static int unhex(const char* hex, uint8_t* out, size_t n) {
  size_t i;
  if (strlen(hex) != 2 * n) return -1;
  for (i = 0; i < n; i++) {
    int hi = hex_digit(hex[2 * i]);
    int lo = hex_digit(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return -1;
    out[i] = (uint8_t)(hi * 16 + lo);
  }
  return 0;
}

static void put_hex(FILE* f, const uint8_t* p, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
}

/* Splits a line into at most max whitespace-separated tokens. */
static int split(char* line, char** tok, int max) {
  int n = 0;
  char* t = strtok(line, " \t\r\n");
  while (t != NULL && n < max) {
    tok[n++] = t;
    t = strtok(NULL, " \t\r\n");
  }
  return n;
}

static int run_sign(const char* in_path, const char* out_path) {
  FILE* in = fopen(in_path, "r");
  FILE* out = fopen(out_path, "w");
  char line[LINE_SIZE];
  int lineno = 0, rc = 0;

  if (in == NULL || out == NULL) {
    perror(in == NULL ? in_path : out_path);
    if (in != NULL) fclose(in);
    if (out != NULL) fclose(out);
    return 1;
  }
  while (rc == 0 && fgets(line, sizeof line, in) != NULL) {
    char* tok[2];
    uint8_t entropy[TECDSA_P256_ENTROPY_BYTES];
    uint8_t digest[TECDSA_SHA256_DIGEST_BYTES];
    uint8_t priv[TECDSA_P256_PRIVATE_KEY_BYTES];
    uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
    uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
    int n;

    lineno++;
    n = split(line, tok, 2);
    if (n == 0) continue;
    if (n != 2 || unhex(tok[0], entropy, sizeof entropy) != 0 ||
        unhex(tok[1], digest, sizeof digest) != 0) {
      fprintf(stderr, "%s:%d: bad line\n", in_path, lineno);
      rc = 1;
    } else if (tecdsa_keygen_from_entropy(&tecdsa_p256, entropy, priv, pub) !=
                   TECDSA_OK ||
               tecdsa_sign(&tecdsa_p256, sig, priv, digest, sizeof digest) !=
                   TECDSA_OK) {
      fprintf(stderr, "%s:%d: library call failed\n", in_path, lineno);
      rc = 1;
    } else {
      put_hex(out, priv, sizeof priv);
      fputc(' ', out);
      put_hex(out, pub, sizeof pub);
      fputc(' ', out);
      put_hex(out, digest, sizeof digest);
      fputc(' ', out);
      put_hex(out, sig, sizeof sig);
      fputc('\n', out);
    }
  }
  fclose(in);
  if (fclose(out) != 0) rc = 1;
  return rc;
}

static int run_verify(const char* in_path) {
  FILE* in = fopen(in_path, "r");
  char line[LINE_SIZE];
  int lineno = 0, checked = 0, wrong = 0;

  if (in == NULL) {
    perror(in_path);
    return 1;
  }
  while (fgets(line, sizeof line, in) != NULL) {
    char* tok[4];
    uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
    uint8_t digest[TECDSA_SHA256_DIGEST_BYTES];
    uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
    int n, expect_valid, rc;

    lineno++;
    n = split(line, tok, 4);
    if (n == 0) continue;
    if (n != 4 ||
        (strcmp(tok[0], "valid") != 0 && strcmp(tok[0], "invalid") != 0) ||
        unhex(tok[1], pub, sizeof pub) != 0 ||
        unhex(tok[2], digest, sizeof digest) != 0 ||
        unhex(tok[3], sig, sizeof sig) != 0) {
      fprintf(stderr, "%s:%d: bad line\n", in_path, lineno);
      fclose(in);
      return 1;
    }
    expect_valid = strcmp(tok[0], "valid") == 0;
    rc = tecdsa_verify(&tecdsa_p256, sig, pub, digest, sizeof digest);
    checked++;
    if ((rc == TECDSA_OK) != expect_valid) {
      printf("FAIL line %d: expected %s, tecdsa_verify returned %d\n", lineno,
             tok[0], rc);
      wrong++;
    }
  }
  fclose(in);
  printf("interop: %d verification lines checked, %d wrong\n", checked, wrong);
  return wrong != 0;
}

int main(int argc, char** argv) {
  if (argc == 4 && strcmp(argv[1], "sign") == 0)
    return run_sign(argv[2], argv[3]);
  if (argc == 3 && strcmp(argv[1], "verify") == 0) return run_verify(argv[2]);
  fprintf(stderr, "usage: %s sign <in> <out> | %s verify <in>\n", argv[0],
          argv[0]);
  return 2;
}
