/* Runs the Project Wycheproof ECDSA vectors (P-256, SHA-256, IEEE P1363
 * signatures) against tecdsa_verify.
 *
 * The vectors are in tests/vectors/ecdsa_secp256r1_sha256_p1363.txt, converted
 * from the original JSON by tests/vectors/convert_wycheproof.py.
 *
 *   valid   -> tecdsa_verify must return TECDSA_OK
 *   invalid -> tecdsa_verify must not return TECDSA_OK
 *
 * Some invalid vectors carry a signature that isn't 64 bytes long. Our API only
 * takes a fixed-size r || s, so those can't be expressed and are skipped. Any
 * other result (Wycheproof also has "acceptable") is reported as a failure, so
 * a new vector file forces a decision instead of passing silently.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tecdsa.h"
#include "test.h"

#define LINE_SIZE 4096
#define DEFAULT_PATH "tests/vectors/ecdsa_secp256r1_sha256_p1363.txt"

static int hex_digit(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decodes a hex field ("-" means empty). Returns the byte count, or -1 if the
 * field is malformed. On success *out is a malloc'd buffer (never NULL). */
static long decode_hex(const char* hex, uint8_t** out) {
  size_t n, i;

  *out = NULL;
  if (strcmp(hex, "-") == 0) hex = "";
  n = strlen(hex);
  if (n % 2 != 0) return -1;
  *out = (uint8_t*)malloc(n / 2 + 1);
  if (*out == NULL) return -1;
  for (i = 0; i < n / 2; i++) {
    int hi = hex_digit(hex[2 * i]);
    int lo = hex_digit(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      free(*out);
      *out = NULL;
      return -1;
    }
    (*out)[i] = (uint8_t)(hi * 16 + lo);
  }
  return (long)(n / 2);
}

static void fail(const char* tc_id, const char* what, const char* comment) {
  printf("FAIL tcId %s: %s (%s)\n", tc_id, what, comment);
  failures++;
}

int main(int argc, char** argv) {
  const char* path = argc > 1 ? argv[1] : DEFAULT_PATH;
  FILE* f = fopen(path, "r");
  char line[LINE_SIZE];
  int valid = 0, invalid = 0, skipped = 0, expected = 0;

  if (f == NULL) {
    perror(path);
    return 1;
  }

  while (fgets(line, sizeof line, f) != NULL) {
    char* tok[5];
    const char* comment;
    const char* id;
    uint8_t *pub, *msg, *sig;
    uint8_t digest[TECDSA_SHA256_DIGEST_BYTES];
    long pub_len, msg_len, sig_len;
    int is_valid, i;

    if (line[0] == '#') {
      /* "# tests: N" lets a truncated file be detected below. */
      if (strncmp(line, "# tests: ", 9) == 0) expected = atoi(line + 9);
      continue;
    }
    if (line[0] == '\n' || line[0] == '\r') continue;
    if (strchr(line, '\n') == NULL && !feof(f)) {
      fail("?", "line too long", "vector file");
      break;
    }

    /* tcId result public-key message signature comment... */
    for (i = 0; i < 5; i++) {
      tok[i] = strtok(i == 0 ? line : NULL, " \t\r\n");
      if (tok[i] == NULL) break;
    }
    if (i < 5) {
      fail(i > 0 ? tok[0] : "?", "malformed line", "");
      continue;
    }
    id = tok[0];
    comment = strtok(NULL, "\r\n");
    if (comment == NULL) comment = "";

    pub_len = decode_hex(tok[2], &pub);
    msg_len = decode_hex(tok[3], &msg);
    sig_len = decode_hex(tok[4], &sig);
    is_valid = strcmp(tok[1], "valid") == 0;

    if (pub_len != TECDSA_P256_PUBLIC_KEY_BYTES || msg_len < 0 || sig_len < 0) {
      fail(id, "bad hex or key length in the vector file", comment);
    } else if (!is_valid && strcmp(tok[1], "invalid") != 0) {
      fail(id, "unhandled result type", comment);
    } else if (sig_len != TECDSA_P256_SIGNATURE_BYTES) {
      if (is_valid) {
        fail(id, "valid vector with a signature we cannot express", comment);
      } else {
        skipped++;
      }
    } else {
      int rc;
      tecdsa_sha256(msg, (size_t)msg_len, digest);
      rc = tecdsa_verify(&tecdsa_p256, sig, pub, digest, sizeof digest);
      if (is_valid) {
        valid++;
        if (rc != TECDSA_OK) fail(id, "valid signature rejected", comment);
      } else {
        invalid++;
        if (rc == TECDSA_OK) fail(id, "invalid signature accepted", comment);
      }
    }
    free(pub);
    free(msg);
    free(sig);
  }
  fclose(f);

  if (expected == 0) {
    fail("?", "no test count in the vector file", path);
  } else if (valid + invalid + skipped != expected) {
    fail("?", "vector file truncated or has unparsed lines", path);
  }
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  printf(
      "wycheproof: %d valid and %d invalid vectors checked, %d skipped "
      "(signature not 64 bytes)\n",
      valid, invalid, skipped);
  return 0;
}
