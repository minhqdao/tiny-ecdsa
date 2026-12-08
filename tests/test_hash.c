#include <stdio.h>
#include <string.h>

#include "hmac.h"
#include "sha256.h"
#include "test.h"

static void to_hex(char* out, const uint8_t* in, size_t len) {
  for (size_t i = 0; i < len; i++) snprintf(out + 2 * i, 3, "%02x", in[i]);
}

#define CHECK_HEX(got, expected)            \
  do {                                      \
    char hex_[2 * SHA256_DIGEST_LEN + 1];   \
    to_hex(hex_, (got), SHA256_DIGEST_LEN); \
    CHECK(strcmp(hex_, (expected)) == 0);   \
  } while (0)

static void sha_str(const char* s, uint8_t* out) {
  sha256((const uint8_t*)s, strlen(s), out);
}

static void test_sha256(void) {
  uint8_t d[SHA256_DIGEST_LEN];
  uint8_t chunk[1000];
  sha256_ctx ctx;

  sha_str("", d);
  CHECK_HEX(d,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

  sha_str("abc", d);
  CHECK_HEX(d,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  /* 56 bytes: the padding spills into a second block. */
  sha_str("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", d);
  CHECK_HEX(d,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

  /* Incremental: same result when the input arrives in pieces. */
  sha256_init(&ctx);
  sha256_update(&ctx, (const uint8_t*)"a", 1);
  sha256_update(&ctx, (const uint8_t*)"bc", 2);
  sha256_final(&ctx, d);
  CHECK_HEX(d,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  /* One million 'a'. */
  memset(chunk, 'a', sizeof chunk);
  sha256_init(&ctx);
  for (int i = 0; i < 1000; i++) sha256_update(&ctx, chunk, sizeof chunk);
  sha256_final(&ctx, d);
  CHECK_HEX(d,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

/* RFC 4231 test cases 1, 2 and 6. */
static void test_hmac(void) {
  uint8_t key[131], d[SHA256_DIGEST_LEN];
  const char* msg;

  memset(key, 0x0b, 20);
  msg = "Hi There";
  hmac_sha256(key, 20, (const uint8_t*)msg, strlen(msg), d);
  CHECK_HEX(d,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

  msg = "what do ya want for nothing?";
  hmac_sha256((const uint8_t*)"Jefe", 4, (const uint8_t*)msg, strlen(msg), d);
  CHECK_HEX(d,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

  /* Key longer than the block size: exercises the hash-the-key path. */
  memset(key, 0xaa, 131);
  msg = "Test Using Larger Than Block-Size Key - Hash Key First";
  hmac_sha256(key, 131, (const uint8_t*)msg, strlen(msg), d);
  CHECK_HEX(d,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

int main(void) {
  test_sha256();
  test_hmac();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  puts("hash: all tests passed");
  return 0;
}
