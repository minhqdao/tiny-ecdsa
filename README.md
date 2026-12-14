# tiny-ecdsa

[![CI](https://github.com/minhqdao/tiny-ecdsa/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/minhqdao/tiny-ecdsa/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small C library for ECDSA P-256 and secp256k1 with no external dependencies.

It hasn't been audited. See [SECURITY.md](SECURITY.md) before relying on it.

## Development

```sh
make                  # build libtecdsa.a and the example
make test             # run the test suite
make wycheproof       # run Wycheproof verification vectors
make interop          # check against OpenSSL (needs Python)
make timing           # timing smoke test
make dudect           # statistical timing check (sign and keygen)
make fuzz             # fuzz verification, signing and keygen (60s each)
make ctcheck          # Valgrind constant-time check (Linux)
```

Fuzzing needs a clang with libFuzzer; GCC and Apple clang won't work. On
macOS, install Homebrew LLVM (`brew install llvm`) or set `FUZZ_CC` to a
clang that has libFuzzer. Set `FUZZ_SECONDS=n` to change the run length.

Set `DUDECT_N=n` (1000-1000000) to change the number of samples per class used
by `make dudect` (default 2000).

For `make interop`, create a local environment first:

```sh
python3 -m venv .venv
.venv/bin/pip install -r tests/requirements.txt
```

`make timing` and `make fuzz` are smoke tests; `make wycheproof` and
`make interop` check against independent implementations. See
[SECURITY.md](SECURITY.md).

## Use

```c
#include <string.h>

#include "tecdsa.h"

const char *msg = "Hello, tiny-ecdsa!";
size_t msg_len = strlen(msg);

uint8_t priv[TECDSA_P256_PRIVATE_KEY_BYTES];
uint8_t pub[TECDSA_P256_PUBLIC_KEY_BYTES];
uint8_t sig[TECDSA_P256_SIGNATURE_BYTES];
uint8_t digest[TECDSA_SHA256_DIGEST_BYTES];

/* Generates a key pair using OS randomness. */
tecdsa_keygen(&tecdsa_p256, priv, pub);

/* Hashes the message into a 32-byte digest. */
tecdsa_sha256((const uint8_t *)msg, msg_len, digest);

/* Signs the digest; no randomness is needed (RFC 6979). */
tecdsa_sign(&tecdsa_p256, sig, priv, digest, sizeof digest);

if (tecdsa_verify(&tecdsa_p256, sig, pub, digest, sizeof digest) == TECDSA_OK) {
  /* valid */
}
```

For secp256k1, pass `&tecdsa_secp256k1` to the same calls and use the
`TECDSA_SECP256K1_*` size macros.

Compile with:

```sh
cc -std=c99 -Iinclude myprog.c libtecdsa.a -o myprog
```

On Windows, add `-lbcrypt` after `libtecdsa.a`.

A complete program is in [examples/sign_verify.c](examples/sign_verify.c).

More details:

- `tecdsa_keygen` needs entropy. By default it asks the OS; use
  `tecdsa_keygen_from_entropy` to supply your own, or `make NO_OS_RNG=1`
  to leave out all platform code.
- Signatures are 64 bytes, `r || s`. Public keys are 65 bytes, uncompressed.
- secp256k1 signing produces low-s signatures (`s <= n/2`), which Bitcoin
  (BIP-62) and Ethereum (EIP-2) require. Verification accepts both `(r, s)`
  and `(r, n - s)` on every curve.

## Limits

- A key operation takes about 4.6 ms on my machine. It's plain C with
  Montgomery multiplication and no curve-specific tricks, so it's slower than
  libraries with hand-tuned code.
- DER and compressed keys aren't implemented yet.

## License

[MIT](LICENSE).

The Wycheproof vectors in [tests/vectors/](tests/vectors/) are Apache-2.0; see
[LICENSE](tests/vectors/LICENSE) and [NOTICE](tests/vectors/NOTICE).
