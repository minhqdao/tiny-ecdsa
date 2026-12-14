# Changelog

## Unreleased

- Add a dudect-style statistical timing check (`make dudect`).
- Fuzz key generation and signing in addition to verification; the signing
  harness checks roundtrips and secp256k1 low-s output.

## 0.2.0 - 2026-12-14

- Add secp256k1 support (`tecdsa_secp256k1`). The Wycheproof, interop,
  fuzzing and constant-time checks cover both curves.
- secp256k1 signing normalizes `s` to the low-s form (`s <= n/2`) that
  Bitcoin (BIP-62) and Ethereum (EIP-2) require. Verification still accepts
  both `(r, s)` and `(r, n - s)`; P-256 signing is unchanged.
- Reject curve parameters that do not fit the fixed-size buffers, and check
  them in `tecdsa_keygen` before it draws entropy.

## 0.1.1 - 2026-12-14

- Montgomery multiplication replaces bit-by-bit modular multiplication in
  field and scalar arithmetic. A key operation now takes about 4.6 ms instead
  of about 75 ms on the author's machine; no public API changes.
- Zero unused limbs when building Montgomery contexts, and extend the modular
  arithmetic tests for aliasing and zero inverses.

## 0.1.0 - 2026-12-10

First release.

- ECDSA on P-256: key generation, public key derivation, signing and
  verification.
- Deterministic nonces (RFC 6979 with HMAC-SHA-256), so signing needs no
  randomness.
- Byte-based API in `tecdsa.h`: 64-byte `r || s` signatures and 65-byte
  uncompressed public keys.
- Key generation from the OS random number generator, or from entropy you
  supply (`tecdsa_keygen_from_entropy`). `make NO_OS_RNG=1` leaves out all
  platform-specific code.
- Key generation, public key derivation and signing are written to avoid
  secret-dependent branches and memory accesses, using complete projective
  addition formulas and double-and-add-always scalar multiplication.
- Own implementations of big integers, modular arithmetic, SHA-256, HMAC and
  RFC 6979. No external dependencies.
- Known-answer tests, Project Wycheproof vectors (`make wycheproof`), an
  OpenSSL interop check (`make interop`), a timing smoke test (`make timing`)
  and a libFuzzer harness for verification (`make fuzz`). See `SECURITY.md`
  for limits.
- A Valgrind-based constant-time check (`make ctcheck`) on Linux.
- MIT license, `README.md` and `SECURITY.md`. Wycheproof vectors are
  Apache-2.0; see `tests/vectors/`.
