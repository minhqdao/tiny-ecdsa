#ifndef TECDSA_H
#define TECDSA_H

#include <stddef.h>
#include <stdint.h>

/* Constant-time notes: key generation, public-key derivation and signing are
 * written to avoid secret-dependent branches and memory accesses (the private
 * key and the nonce never steer control flow). Verification handles only
 * public data. This is a best-effort property of portable C, not a formal
 * guarantee; see SECURITY.md. */

#ifdef __cplusplus
extern "C" {
#endif

#define TECDSA_VERSION "0.1.1"

enum {
  TECDSA_OK = 0,
  TECDSA_ERR_INVALID_ARG =
      -1, /* NULL pointer, or malformed / out-of-range key */
  TECDSA_ERR_BAD_SIGNATURE = -2, /* the signature does not verify */
  TECDSA_ERR_RNG = -3            /* the operating system's RNG failed */
};

/* A curve. Pass &tecdsa_p256 or &tecdsa_secp256k1; the type is opaque. */
typedef struct tecdsa_curve tecdsa_curve;
extern const tecdsa_curve tecdsa_p256;
extern const tecdsa_curve tecdsa_secp256k1;

/* Sizes in bytes for P-256. */
#define TECDSA_P256_PRIVATE_KEY_BYTES 32 /* big-endian scalar */
/* SEC1 uncompressed: 0x04 || X || Y */
#define TECDSA_P256_PUBLIC_KEY_BYTES 65
#define TECDSA_P256_SIGNATURE_BYTES 64 /* r || s, big-endian, fixed width */
#define TECDSA_P256_ENTROPY_BYTES 40   /* input of tecdsa_keygen_from_entropy */

/* The same sizes for secp256k1. */
#define TECDSA_SECP256K1_PRIVATE_KEY_BYTES 32
#define TECDSA_SECP256K1_PUBLIC_KEY_BYTES 65
#define TECDSA_SECP256K1_SIGNATURE_BYTES 64
#define TECDSA_SECP256K1_ENTROPY_BYTES 40

#define TECDSA_SHA256_DIGEST_BYTES 32

/* The sizes above, for whichever curve is passed. */
size_t tecdsa_privkey_size(const tecdsa_curve* c);
size_t tecdsa_pubkey_size(const tecdsa_curve* c);
size_t tecdsa_sig_size(const tecdsa_curve* c);
size_t tecdsa_entropy_size(const tecdsa_curve* c);

/* Derives a key pair from caller-supplied random bytes (tecdsa_entropy_size(c)
 * of them, from a cryptographically secure source). Deterministic: the same
 * bytes always give the same key. Uses the "extra random bits" method of
 * FIPS 186-5, so the key is uniform up to a negligible bias. */
int tecdsa_keygen_from_entropy(const tecdsa_curve* c, const uint8_t* entropy,
                               uint8_t* priv, uint8_t* pub);

#ifndef TECDSA_NO_OS_RNG
/* Generates a key pair using the operating system's RNG.
 * Returns TECDSA_ERR_RNG if the OS cannot provide randomness. */
int tecdsa_keygen(const tecdsa_curve* c, uint8_t* priv, uint8_t* pub);
#endif

/* Computes the public key for a private key. */
int tecdsa_pubkey_from_priv(const tecdsa_curve* c, uint8_t* pub,
                            const uint8_t* priv);

/* Signs a message digest. The nonce is derived deterministically (RFC 6979),
 * so no randomness is needed. secp256k1 signatures are normalized to the
 * low-s form (s <= n/2), as Bitcoin (BIP-62) and Ethereum (EIP-2) require;
 * P-256 returns the s that RFC 6979 produces. */
int tecdsa_sign(const tecdsa_curve* c, uint8_t* sig, const uint8_t* priv,
                const uint8_t* hash, size_t hash_len);

/* Returns TECDSA_OK if sig is a valid signature of the digest under pub,
 * TECDSA_ERR_BAD_SIGNATURE if not, TECDSA_ERR_INVALID_ARG for a malformed key.
 */
int tecdsa_verify(const tecdsa_curve* c, const uint8_t* sig, const uint8_t* pub,
                  const uint8_t* hash, size_t hash_len);

/* Convenience: SHA-256 of a message. */
void tecdsa_sha256(const uint8_t* data, size_t len,
                   uint8_t out[TECDSA_SHA256_DIGEST_BYTES]);

#ifdef __cplusplus
}
#endif

#endif
