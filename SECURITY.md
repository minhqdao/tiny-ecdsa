# Security

tiny-ecdsa has not been audited. I wrote it to learn how ECDSA works and to
have a small implementation that's easy to read. If you're protecting
something that matters, use a library that has been reviewed, like OpenSSL
or libsecp256k1.

## What it tries to do

- Key generation, public key derivation and signing avoid branches and
  memory accesses that depend on secrets. The exceptions are retries on
  events that almost never happen, like the RFC 6979 nonce rejection
  (about 2^-32 per signature for P-256).
- Nonces are deterministic (RFC 6979), so a bad RNG can't leak your key
  through a signature. Key generation still needs real entropy.
- Verification rejects out-of-range signatures and public keys that aren't
  on the curve.
- Secret buffers are wiped on a best-effort basis.

## What it doesn't do

- It can't promise constant time. The source avoids the usual causes, but
  it's plain C: the compiler can emit whatever it likes, and the CPU has
  timing behaviour of its own. `make timing` checks that deriving a public
  key takes the same time for very different private keys. That's a sanity
  check, not a proof, and it doesn't cover signing end to end.
- Wiping is best effort. The compiler can keep secrets in registers or
  spill copies we can't reach.
- It doesn't defend against power analysis, fault injection or other
  physical attacks.
- It doesn't enforce low-s, so both (r, s) and (r, n - s) verify. This
  matters if your protocol treats signatures as unique identifiers. If it
  does, reject `s > n / 2` yourself before calling `tecdsa_verify`.
- P-256 is the only curve so far.

## Building without an OS RNG

`make NO_OS_RNG=1` compiles out `tecdsa_keygen` and leaves only
`tecdsa_keygen_from_entropy`, so the library has no source of randomness of
its own. Whatever entropy you pass in is the only thing standing between an
attacker and your private key. Don't feed it a counter, a timestamp or a
password.

## Supported versions

Only the latest release gets fixes. Older releases aren't backported.

## Reporting a vulnerability

Please don't open a public issue. Use the Security tab on GitHub and click
"Report a vulnerability". I'll look at it as soon as I can.
