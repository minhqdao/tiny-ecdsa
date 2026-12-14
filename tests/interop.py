"""Interop check of tiny-ecdsa against OpenSSL, through the `cryptography`
package (pip install cryptography).

Usage: python3 tests/interop.py ./tests/interop <p256|secp256k1> [random-key-count] [seed]

The seed is printed on every run, so a failure can be replayed by passing it
back as the last argument.

Direction 1, tiny-ecdsa -> Python. The C helper derives keys from entropy we
choose, signs digests we choose, and we check what it wrote:
  - the private key matches the FIPS 186-5 derivation of the entropy
  - the public key matches the one OpenSSL derives
  - OpenSSL accepts the signature
  - the signature equals an independent RFC 6979 computation (nonce in Python,
    k*G by OpenSSL, the remaining arithmetic with Python integers), with s
    normalized to low-s for secp256k1, which is what tiny-ecdsa emits

Direction 2, Python -> tiny-ecdsa. We sign with OpenSSL, plus some malleated
and tampered variants. OpenSSL's verdict on each line is the expected result,
and the C helper must agree with it.

Signatures are raw r || s on the C side and DER on the OpenSSL side, so the
conversion happens here.
"""

import hashlib
import hmac
import os
import random
import subprocess
import sys
import tempfile

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    raise SystemExit(
        "error: the 'cryptography' package is required "
        "(python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt)"
    ) from None

PREHASHED = ec.ECDSA(utils.Prehashed(hashes.SHA256()))

CURVES = {
    "p256": (
        ec.SECP256R1(),
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
    "secp256k1": (
        ec.SECP256K1(),
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    ),
}
CURVE: ec.EllipticCurve  # set by select_curve
N: int  # set by select_curve
LOW_S: bool  # set by select_curve: tiny-ecdsa normalizes secp256k1 to low-s

EDGE_DIGESTS = [
    bytes(32),
    b"\xff" * 32,
    bytes(2) + b"\xab" * 30,
    b"\x80" + bytes(31),
    bytes(31) + b"\x01",
]


def select_curve(name):
    global CURVE, N, LOW_S
    CURVE, N = CURVES[name]
    LOW_S = name == "secp256k1"


def edge_entropy():
    """Entropy values that hit the edges of d = (entropy mod (n - 1)) + 1."""
    return [0, 1, 255, N - 3, N - 2, N - 1, N, 2**255, 2**320 - 1]


errors = 0


def fail(message):
    global errors
    errors += 1
    print("FAIL:", message)


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def private_key(d):
    return ec.derive_private_key(d, CURVE)


def uncompressed(public_key):
    return public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def to_der(sig):
    return encode_dss_signature(
        int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    )


def to_p1363(der):
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def openssl_accepts(pub, digest, sig):
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, pub)
        key.verify(to_der(sig), digest, PREHASHED)
        return True
    except (InvalidSignature, ValueError):
        return False


def rfc6979_k(d, digest):
    """RFC 6979 nonce for a 256-bit curve with HMAC-SHA-256 (qlen == hlen == 256)."""
    x = d.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def reference_signature(d, digest):
    e = int.from_bytes(digest, "big") % N
    k = rfc6979_k(d, digest)
    r = private_key(k).public_key().public_numbers().x % N
    s = pow(k, -1, N) * (e + r * d) % N
    require(r != 0 and s != 0, "reference signature has a zero component")
    if LOW_S and s > N // 2:  # tiny-ecdsa signs secp256k1 in low-s form
        s = N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def self_test(name):
    """Check the reference code against published vectors before trusting it."""
    if name == "p256":
        # RFC 6979 A.2.5: (message, k, r, s), with the exact s.
        d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        cases = [
            (
                b"sample",
                0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
                0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
                0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
            ),
            (
                b"test",
                0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
                0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
                0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083,
            ),
        ]
        vectors = [(d, msg, k, r, s) for msg, k, r, s in cases]
    else:
        # Published RFC 6979 vectors for secp256k1. They list the low-s form of s.
        key2 = 0xF8B8AF8CE3C7CCA5E300D33939540C10D45CE001B8F252BFBC57BA0342904181
        vectors = [
            (
                1,
                b"Satoshi Nakamoto",
                0x8F8A276C19F4149656B280621E358CCE24F5F52542772691EE69063B74F15D15,
                0x934B1EA10A4B3C1757E2B0C017D0B6143CE3C9A7E6A4A49860D7A6AB210EE3D8,
                0x2442CE9D2B916064108014783E923EC36B49743E2FFA1C4496F01A512AAFD9E5,
            ),
            (
                1,
                b"All those moments will be lost in time, like tears in rain. Time to die...",
                0x38AA22D72376B4DBC472E06C3BA403EE0A394DA63FC58D88686C611ABA98D6B3,
                0x8600DBD41E348FE5C9465AB92D23E3DB8B98B873BEECD930736488696438CB6B,
                0x547FE64427496DB33BF66019DACBF0039C04199ABB0122918601DB38A72CFC21,
            ),
            (
                key2,
                b"Alan Turing",
                0x525A82B70E67874398067543FD84C83D30C175FDC45FDEEE082FE13B1D7CFDF1,
                0x7063AE83E7F62BBB171798131B4A0564B956930092B33B07B395615D9EC7E15C,
                0x58DFCC1E00A35E1572F366FFE34BA0FC47DB1E7189759B9FB233C5B05AB388EA,
            ),
        ]
    for d, msg, k, r, s in vectors:
        digest = hashlib.sha256(msg).digest()
        require(rfc6979_k(d, digest) == k, "reference nonce is wrong")
        sig = reference_signature(d, digest)
        got_r = int.from_bytes(sig[:32], "big")
        got_s = int.from_bytes(sig[32:], "big")
        require(got_r == r, "reference r is wrong")
        require(min(got_s, N - got_s) == min(s, N - s), "reference s is wrong")
        if name == "p256":
            require(got_s == s, "reference s has the wrong sign")


def run(tool, curve_name, *args):
    result = subprocess.run(
        [tool, curve_name, *args], check=False, capture_output=True, text=True
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    if result.returncode != 0:
        fail(f"{tool} {curve_name} {args[0]} exited with status {result.returncode}")
    return result.returncode == 0


def rand_bytes(rng, n):
    return bytes(rng.getrandbits(8) for _ in range(n))


def flip_bit(data, index):
    out = bytearray(data)
    out[index] ^= 1
    return bytes(out)


def main():
    if len(sys.argv) < 3 or sys.argv[2] not in CURVES:
        sys.exit(__doc__)
    tool, curve_name = sys.argv[1], sys.argv[2]
    random_keys = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    seed = (
        int(sys.argv[4]) if len(sys.argv) > 4 else int.from_bytes(os.urandom(8), "big")
    )
    rng = random.Random(seed)
    print(
        f"interop: seed {seed} "
        f"(replay: {sys.argv[0]} {tool} {curve_name} {random_keys} {seed})"
    )

    select_curve(curve_name)
    self_test(curve_name)

    entropies = [v.to_bytes(40, "big") for v in edge_entropy()]
    entropies += [rand_bytes(rng, 40) for _ in range(random_keys)]

    # Two digests per entropy: an edge-case one (cycling) and a random one.
    cases = []
    for i, entropy in enumerate(entropies):
        cases.append((entropy, EDGE_DIGESTS[i % len(EDGE_DIGESTS)]))
        cases.append((entropy, rand_bytes(rng, 32)))

    with tempfile.TemporaryDirectory() as tmp:
        in_path = os.path.join(tmp, "sign_in.txt")
        out_path = os.path.join(tmp, "sign_out.txt")
        verify_path = os.path.join(tmp, "verify_in.txt")

        # ---- tiny-ecdsa -> Python ------------------------------------------
        with open(in_path, "w") as f:
            for entropy, digest in cases:
                f.write(f"{entropy.hex()} {digest.hex()}\n")
        if not run(tool, curve_name, "sign", in_path, out_path):
            return 1

        with open(out_path) as f:
            rows = [line.split() for line in f if line.strip()]
        if len(rows) != len(cases):
            fail(f"expected {len(cases)} output lines, got {len(rows)}")
            return 1

        keys = {}
        for n, ((entropy, digest), row) in enumerate(zip(cases, rows), 1):
            priv, pub, echoed, sig = (bytes.fromhex(x) for x in row)
            d = int.from_bytes(entropy, "big") % (N - 1) + 1
            where = f"case {n} (d = {hex(d)[:12]}...)"
            if echoed != digest:
                fail(where + ": digest was not echoed back")
            if priv != d.to_bytes(32, "big"):
                fail(where + ": private key differs from the FIPS 186-5 derivation")
            if pub != uncompressed(private_key(d).public_key()):
                fail(where + ": public key differs from OpenSSL's")
            if not openssl_accepts(pub, digest, sig):
                fail(where + ": OpenSSL rejects our signature")
            if sig != reference_signature(d, digest):
                fail(where + ": signature differs from the RFC 6979 reference")
            keys.setdefault(entropy, (d, pub))
        print(
            f"{curve_name}, tiny-ecdsa -> OpenSSL: "
            f"{len(keys)} keys, {len(cases)} signatures compared"
        )

        # ---- Python -> tiny-ecdsa ------------------------------------------
        lines = []
        first_pub = None
        for entropy, digest in cases[::2]:  # one digest per key
            d, pub = keys[entropy]
            first_pub = first_pub or pub
            sig = to_p1363(private_key(d).sign(digest, PREHASHED))
            r, s = sig[:32], sig[32:]
            malleated = r + (N - int.from_bytes(s, "big")).to_bytes(32, "big")
            variants = [sig, malleated, sig, flip_bit(sig, 40)]
            digests = [digest, digest, flip_bit(digest, 7), digest]
            for v_sig, v_digest in zip(variants, digests):
                verdict = (
                    "valid" if openssl_accepts(pub, v_digest, v_sig) else "invalid"
                )
                lines.append((verdict, pub, v_digest, v_sig))
        digest = rand_bytes(rng, 32)
        for r, s in [(0, 1), (1, 0), (N, 1), (1, N), (0, 0), (2**256 - 1, 2**256 - 1)]:
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            lines.append(("invalid", first_pub, digest, sig))

        with open(verify_path, "w") as f:
            for verdict, pub, v_digest, sig in lines:
                f.write(f"{verdict} {pub.hex()} {v_digest.hex()} {sig.hex()}\n")
        if not run(tool, curve_name, "verify", verify_path):
            return 1
        valid = sum(1 for line in lines if line[0] == "valid")
        print(
            f"{curve_name}, OpenSSL -> tiny-ecdsa: {len(lines)} lines "
            f"({valid} valid, {len(lines) - valid} invalid)"
        )

    if errors:
        print(f"{errors} check(s) failed")
        return 1
    print(f"interop ({curve_name}): all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
