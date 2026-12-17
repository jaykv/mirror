"""Pure-Python Ed25519 signature verification (RFC 8032), streaming-friendly.

Used to check Sparkle EdDSA signatures (sparkle:edSignature) on macOS update
archives without third-party dependencies. Only verification is implemented;
no secret keys are ever handled. Performance is fine because the expensive
part, SHA-512 over the message, is done by hashlib in a streaming fashion.
"""

import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x):
    return pow(x, P - 2, P)


def _add(a, b):
    # Extended twisted Edwards coordinates (X, Y, Z, T)
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % P
    B = (y1 + x1) * (y2 + x2) % P
    C = 2 * t1 * t2 * D % P
    Dd = 2 * z1 * z2 % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _encode(pt):
    x, y, z, _ = pt
    zi = _inv(z)
    x, y = x * zi % P, y * zi % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _decode(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


_GY = 4 * _inv(5) % P
_GX = _recover_x(_GY, 0)
BASE = (_GX, _GY, 1, _GX * _GY % P)


def verify_stream(public_key: bytes, signature: bytes, chunks) -> bool:
    """Verify an Ed25519 signature over the concatenation of `chunks`."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    A = _decode(public_key)
    if A is None:
        return False
    Rs = signature[:32]
    R = _decode(Rs)
    if R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    h = hashlib.sha512()
    h.update(Rs)
    h.update(public_key)
    for c in chunks:
        h.update(c)
    k = int.from_bytes(h.digest(), "little") % L
    sB = _mul(s, BASE)
    kA = _mul(k, A)
    return _encode(sB) == _encode(_add(R, kA))


def verify_file(public_key: bytes, signature: bytes, path: str, bufsize=1 << 20) -> bool:
    def gen():
        with open(path, "rb") as f:
            while True:
                b = f.read(bufsize)
                if not b:
                    return
                yield b

    return verify_stream(public_key, signature, gen())
