"""Portable NIST SP 800-232 Ascon-AEAD128 (NOT legacy Ascon-128a).

Algorithm adapted to a small Python module from the Ascon team reference (pyascon),
validated against upstream ascon-c NIST KATs. This is educational reference code,
not side-channel hardened. Use a protected KEK in any non-demo deployment.
"""
import hmac

MASK = (1 << 64) - 1


def _rot(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & MASK


def _perm(s: list[int], rounds: int) -> None:
    for r in range(12 - rounds, 12):
        s[2] ^= 0xF0 - (r * 0x10) + r
        s[0] ^= s[4]
        s[4] ^= s[3]
        s[2] ^= s[1]
        t = [((~s[i]) & MASK) & s[(i + 1) % 5] for i in range(5)]
        for i in range(5):
            s[i] ^= t[(i + 1) % 5]
        s[1] ^= s[0]
        s[0] ^= s[4]
        s[3] ^= s[2]
        s[2] ^= MASK
        for i, (a, b) in enumerate(((19, 28), (61, 39), (1, 6), (10, 17), (7, 41))):
            v = s[i]
            s[i] = v ^ _rot(v, a) ^ _rot(v, b)


def _words(chunk: bytes):
    return [int.from_bytes(chunk[i:i + 8], "little") for i in range(0, len(chunk), 8)]


def _bytes(words: list[int]) -> bytes:
    return b"".join(w.to_bytes(8, "little") for w in words)


def _init(key: bytes, nonce: bytes, ad: bytes) -> list[int]:
    if len(key) != 16 or len(nonce) != 16:
        raise ValueError("Ascon-AEAD128 requires 16-byte key and nonce")
    # NIST initial value 0x00001000808c0001, little-endian lanes
    s = _words(bytes.fromhex("01008c8000100000") + key + nonce)
    _perm(s, 12)
    s[3] ^= int.from_bytes(key[:8], "little")
    s[4] ^= int.from_bytes(key[8:], "little")
    if ad:
        ad = ad + b"\x01" + b"\x00" * ((-len(ad) - 1) % 16)
        for start in range(0, len(ad), 16):
            w = _words(ad[start:start+16])
            s[0] ^= w[0]
            s[1] ^= w[1]
            _perm(s, 8)
    s[4] ^= 1 << 63  # NIST domain separator
    return s


def _tag(s: list[int], key: bytes) -> bytes:
    k = _words(key)
    s[2] ^= k[0]
    s[3] ^= k[1]
    _perm(s, 12)
    s[3] ^= k[0]
    s[4] ^= k[1]
    return _bytes(s[3:5])


def encrypt(key: bytes, nonce: bytes, ad: bytes, plaintext: bytes) -> bytes:
    """Return ciphertext||16-byte authentication tag."""
    s = _init(key, nonce, ad)
    out = bytearray()
    full = len(plaintext) // 16
    for i in range(full):
        w = _words(plaintext[i*16:i*16+16])
        s[0] ^= w[0]
        s[1] ^= w[1]
        out.extend(_bytes(s[:2]))
        _perm(s, 8)
    tail = plaintext[full*16:]
    padded = tail + b"\x01" + b"\x00" * (15 - len(tail))
    w = _words(padded)
    s[0] ^= w[0]
    s[1] ^= w[1]
    out.extend(_bytes(s[:2])[:len(tail)])
    return bytes(out) + _tag(s, key)


def decrypt(key: bytes, nonce: bytes, ad: bytes, data: bytes) -> bytes:
    """Authenticate before returning plaintext; raise ValueError for invalid tag."""
    if len(data) < 16:
        raise ValueError("Missing authentication tag")
    ct, tag = data[:-16], data[-16:]
    s = _init(key, nonce, ad)
    out = bytearray()
    full = len(ct) // 16
    for i in range(full):
        w = _words(ct[i*16:i*16+16])
        out.extend(_bytes([s[0] ^ w[0], s[1] ^ w[1]]))
        s[0], s[1] = w
        _perm(s, 8)
    tail = ct[full*16:]
    # Tail input changes first len(tail) state bytes, then padding marker.
    raw = bytearray(_bytes(s[:2]))
    out.extend(bytes(raw[i] ^ tail[i] for i in range(len(tail))))
    raw[:len(tail)] = tail
    raw[len(tail)] ^= 1
    s[0], s[1] = _words(raw)
    expected = _tag(s, key)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Ascon authentication failed")
    return bytes(out)
