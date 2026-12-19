# Pure-Python X25519 (RFC 7748), ChaCha20-Poly1305 (RFC 8439) and HKDF-SHA256 (RFC 5869). Stdlib only.
# dxe-lab Seal v1: slow and not constant-time, fine for DEMO keys. Swap for a vetted library before real keys.
import hashlib, hmac, struct

# ---------- X25519 ----------
_P = 2**255 - 19
_A24 = 121665

def _clamp(k):
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64
    return int.from_bytes(k, 'little')

def x25519(k, u):
    if len(k) != 32 or len(u) != 32: raise ValueError('x25519 needs 32-byte inputs')
    k = _clamp(k); x1 = int.from_bytes(u, 'little') & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1; swap ^= kt
        if swap: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % _P; AA = A * A % _P; B = (x2 - z2) % _P; BB = B * B % _P; E = (AA - BB) % _P
        C = (x3 + z3) % _P; D = (x3 - z3) % _P; DA = D * A % _P; CB = C * B % _P
        x3 = (DA + CB) ** 2 % _P; z3 = x1 * (DA - CB) ** 2 % _P
        x2 = AA * BB % _P; z2 = E * (AA + _A24 * E) % _P
    if swap: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, 'little')

def x25519_pub(k): return x25519(k, (9).to_bytes(32, 'little'))

def x25519_shared(k, pub):
    s = x25519(k, pub)
    if s == bytes(32): raise ValueError('x25519: all-zero shared secret (bad public key)')
    return s

# ---------- ChaCha20 ----------
def _rotl(v, c): return ((v << c) & 0xffffffff) | (v >> (32 - c))

def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl(s[b] ^ s[c], 7)

def _block(key, counter, nonce):
    s = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574] + list(struct.unpack('<8L', key)) + [counter] + list(struct.unpack('<3L', nonce))
    w = s[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13); _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12); _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
    return struct.pack('<16L', *[(w[i] + s[i]) & 0xffffffff for i in range(16)])

def chacha20(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)

def poly1305(key, msg):
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:32], 'little'); acc, p = 0, (1 << 130) - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b'\x01', 'little')) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, 'little')

def _pad16(b): return b'\x00' * (-len(b) % 16)

def _mac(key, nonce, aad, ct):
    otk = _block(key, 0, nonce)[:32]
    return poly1305(otk, aad + _pad16(aad) + ct + _pad16(ct) + struct.pack('<QQ', len(aad), len(ct)))

def aead_seal(key, nonce, pt, aad=b''):
    ct = chacha20(key, 1, nonce, pt)
    return ct + _mac(key, nonce, aad, ct)

class AuthFailed(ValueError): pass

def aead_open(key, nonce, data, aad=b''):
    if len(data) < 16: raise AuthFailed('ciphertext too short')
    ct, tag = data[:-16], data[-16:]
    if not hmac.compare_digest(_mac(key, nonce, aad, ct), tag): raise AuthFailed('authentication failed (wrong key or changed bytes)')
    return chacha20(key, 1, nonce, ct)

# ---------- HKDF-SHA256 ----------
def hkdf(ikm, salt, info, n=32):
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, t, i = b'', b'', 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
