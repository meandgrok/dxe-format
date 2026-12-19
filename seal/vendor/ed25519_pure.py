# Pure-Python Ed25519 (RFC 8032 reference style). Stdlib only. Slow, fine for demos.
import hashlib
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)
def _H(m): return hashlib.sha512(m).digest()
def _xrecover(y):
    xx = (y*y - 1) * pow(d*y*y + 1, p - 2, p)
    x = pow(xx, (p + 3) // 8, p)
    if (x*x - xx) % p: x = x * I % p
    if x % 2: x = p - x
    return x
By = 4 * pow(5, p - 2, p) % p
B = (_xrecover(By), By, 1, _xrecover(By) * By % p)
def _add(P, Q):
    x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
    A = (y1-x1)*(y2-x2) % p; Bv = (y1+x1)*(y2+x2) % p
    C = t1*2*d*t2 % p; D = z1*2*z2 % p
    E, F, G, Hh = Bv-A, D-C, D+C, Bv+A
    return (E*F % p, G*Hh % p, F*G % p, E*Hh % p)
def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1: Q = _add(Q, P)
        P = _add(P, P); s >>= 1
    return Q
def _enc(P):
    x, y, z, _ = P; zi = pow(z, p - 2, p)
    x, y = x*zi % p, y*zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')
def _dec(b):
    y = int.from_bytes(b, 'little'); s = y >> 255; y &= (1 << 255) - 1
    x = _xrecover(y)
    if x & 1 != s: x = p - x
    P = (x, y, 1, x*y % p)
    if (-x*x + y*y - 1 - d*x*x*y*y) % p: raise ValueError('bad point')
    return P
def _expand(seed):
    h = _H(seed); a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8; a |= 1 << 254
    return a, h[32:]
def public_key(seed):
    return _enc(_mul(_expand(seed)[0], B))
def sign(seed, msg):
    a, prefix = _expand(seed); A = _enc(_mul(a, B))
    r = int.from_bytes(_H(prefix + msg), 'little') % L
    R = _enc(_mul(r, B))
    k = int.from_bytes(_H(R + A + msg), 'little') % L
    return R + ((r + k*a) % L).to_bytes(32, 'little')
def verify(pub, msg, sig):
    try:
        R = _dec(sig[:32]); A = _dec(pub)
    except Exception: return False
    S = int.from_bytes(sig[32:], 'little')
    if S >= L: return False
    k = int.from_bytes(_H(sig[:32] + pub + msg), 'little') % L
    return _enc(_mul(S, B)) == _enc(_add(R, _mul(k, A)))
