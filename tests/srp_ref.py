# Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
# Source available, see LICENSE: read only, no copying or changing without permission.
# independent python version of the apple srp flavour, used for test vectors and the mock server
import hashlib, hmac

N = int(
    'AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050'
    'A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50'
    'E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8'
    '55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B'
    'CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748'
    '544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6'
    'AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6'
    '94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73', 16)
g = 2
L = 256


def H(*parts):
    m = hashlib.sha256()
    for p in parts:
        m.update(p)
    return m.digest()


def ib(n, pad=0):
    l = pad or max(1, (n.bit_length() + 7) // 8)
    return n.to_bytes(l, 'big')


def bi(b):
    return int.from_bytes(b, 'big')


def password_key(pw, proto, salt, iters):
    h = hashlib.sha256(pw.encode()).digest()
    if proto == 's2k_fo':
        h = h.hex().encode()
    return hashlib.pbkdf2_hmac('sha256', h, salt, iters, 32)


def k_val():
    return bi(H(ib(N, L), ib(g, L)))


def x_val(salt, pwkey):
    return bi(H(salt, H(b':' + pwkey)))


def verifier(salt, pwkey):
    return pow(g, x_val(salt, pwkey), N)


def server_B(v, b):
    return (k_val() * v + pow(g, b, N)) % N


def u_val(A, B):
    return bi(H(ib(A, L), ib(B, L)))


def client(user, pwkey, salt, a, B):
    A = pow(g, a, N)
    x = x_val(salt, pwkey)
    u = u_val(A, B)
    S = pow((B - k_val() * pow(g, x, N)) % N, a + u * x, N)
    K = H(ib(S))
    return A, S, K, m1(user, salt, A, B, K)


def server_S(A, v, b):
    u = u_val(A, server_B(v, b))
    return pow(A * pow(v, u, N) % N, b, N)


def m1(user, salt, A, B, K):
    hn = H(ib(N))
    hg = H(ib(g, L))
    x = bytes(p ^ q for p, q in zip(hn, hg))
    return H(x, H(user.encode()), salt, ib(A), ib(B), K)


def m2(A, M1, K):
    return H(ib(A), M1, K)


def spd_key_iv(K):
    key = hmac.new(K, b'extra data key:', hashlib.sha256).digest()
    iv = hmac.new(K, b'extra data iv:', hashlib.sha256).digest()[:16]
    return key, iv


def checksum(sk, adsid, app):
    return hmac.new(sk, b'apptokens' + adsid.encode() + app.encode(), hashlib.sha256).digest()
