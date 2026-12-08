#!/usr/bin/env python3
"""Generate published cipher/hash constant tables from their mathematical
definitions, so constant matching can report true match lengths without
transcribing large tables by hand.

* Blowfish P-array + four S-boxes = the hexadecimal fractional digits of pi
  (1024+18 32-bit words), computed here by Machin's formula in exact integer
  arithmetic.
* AES/Rijndael S-box and inverse S-box = affine transform of the GF(2^8)
  multiplicative inverse.
* MD5 sine table T[i] = floor(2^32 * |sin(i+1)|).
* SHA-256 K[i] = first 32 bits of the fractional part of the cube roots of the
  first 64 primes.
* SHA-1 / SHA-256 / RIPEMD-160 initial states, Twofish q0 (256-byte table).
"""
import math
import struct


def machin_pi(prec_bits):
    """floor(pi * 2**prec_bits) via pi = 16*atan(1/5) - 4*atan(1/239)."""
    one = 1 << prec_bits

    def atan_inv(x):
        total = term = one // x
        x2 = x * x
        k, sign = 1, -1
        while True:
            term //= x2
            add = term // (2 * k + 1)
            if add == 0:
                break
            total += sign * add
            sign = -sign
            k += 1
        return total

    return 16 * atan_inv(5) - 4 * atan_inv(239)


def pi_fraction_words(nwords):
    nbits = 32 * nwords
    prec = nbits + 128
    pi = machin_pi(prec)
    frac = pi - (3 << prec)          # fractional part, scaled by 2**prec
    frac >>= (prec - nbits)          # keep exactly nwords*32 fractional bits
    return [(frac >> (32 * (nwords - 1 - i))) & 0xFFFFFFFF for i in range(nwords)]


def blowfish_tables():
    w = pi_fraction_words(18 + 1024)
    p = w[:18]
    s = [w[18 + 256 * k:18 + 256 * (k + 1)] for k in range(4)]
    return p, s


def gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def aes_sboxes():
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if gmul(a, b) == 1:
                inv[a] = b
                break

    def rotl8(x, n):
        return ((x << n) | (x >> (8 - n))) & 0xFF

    sbox = bytearray(256)
    for i in range(256):
        x = inv[i]
        sbox[i] = x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3) ^ rotl8(x, 4) ^ 0x63
    rsbox = bytearray(256)
    for i, v in enumerate(sbox):
        rsbox[v] = i
    return bytes(sbox), bytes(rsbox)


def md5_sine():
    return [int(abs(math.sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64)]


def sha256_k():
    def frac_cbrt(p):
        # first 32 bits of the fractional part of the cube root of p (prime)
        import decimal
        decimal.getcontext().prec = 60
        r = decimal.Decimal(p) ** (decimal.Decimal(1) / decimal.Decimal(3))
        f = r - int(r)
        return int(f * (1 << 32)) & 0xFFFFFFFF
    primes, n = [], 2
    while len(primes) < 64:
        if all(n % d for d in range(2, int(n ** 0.5) + 1)):
            primes.append(n)
        n += 1
    return [frac_cbrt(p) for p in primes]


Q0_T = [[0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
        [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
        [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
        [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA]]
Q1_T = [[0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
        [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
        [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
        [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA]]


def _twofish_q(t):
    out = bytearray(256)
    for x in range(256):
        a0, b0 = x >> 4, x & 0xF
        a1 = a0 ^ b0
        b1 = a0 ^ ((b0 >> 1) | ((b0 & 1) << 3)) ^ ((8 * a0) & 0xF)
        a2, b2 = t[0][a1], t[1][b1]
        a3 = a2 ^ b2
        b3 = a2 ^ ((b2 >> 1) | ((b2 & 1) << 3)) ^ ((8 * a2) & 0xF)
        out[x] = (t[3][b3] << 4) | t[2][a3]
    return bytes(out)


def twofish_q0():
    return _twofish_q(Q0_T)


def twofish_q1():
    return _twofish_q(Q1_T)


def w(*ws):
    return b"".join(struct.pack("<I", x) for x in ws)


if __name__ == "__main__":
    p, s = blowfish_tables()
    sb, rsb = aes_sboxes()
    q0 = twofish_q0()
    print("pi fraction words[0:6] =", [hex(x) for x in p[:6]])
    print("P[0] == 0x243f6a88 :", p[0] == 0x243F6A88, " P[3] == 0x03707344 :", p[3] == 0x03707344)
    print("S0[0] == 0xd1310ba6 :", s[0][0] == 0xD1310BA6)
    print("S3[-1] == 0x3ac372e6 :", hex(s[3][255]))
    print("AES sbox[0:8] =", sb[:8].hex(), " expect 637c777bf26b6fc5")
    print("AES invsbox[0:8] =", rsb[:8].hex(), " expect 52096ad53036a538")
    print("Twofish q0[0:16] =", q0[:16].hex(), " expect a967b3e804fda3769a928078e4ddd138")
    print("q0 is permutation of 0..255:", sorted(q0) == list(range(256)))
    print("MD5 T[0:4] =", [hex(x) for x in md5_sine()[:4]], " expect d76aa478 e8c7b756 242070db c1bdceee")
    print("SHA256 K[0:4] =", [hex(x) for x in sha256_k()[:4]], " expect 428a2f98 71374491 b5c0fbcf e9b5dba5")
