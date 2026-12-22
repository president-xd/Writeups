M32 = 0xffffffff
M64 = (1 << 64) - 1
TARGET = 0x438f781f9d0e8c84


def xs(x):
    x ^= (x << 13) & M32
    x ^= x >> 17
    x ^= (x << 5) & M32
    return x


def rol(x, r):
    return ((x << r) | (x >> (32 - r))) & M32


def trits(flag: bytes):
    tr = []
    for c in flag[:4]:
        for _ in range(5):
            tr.append(c % 3)
            c //= 3
    for off, ln, digs in [(4, 16, 82), (20, 16, 82), (36, 8, 41), (44, 8, 41), (52, 16, 82)]:
        n = int.from_bytes(flag[off:off + ln], "little")
        for _ in range(digs):
            tr.append(n % 3)
            n //= 3
    return tr


def bsr(old, src):
    return old if src == 0 else src.bit_length() - 1


def fhash(tr):
    a, b = 0x91e10da5, 0x6d2b79f5
    for i, t in enumerate(tr):
        a = xs(((i * 0x45d9f3b + t + 0x9e3779b9) & M32) ^ a)
        f = bsr(b & 3, t)
        g = ((a >> 11) ^ f ^ (i * 0x27d4eb2d)) & 0xffff
        n = ((a >> 27) + t + (i & 7)) & 0x1f
        h = g & ((1 << n) - 1)
        b = xs(((a + i) & M32) ^ b ^ h ^ (t * 0x01010101))
        b = rol(b, 7)
    x = (b << 32) | xs(b ^ a ^ 0xa5c31e27)
    x ^= x >> 29
    x = (x * 0x9e6c63d0676a9a99) & M64
    x ^= x >> 32
    return x


if __name__ == "__main__":
    import sys
    print(hex(fhash(trits(sys.argv[1].encode()))))
