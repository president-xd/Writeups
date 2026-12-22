import itertools, sys
M32 = 0xffffffff
M64 = (1 << 64) - 1
TARGET = 0x438f781f9d0e8c84
FLAGS = [b'TAS{kQMM2FhlSBO4fEYFho5azaRrlTdxPsRx6ue7npnjATDcm6d4hPe25PNGBdT9MK0}',
         b'bbb{kQMM2FhlSBO4fEYFho5azaRrlTdxPsRx6ue7npnjATDcm6d4hPe25PNGBdT9MK0}']


def xs_ok(x):
    x ^= (x << 13) & M32; x ^= x >> 17; x ^= (x << 5) & M32
    return x


def xs_nomask(x):
    x ^= (x << 13); x ^= x >> 17; x ^= (x << 5)
    return x


def xs_endmask(x):
    x ^= (x << 13); x ^= x >> 17; x ^= (x << 5)
    return x & M32


def trits(flag, lsb=True, le=True, pre_lsb=True):
    tr = []
    for c in flag[:4]:
        d = []
        for _ in range(5):
            d.append(c % 3); c //= 3
        tr += d if pre_lsb else d[::-1]
    for off, ln, digs in [(4, 16, 82), (20, 16, 82), (36, 8, 41), (44, 8, 41), (52, 16, 82)]:
        n = int.from_bytes(flag[off:off + ln], 'little' if le else 'big')
        d = []
        for _ in range(digs):
            d.append(n % 3); n //= 3
        tr += d if lsb else d[::-1]
    return tr


def fhash(tr, xs, bsr0, gmask, cmask, fin, border, oldfull):
    a, b = 0x91e10da5, 0x6d2b79f5
    prevf = 0
    for i, t in enumerate(tr):
        c = i * 0x45d9f3b + t + 0x9e3779b9
        if cmask: c &= M32
        a = xs(c ^ a)
        old = b if oldfull else (b & 3)
        if t == 0:
            f = {'keep': old, 'zero': 0, 'm1': M32, '31': 31, '32': 32, 'prev': prevf, 'm1py': -1}[bsr0]
        else:
            f = t.bit_length() - 1
        prevf = f
        g = ((a >> 11) ^ f ^ (i * 0x27d4eb2d))
        if gmask: g &= 0xffff
        else: g &= M32
        n = ((a >> 27) + t + (i & 7)) & 0x1f
        h = g & ((1 << n) - 1)
        if border == 0:
            b = xs((((a + i) & M32) ^ b ^ h ^ (t * 0x01010101)) & M32 if xs is not xs_nomask else ((a + i) ^ b ^ h ^ (t * 0x01010101)))
            b = ((b << 7) | (b >> 25)) & M32 if xs is not xs_nomask else ((b << 7) | ((b & M32) >> 25))
        else:
            b = ((b ^ h ^ (t * 0x01010101)) & M32)
            b = ((b << 7) | (b >> 25)) & M32
            b = xs(((a + i) & M32) ^ b) & M32
    a &= M32; b &= M32
    if fin == 0:
        x = (b << 32) | xs_ok(b ^ a ^ 0xa5c31e27)
    elif fin == 1:
        x = (a << 32) | xs_ok(b ^ a ^ 0xa5c31e27)
    elif fin == 2:
        x = (xs_ok(b ^ a ^ 0xa5c31e27) << 32) | b
    else:
        x = (b << 32) | a
    x &= M64
    x ^= x >> 29
    x = (x * 0x9e6c63d0676a9a99) & M64
    x ^= x >> 32
    return x


cnt = 0
for flag in FLAGS:
    for lsb, le, pre in itertools.product([True, False], repeat=3):
        tr = trits(flag, lsb, le, pre)
        for xs in (xs_ok, xs_nomask, xs_endmask):
            for bsr0 in ('keep', 'zero', 'm1', '31', '32', 'prev', 'm1py'):
                for gmask, cmask, fin, border, oldfull in itertools.product([1, 0], [1, 0], range(4), [0, 1], [0, 1]):
                    try:
                        hv = fhash(tr, xs, bsr0, gmask, cmask, fin, border, oldfull)
                    except Exception as e:
                        continue
                    cnt += 1
                    if hv == TARGET:
                        print('MATCH', flag, lsb, le, pre, xs.__name__, bsr0, gmask, cmask, fin, border, oldfull)
print('tested', cnt)
