M = 0xffffffff
def rol(x, n):
    n &= 31
    x &= M
    return ((x << n) | (x >> (32 - n))) & M if n else x

def run(inp, G=0x6d2b79f5, trace=False):
    assert len(inp) == 36
    T = [0]*8
    h, d, s, k, p = 0x9e3779b9, 0x243f6a88, 0x91e10da5, 0, 0x71
    for i in range(36):
        s = s ^ (s << 13) & M
        s ^= s >> 17
        s = (s ^ (s << 5)) & M
        sel = ((d >> 11) ^ k ^ s) & 3
        idx = ((s >> 27) + 5*i) & 7
        sh = (i & 3) * 8
        b = ((i*i + 0x29) ^ inp[i] ^ p ^ (s >> sh)) & 0xff
        t = T[idx]
        if sel == 0:
            v = ((rol(h, i % 31 + 1) + t + b) & M) ^ (s >> 9)
        elif sel == 1:
            v = rol(((b << sh) ^ t) & M, (s & 15) + 1)
        elif sel == 2:
            v = ((t * 0x45d9f3b) & M) ^ ((h + b) & M)
        else:
            v = (((b + i) * 0x27d4eb2d) & M) ^ t
        T[idx] = v
        if trace: print(i, sel, idx, hex(v))
        e = ((b * 0x01010101) ^ d ^ v) & M
        d = (rol(e, i % 23 + 3) + 0x7f4a7c15) & M
        h = ((rol((s + d) & M, i % 29 + 1) ^ h) + 0x6a09e667) & M
        G ^= rol(d, i % 31 + 1)
        p = (p + 0x3d) & M
        k = (k + 0x45d9f3b) & M
    a, acc = d, 0
    for j in range(8):
        x = ((T[j] + acc) & M) ^ a
        x = rol(x, 5 + j)
        acc = (acc + 0x9e3779b9) & M
        a = (h + x) & M
    return a, G

if __name__ == '__main__':
    import sys
    a, G = run(sys.argv[1].encode())
    print(hex(a), hex(G), a == 0xbdcd40b2)
