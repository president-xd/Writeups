import sys
import os; data = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'files', 'eclipse'), 'rb').read()
enc = data[0xd90:0xd90 + 0x363]
M = 0xffffffff

# stage 1: decrypt bytecode (xorshift32 keystream + rolling xor), FNV-1a check
w5, w2, w6 = 0, 0xc19e2026, 0x811c9dc5
code = bytearray()
for b in enc:
    w2 ^= (w2 << 13) & M; w2 ^= w2 >> 17; w2 ^= (w2 << 5) & M
    x = b ^ w5
    w5 = (w5 + 0x3d) & 0xff
    o = ((w2 >> 19) ^ (w2 >> 11) ^ x) & 0xff
    code.append(o)
    w1 = o ^ w6
    w6 = (w1 * 0x01000193) & M
assert w1 == 0xcbda64bc

rol = lambda v, s: ((v << s) | (v >> ((-s) & 7))) & 0xff

def run(flag, trace=False):
    """returns (status, pc, index of failing check or None)"""
    w4, x5, w10, w6, w11, w3, w7, w8 = 0, 0, 0x6d, 0, 0x39, 0xa7, 0xffffffa7, 0x45
    while True:
        w14 = w3 ^ w11
        w12 = (w3 + 0x3d) & 0xff
        if x5 == 0x121:
            return ('fail_end', x5)
        w2 = w3 + w11 + 0x5b
        b0, b1, b2 = code[3*x5:3*x5+3]
        w1 = ((w11 >> 7) | (w11 << 1)) & M
        x16 = (w2 >> 5) & 7
        w3 = w3 ^ b0
        w1 = w4 ^ w1
        w2 = (x16 | (w2 << 3)) & M
        w1 = w1 ^ w3
        arg = (w2 ^ b1) & 0xff
        op = w1 & 0xff
        t = (w14 ^ op ^ arg ^ w7) & 0xff
        w1 = (w12 + arg + op) & 0xff
        w12 = (w11 ^ x5) & 0xff
        if b2 != t:
            return ('bad_integrity', x5)
        if trace:
            print(x5, hex(op), hex(arg), hex(w6))
        if op == 0x2d: w6 ^= arg
        elif op == 0x36: w6 = (w6 + arg) & 0xff
        elif op == 0x48: w6 = (w6 * arg) & 0xff
        elif op == 0x4b: w6 = rol(w6, arg & 7)
        elif op == 0x62: w6 = (w6 ^ rol(w10, arg & 7)) & 0xff
        elif op == 0x85: w10 = w6
        elif op == 0x19:
            if arg > 0x1f: return ('bad_idx', x5)
            w6 = flag[arg]
            if flag[arg] is None: return ('need', x5, arg)
        elif op == 0x73:
            if w6 != arg: return ('check', x5)
        elif op == 0xf1:
            return ('ok' if x5 + 1 == 0x121 else 'fail_short', x5)
        else:
            return ('bad_op', x5)
        w2 = arg ^ w6
        w1 = (w6 + w1) & M
        w2 = w12 ^ w2
        w11 = (w11 * w8) & M
        w3 = ((w1 >> 5) & 7) | ((w1 << 3) & M)
        w13 = op + 0x27
        w2 = ((w2 >> 7) & 1) | ((w2 << 1) & M)
        w3 ^= w11
        w4 = (w4 + 0x11) & 0xff
        w2 = (w2 + w13) & M
        x5 += 1
        w3 &= 0xff
        w11 = w2 & 0xff

# DFS: fill flag bytes as the VM requests them; prune on failed check
sys.setrecursionlimit(10000)
def dfs(flag):
    r = run(flag)
    if r[0] == 'ok':
        return flag
    if r[0] != 'need':
        return None
    idx = r[2]
    best = []
    for c in range(32, 127):
        f = flag[:]; f[idx] = c
        r2 = run(f)
        # progress: got further than this request point
        if r2[0] == 'ok' or (r2[0] == 'need') or r2[1] > r[1] and r2[0] not in ('check', 'bad_integrity', 'bad_op', 'bad_idx', 'fail_end', 'fail_short'):
            best.append(f)
    for f in best:
        res = dfs(f)
        if res: return res
    return None

sol = dfs([None]*32)
print(bytes(sol).decode() if sol else 'no solution')
