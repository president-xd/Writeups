#!/usr/bin/env python3
# League-Lorem-Legends  --  RSA dp high-bits leak.  (Herrmann-May small roots)
#
# Given n, e (128-bit), c, and dp_high = dp >> 205   where  dp = d mod (p-1).
#
#   e*dp = 1 + k*(p-1),  1 <= k < e   =>   e*dp - 1 + k == 0 (mod p)
#   dp = D + x ,  D = dp_high << 205 (known),  0 <= x < 2^205 unknown.
#   => f(x,k) = e*x + k + (e*D - 1) == 0 (mod p),   p | n ,  p ~ n^0.5
#   Two small unknowns x < 2^205 , k < e ~ 2^128.   X*K = 2^333 < n^0.207.
#
# Herrmann-May lattice (LLL) gives short vectors all sharing one primitive
# LINEAR factor  a*x + k + cst = 0  that holds EXACTLY at the true root.
# We extract that linear relation fast with a modular (per-prime) univariate
# gcd + CRT, then -- since k < e is tiny -- it pins x to a handful of
# candidates, each verified by gcd(2^(e*dp) - 2, n) = p.

import sys
from math import gcd
from fpylll import IntegerMatrix, LLL

n = 24173386107311428341500211721163699930601031397273066553783964590373303120704590704718769171562087902316062423680315508135498280951518450373926252327710492704521868369470816372259025104065767950407025489688397603600555015103791079966809577017943453174322306289601966462885209486263919236648076046924853063302422802530695846246739437444085969795160800563807258126380379926186515281425517055668187217202330073261100756830400697989304206712167163280761224142943848956660391998059702142241285066764141830907597543475417511793635692470582913826362318628727408425535403957298600083943140401835409204138695132904718893025741
e = 237586866747885678899273389705470044647
c = 19332705101284267562788462812712344445545735812270677605067901761077690560916324008390481614986988840829357571357536354223091353772380316349945486473631199022997683768621595421069643567980800389187997407303473126831228530123220333803169370268323424337956473781567736160983749458339523624636448993268566495760930291706745936352394272524524662118393375060960610881076531959397169316961930487028876104237524855266171872635821946899706721523274952687909059411090544041543127091050289829474613558254413276470616750459245059594910267018738783241307564365749793348887085542310657205014401221237973255791391946571135100051345
dp_high = 251797500668804568491308195179221945019478159743758634853597838939680529714117353250820940029377914666927731024777962655399440105891973129569976228143605835192187814721187266833896747839793504440578880637910412877415169149736933922007921847658022

SHIFT = 205
D = dp_high << SHIFT
einv = pow(e, -1, n)
A = einv % n                  # coeff of k in monic-in-x form f = x + A*k + B
B = (einv * (e * D - 1)) % n
X = 1 << SHIFT                # bound for x  (dp_low)
K = e                         # bound for k  (k < e)

# f = x + A*k + B  as dict {(deg_x, deg_k): coeff}
FD = {(1, 0): 1, (0, 1): A, (0, 0): B}


def poly_pow(times):
    res = {(0, 0): 1}
    for _ in range(times):
        new = {}
        for (i1, j1), c1 in res.items():
            for (i2, j2), c2 in FD.items():
                key = (i1 + i2, j1 + j2)
                new[key] = new.get(key, 0) + c1 * c2
        res = new
    return res


def lattice_polys(m, t):
    """LLL reduce the Herrmann-May lattice; return short vectors as dict-polys."""
    shifts = []
    monset = set()
    for kk in range(m + 1):
        fk = poly_pow(kk)
        for j in range(m - kk + 1):
            npow = n ** max(t - kk, 0)
            g = {}
            for (i, jj), cf in fk.items():
                key = (i, jj + j)
                g[key] = g.get(key, 0) + cf * npow
            shifts.append(g)
            for key in g:
                monset.add(key)
    monomials = sorted(monset)
    ci = {mo: idx for idx, mo in enumerate(monomials)}
    scales = [X ** i * K ** j for (i, j) in monomials]
    M = IntegerMatrix(len(shifts), len(monomials))
    for r, g in enumerate(shifts):
        for (i, j), cf in g.items():
            M[r, ci[(i, j)]] = int(cf * (X ** i) * (K ** j))
    LLL.reduction(M)
    polys = []
    for r in range(M.nrows):
        d = {}
        nz = False
        for ccc, (i, j) in enumerate(monomials):
            v = M[r, ccc]
            if v:
                nz = True
                d[(i, j)] = v // scales[ccc]
        if nz:
            polys.append(d)
    return polys


# ---- fast univariate (in k) gcd over F_P ----
def eval_x(pd, r, P):
    res = {}
    for (i, j), cf in pd.items():
        res[j] = (res.get(j, 0) + cf * pow(r, i, P)) % P
    if not res:
        return []
    mj = max(res)
    return [res.get(j, 0) % P for j in range(mj + 1)]


def poly_rem(a, b, P):
    a = [x % P for x in a]
    b = [x % P for x in b]
    while a and a[-1] == 0:
        a.pop()
    while b and b[-1] == 0:
        b.pop()
    binv = pow(b[-1], -1, P)
    while len(a) >= len(b) and a:
        coef = (a[-1] * binv) % P
        sh = len(a) - len(b)
        for i in range(len(b)):
            a[sh + i] = (a[sh + i] - coef * b[i]) % P
        while a and a[-1] == 0:
            a.pop()
    return a


def poly_gcd(a, b, P):
    a = [x % P for x in a]
    b = [x % P for x in b]
    while a and a[-1] == 0:
        a.pop()
    while b and b[-1] == 0:
        b.pop()
    while b:
        a, b = b, poly_rem(a, b, P)
    inv = pow(a[-1], -1, P)
    return [(x * inv) % P for x in a]


def crt(rs, ms):
    M = 1
    for m in ms:
        M *= m
    x = 0
    for r, m in zip(rs, ms):
        Mi = M // m
        x = (x + r * Mi * pow(Mi, -1, m)) % M
    return x, M


def balanced(x, M):
    x %= M
    return x - M if x > M // 2 else x


# small primes for CRT (each ~31 bit)
PRIMES = [2147483647, 2147483629, 2147483587, 2147483579, 2147483563,
          2147483549, 2147483543, 2147483497, 2147483489, 2147483477,
          2147483423, 2147483399, 2147483353, 2147483323, 2147483269,
          2147483249, 2147483237, 2147483179, 2147483171, 2147483137,
          2147483123, 2147483077, 2147483069, 2147483059, 2147483053,
          2147483033, 2147483029, 2146435069, 2146435067, 2144353537]


def extract_linear(p0, p1):
    """recover integer (a, cst) with a*x + k + cst = 0 at root, from two dict polys."""
    a_res, c_res, mods = [], [], []
    for P in PRIMES:
        try:
            r1, r2 = 5, 7
            g1 = poly_gcd(eval_x(p0, r1, P), eval_x(p1, r1, P), P)
            g2 = poly_gcd(eval_x(p0, r2, P), eval_x(p1, r2, P), P)
            if len(g1) != 2 or len(g2) != 2:
                return None  # shared factor not linear in k
            val1 = (-g1[0]) % P          # k value on the line at x=r1
            val2 = (-g2[0]) % P
            # val = -(a*r + cst)  =>  a = (val1-val2)/(r2-r1), cst = -val1 - a*r1
            a_modP = ((val1 - val2) * pow((r2 - r1) % P, -1, P)) % P
            c_modP = (-val1 - a_modP * r1) % P
        except Exception:
            return None
        a_res.append(a_modP)
        c_res.append(c_modP)
        mods.append(P)
    A_int, MM = crt(a_res, mods)
    C_int, _ = crt(c_res, mods)
    return balanced(A_int, MM), balanced(C_int, MM)


def check_x(x0):
    if not (0 <= x0 < X):
        return None
    dp = D + x0
    g = gcd((pow(2, e * dp, n) - 2) % n, n)
    return g if 1 < g < n else None


def _ceil_div(p, q):
    return -((-p) // q)


def solve_line(a, cst):
    """relation a*x + k + cst = 0, i.e. k = -(a*x+cst) in [1,K), 0<=x<X.
    Uses exact integer arithmetic (floats lose precision on ~300-bit values)."""
    if a == 0:
        return None
    LO = -K + 1 - cst   # a*x must be in [LO, HI]
    HI = -1 - cst
    if a > 0:
        xmin = _ceil_div(LO, a)
        xmax = HI // a
    else:
        xmin = _ceil_div(HI, a)
        xmax = LO // a
    xmin = max(xmin, 0)
    xmax = min(xmax, X - 1)
    if xmax < xmin or xmax - xmin > 5_000_000:
        return None
    for xx in range(xmin, xmax + 1):
        r = check_x(xx)
        if r:
            return r
    return None


def run():
    for m in range(2, 8):
        for t in range(1, m + 1):
            print(f"[*] m={m} t={t}", flush=True)
            try:
                polys = lattice_polys(m, t)
            except Exception as ex:
                print("   lattice err:", ex)
                continue
            if len(polys) < 2:
                continue
            # try a few pairs of shortest vectors
            for i in range(min(4, len(polys))):
                for j in range(i + 1, min(4, len(polys))):
                    rel = extract_linear(polys[i], polys[j])
                    if rel is None:
                        continue
                    a, cst = rel
                    p = solve_line(a, cst)
                    if p:
                        return p, m, t
    return None


if __name__ == '__main__':
    out = run()
    if not out:
        print("[-] failed")
        sys.exit(1)
    p, m, t = out
    q = n // p
    assert p * q == n
    d = pow(e, -1, (p - 1) * (q - 1))
    mlong = pow(c, d, n)
    flag = mlong.to_bytes((mlong.bit_length() + 7) // 8, "big")
    print(f"[+] solved at m={m}, t={t}")
    print("p =", p)
    print("q =", q)
    print("FLAG:", flag.decode(errors='replace'))