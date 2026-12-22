"""Generate class templates from a tiny grammar and estimate search size.
usage: python RevBlackwing2_tpl.py clsdir maxsize_per_template > templates.txt"""
import sys, functools, itertools
from collections import Counter

d = sys.argv[1]
LIM = float(sys.argv[2]) if len(sys.argv) > 2 else 1e12
cls = {}
for c in 'ABCDNPRV':
    try:
        ws = [l.strip() for l in open(f'{d}/{c}.txt') if l.strip()]
    except FileNotFoundError:
        continue
    cls[c] = Counter(len(w) for w in set(ws))

NP = ['N', 'DN', 'AN', 'DAN']
PP = ['P' + n for n in NP]
VP = ['V', 'RV', 'VR']
VP = VP + [v + n for v in ['V', 'RV', 'VR'] for n in NP] + [v + p for v in ['V', 'RV'] for p in PP] + \
     ['V' + n + p for n in NP for p in PP]
S = [n + v for n in NP for v in VP]
IMP = ['B' + n for n in NP] + ['B' + n + p for n in NP for p in PP] + ['RB' + n for n in NP] + \
      ['B' + n + 'R' + m for n in NP for m in NP] + ['B' + n + 'C' + 'B' + m for n in NP for m in NP] + \
      ['B' + n + 'R' for n in NP]
TOP = set(S + IMP + [n + p for n in NP for p in PP] + [a + 'C' + b for a in S for b in S if len(a) + len(b) <= 7] +
          [a + 'C' + b for a in IMP for b in IMP if len(a) + len(b) <= 7] +
          [a + 'C' + b for a in S for b in IMP if len(a) + len(b) <= 7])


def size(t):
    @functools.lru_cache(None)
    def f(k, rem):
        if k == len(t):
            return 1 if rem == 0 else 0
        tot = 0
        for L, n in cls[t[k]].items():
            r = rem - L - (1 if k < len(t) - 1 else 0)
            if r >= 0:
                tot += n * f(k + 1, r)
        return tot
    return f(0, 31)


tot = 0
out = []
for t in sorted(TOP, key=len):
    if not all(c in cls for c in t) or len(t) < 3 or len(t) > 8:
        continue
    s = size(t)
    if s == 0 or s > LIM:
        if s > LIM:
            print(f'skip {t} {s:.3g}', file=sys.stderr)
        continue
    tot += s
    out.append((s, t))
out.sort()
for s, t in out:
    print(' '.join(t))
print(f'templates {len(out)} total {tot:.3g} expected hits {tot / 2**32:.1f}', file=sys.stderr)
