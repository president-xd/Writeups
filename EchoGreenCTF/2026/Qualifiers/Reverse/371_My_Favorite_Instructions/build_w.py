import sys
from collections import Counter
# usage: python build_w.py MAX1 MAX2 MAX3 MAX4 MAX5 bodies... -> w1..w5.txt (most frequent windows first)
MAPS = [{}, dict(a='4', e='3', i='1', o='0'), dict(a='4', e='3', i='1', o='0', s='5', t='7'),
        dict(a='4', e='3', i='1', o='0', s='5'), dict(a='4', e='3', i='1', o='0', t='7'), dict(e='3', o='0'),
        dict(e='3', i='1', o='0'), dict(a='4', e='3'), dict(e='3')]
UNLEET = {'4': 'a', '3': 'e', '1': 'i', '0': 'o', '5': 's', '7': 't'}
caps = [int(x) for x in sys.argv[1:6]]
bodies = set()
for fn in sys.argv[6:]:
    for l in open(fn, encoding='utf-8', errors='ignore'):
        l = l.strip()
        if l.startswith('TAS{') and l.endswith('}'):
            l = l[4:-1]
        if len(l) >= 40 and all(32 < ord(c) < 127 for c in l):
            bodies.add(l)
SL = [(0, 16), (16, 32), (32, 40), (40, 48), (48, 63)]
cnts = [Counter() for _ in range(5)]
for b in bodies:
    vs = {b}
    plain = ''.join(UNLEET.get(c, c) for c in b.lower())
    for m in MAPS:
        vs.add(''.join(m.get(c, c) for c in plain))
    for v in vs:
        L = len(v)
        if L == 63:
            for k, (s, e) in enumerate(SL):
                cnts[k][v[s:e]] += 3 if v == b else 1
        else:
            # misc-length body: align from start for w1,w2 and from end for w4,w5 (w3 both)
            cnts[0][v[:16]] += 1
            cnts[1][v[16:32]] += 1
            cnts[4][v[-15:]] += 1
            cnts[3][v[-23:-15]] += 1
            cnts[2][v[-31:-23]] += 1
            cnts[2][v[32:40]] += 1
for k in range(5):
    ws = [w for w, _ in cnts[k].most_common(caps[k])]
    open(f'w{k+1}.txt', 'w').write('\n'.join(ws) + '\n')
    print(f'w{k+1}', len(cnts[k]), '->', len(ws))
