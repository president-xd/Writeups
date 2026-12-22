import sys
# usage: python build_ps.py bodies1.txt [bodies2.txt ...]  -> pre.txt, suf.txt
MAPS = [{}, dict(a='4', e='3', i='1', o='0'), dict(a='4', e='3', i='1', o='0', s='5', t='7'),
        dict(a='4', e='3', i='1', o='0', s='5'), dict(a='4', e='3', i='1', o='0', t='7'), dict(e='3', o='0'),
        dict(e='3', i='1', o='0'), dict(a='4', e='3'), dict(e='3')]
UNLEET = {'4': 'a', '3': 'e', '1': 'i', '0': 'o', '5': 's', '7': 't'}
pre, suf = set(), set()
bodies = set()
for fn in sys.argv[1:]:
    for l in open(fn, encoding='utf-8', errors='ignore'):
        l = l.strip()
        if l.startswith('TAS{') and l.endswith('}'):
            l = l[4:-1]
        if len(l) >= 20:
            bodies.add(l)
for b in bodies:
    bases = {b, b.lower()}
    plain = ''.join(UNLEET.get(c, c) for c in b.lower())
    bases.add(plain)
    vs = set()
    for x in bases:
        for m in MAPS:
            v = ''.join(m.get(c, c) for c in x)
            vs.add(v)
            vs.add(v.replace('_', '-'))
            vs.add(v.upper())
            vs.add('_'.join(w.capitalize() for w in v.split('_')))
    for v in vs:
        if any(ord(c) < 33 or ord(c) > 126 for c in v):
            continue
        if len(v) >= 32:
            pre.add(v[:32])
        if len(v) >= 31:
            suf.add(v[-31:])
open('pre.txt', 'w').write('\n'.join(sorted(pre)) + '\n')
open('suf.txt', 'w').write('\n'.join(sorted(suf)) + '\n')
print(len(bodies), 'bodies', len(pre), 'prefixes', len(suf), 'suffixes')
