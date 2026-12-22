import re, sys
# usage: python build8.py YEARLO YEARHI files... -> pre8.txt (32-char prefixes), suf8.txt (31-char suffixes incl year), full8.txt
lo, hi = int(sys.argv[1]), int(sys.argv[2])
bodies = set()
for fn in sys.argv[3:]:
    for l in open(fn, encoding='utf-8', errors='ignore'):
        l = l.strip()
        if l.startswith('TAS{') and l.endswith('}'):
            l = l[4:-1]
        m = re.fullmatch(r'((?:[a-z]+_)+)[0-9]{4}', l)
        if m:
            bodies.add(m.group(1))  # words with trailing underscore
pre, suf, full = set(), set(), set()
for w in bodies:
    if len(w) != 59:
        continue
    pre.add(w[:32])
    for y in range(lo, hi + 1):
        s = w + '%04d' % y
        suf.add(s[32:])
        full.add('TAS{' + s + '}')
open('pre8.txt', 'w').write('\n'.join(sorted(pre)) + '\n')
open('suf8.txt', 'w').write('\n'.join(sorted(suf)) + '\n')
open('full8.txt', 'w').write('\n'.join(sorted(full)) + '\n')
print(len(bodies), 'word-bodies', len(pre), 'pre', len(suf), 'suf', len(full), 'full')
