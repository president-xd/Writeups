import re, sys
from collections import defaultdict
# usage: python bigram.py MAXPRE MAXTAIL files...  -> pre_bg.txt (32 chars), tails_bg.txt (27 chars ending '_')
maxp, maxt = int(sys.argv[1]), int(sys.argv[2])
phr = []
for fn in sys.argv[3:]:
    for l in open(fn, encoding='utf-8', errors='ignore'):
        l = l.strip()
        if l.startswith('TAS{') and l.endswith('}'):
            l = l[4:-1]
        m = re.fullmatch(r'((?:[a-z]+_)+)[0-9]{4}', l)
        if m:
            ws = m.group(1)[:-1].split('_')
            if 6 <= len(ws) <= 10:
                phr.append(ws)
nxt = defaultdict(set); prv = defaultdict(set); starts = set(); ends = set()
for ws in phr:
    starts.add(ws[0]); ends.add(ws[-1])
    for a, b in zip(ws, ws[1:]):
        nxt[a].add(b); prv[b].add(a)
print(len(phr), 'phrases', len(nxt), 'words', sum(len(v) for v in nxt.values()), 'bigrams')
# prefixes: paths from a start word, string length >= 32
pre = set()
def dfs(s, last):
    if len(pre) >= maxp:
        return
    if len(s) >= 32:
        pre.add(s[:32]); return
    for w in nxt[last]:
        dfs(s + '_' + w, w)
for w in starts:
    dfs(w, w)
tails = set()
def bdfs(s, first):
    # s ends with '_' ; s = words + '_'
    if len(tails) >= maxt:
        return
    if len(s) >= 27:
        tails.add(s[-27:]); return
    for w in prv[first]:
        bdfs(w + '_' + s, w)
for w in ends:
    bdfs(w + '_', w)
open('pre_bg.txt', 'w').write('\n'.join(sorted(pre)) + '\n')
open('tails_bg.txt', 'w').write('\n'.join(sorted(tails)) + '\n')
print(len(pre), 'prefixes', len(tails), 'tails')
