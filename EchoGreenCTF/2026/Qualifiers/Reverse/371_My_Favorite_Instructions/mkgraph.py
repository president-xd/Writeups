import re, sys
from collections import defaultdict
# usage: python mkgraph.py [--allstarts] files...  -> graph.txt starts.txt tails10.txt
args = sys.argv[1:]
allstarts = '--allstarts' in args
args = [a for a in args if not a.startswith('--')]
phr = []
for fn in args:
    for l in open(fn, encoding='utf-8', errors='ignore'):
        l = l.strip()
        if l.startswith('TAS{') and l.endswith('}'):
            l = l[4:-1]
        m = re.fullmatch(r'((?:[a-z]+_)+)([0-9]{4})?', l + ('_' if not re.search(r'_[0-9]{4}$', l) else ''))
        if not m:
            continue
        ws = [w for w in re.sub(r'_[0-9]{4}$', '', l).split('_') if w]
        if len(ws) >= 3 and all(re.fullmatch('[a-z]+', w) for w in ws):
            phr.append(ws)
nxt = defaultdict(set); prv = defaultdict(set); starts = set(); ends = set(); vocab = set()
for ws in phr:
    starts.add(ws[0]); ends.add(ws[-1]); vocab.update(ws)
    for a, b in zip(ws, ws[1:]):
        nxt[a].add(b); prv[b].add(a)
with open('graph.txt', 'w') as f:
    for w in sorted(vocab):
        f.write(' '.join([w] + sorted(nxt[w])) + '\n')
open('starts.txt', 'w').write('\n'.join(sorted(vocab if allstarts else starts)) + '\n')
tails = set()
def bd(s, first, depth):
    if len(s) >= 10:
        tails.add(s[-10:]); return
    if depth > 4:
        return
    for w in prv[first]:
        bd(w + '_' + s, w, depth + 1)
for w in ends:
    bd(w, w, 0)
open('tails10.txt', 'w').write('\n'.join(sorted(tails)) + '\n')
print(len(phr), 'phrases', len(vocab), 'words', sum(len(v) for v in nxt.values()), 'bigrams', len(starts), 'starts', len(tails), 'tails')
