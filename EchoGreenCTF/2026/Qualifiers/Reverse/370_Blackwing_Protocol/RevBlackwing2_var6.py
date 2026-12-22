"""Expand candidate phrases into 6-word, 31-char leetspeak variants (a4 e3 i1 o0, optional t7).
usage: python RevBlackwing2_var6.py in.txt [...] > variants.txt"""
import sys, re, itertools
from RevBlackwing2_leet import leet_forms, UN

FUNC = ['the', 'a', 'an', 'its', 'every', 'each', 'and', 'to', 'of', 'in', 'on', 'is', 'it', 'all', 'no', 'not',
        'then', 'your', 'one', 'my', 'by', 'for', 'from', 'with', 'at', 'never', 'only', 'still', 'what', 'that', 'this',
        'when', 'but', 'so', 'we', 'you', 'our', 'his', 'her', 'their']


def forms(w):
    out = {w}
    if len(w) > 3:
        if w.endswith('s'):
            out.add(w[:-1])
        else:
            out.add(w + 's')
        if w.endswith('es'):
            out.add(w[:-2])
        if w.endswith('ed'):
            out.add(w[:-1]); out.add(w[:-2])
        if w.endswith('e'):
            out.add(w + 'd')
    return out


def six(words):
    """yield 6-word tuples of total letters 26 near `words`"""
    res = set()
    n = len(words)
    if n == 6:
        alts = [sorted(forms(w)) for w in words]
        for c in itertools.product(*alts):
            if sum(map(len, c)) == 26:
                res.add(c)
        # swap a function word
        for i, w in enumerate(words):
            if w in FUNC:
                for f in FUNC:
                    c = words[:i] + [f] + words[i + 1:]
                    if sum(map(len, c)) == 26:
                        res.add(tuple(c))
    elif n == 5:
        for i in range(6):
            for f in FUNC:
                c = words[:i] + [f] + words[i:]
                if sum(map(len, c)) == 26:
                    res.add(tuple(c))
        for i, w in enumerate(words):  # pluralize + insert
            for v in forms(w):
                for j in range(6):
                    for f in FUNC:
                        c = words[:i] + [v] + words[i + 1:]
                        c = c[:j] + [f] + c[j:]
                        if sum(map(len, c)) == 26:
                            res.add(tuple(c))
    elif n == 7:
        for i, w in enumerate(words):
            if w in FUNC:
                c = words[:i] + words[i + 1:]
                if sum(map(len, c)) == 26:
                    res.add(tuple(c))
    return res


def main():
    seen = set()
    out = sys.stdout
    for p in sys.argv[1:]:
        for line in open(p, encoding='utf-8', errors='ignore'):
            s = line.strip().lower().translate(UN)
            s = re.sub(r'[^a-z_ ]', '', s.replace(' ', '_').replace('-', '_'))
            words = [w for w in s.split('_') if w]
            if not 5 <= len(words) <= 7:
                continue
            for c in six(words):
                for lc in itertools.product(*[sorted(leet_forms(w)) for w in c]):
                    t = '_'.join(lc)
                    if t not in seen:
                        seen.add(t)
                        out.write(t + '\n')
    print(len(seen), file=sys.stderr)


if __name__ == '__main__':
    main()
