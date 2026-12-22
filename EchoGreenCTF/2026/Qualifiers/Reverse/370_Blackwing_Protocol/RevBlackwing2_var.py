"""Expand candidate phrases into length-31 variants (word forms, leet, inserted/removed function words).
usage: python RevBlackwing2_var.py in.txt [more.txt] > variants.txt"""
import sys, itertools, re

LEET = str.maketrans({'o': '0', 'i': '1', 'e': '3', 'a': '4', 's': '5', 't': '7'})
LEET_LIGHT = [str.maketrans({'o': '0', 'i': '1', 'e': '3', 'a': '4'}),
              str.maketrans({'o': '0', 'i': '1', 'e': '3'}),
              str.maketrans({'o': '0', 'e': '3'}),
              str.maketrans({'o': '0', 'i': '1', 'e': '3', 'a': '4', 's': '5'}),
              str.maketrans({'o': '0', 'i': '1', 'e': '3', 'a': '4', 't': '7'}),
              LEET]
UNLEET = str.maketrans({'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't'})
FUNC = ['the', 'a', 'an', 'its', 'every', 'and', 'to', 'of', 'in', 'is', 'it', 'all', 'no', 'not', 'then', 'your', 'one']
TARGET = 31


def forms(w):
    out = {w}
    if w.endswith('s') and len(w) > 3:
        out.add(w[:-1])
    else:
        out.add(w + 's')
    if w.endswith('es') and len(w) > 4:
        out.add(w[:-2])
    return out


def word_alts(words):
    return [sorted(forms(w)) for w in words]


def emit(words, seen):
    s = '_'.join(words)
    if len(s) == TARGET and s not in seen:
        seen.add(s)
        print(s)


def expand(phrase, seen):
    phrase = phrase.strip().lower().replace('-', '_').replace(' ', '_')
    phrase = re.sub(r'[^a-z0-9_]', '', phrase)
    phrase = re.sub(r'_+', '_', phrase).strip('_')
    if not phrase:
        return
    bases = {phrase, phrase.translate(UNLEET)}
    for base in bases:
        words = base.split('_')
        if len(words) > 10:
            continue
        cands = set()
        # word-form combos (bounded)
        alts = word_alts(words)
        combos = 1
        for a in alts:
            combos *= len(a)
        if combos <= 4096:
            for c in itertools.product(*alts):
                cands.add(tuple(c))
        else:
            cands.add(tuple(words))
        # insert / delete function words on the plain form and single-word-form changes
        extra = set()
        for c in list(cands):
            L = len('_'.join(c))
            d = TARGET - L
            if d == 0:
                continue
            # deletions
            for i, w in enumerate(c):
                if w in FUNC and len(c) > 1:
                    extra.add(c[:i] + c[i + 1:])
            # insertions
            for f in FUNC:
                if len(f) + 1 == d or (d > 0 and abs(len(f) + 1 - d) == 0):
                    for i in range(len(c) + 1):
                        extra.add(c[:i] + (f,) + c[i:])
            # two insertions
            if d > 3:
                for f1 in FUNC:
                    for f2 in FUNC:
                        if len(f1) + len(f2) + 2 == d:
                            for i in range(len(c) + 1):
                                for j in range(i, len(c) + 2):
                                    t = list(c[:i] + (f1,) + c[i:])
                                    t.insert(j, f2)
                                    extra.add(tuple(t))
            # deletion + insertion
            for i, w in enumerate(c):
                if w in FUNC:
                    for f in FUNC:
                        if len(f) - len(w) == d:
                            extra.add(c[:i] + (f,) + c[i + 1:])
        cands |= extra
        for c in cands:
            s = '_'.join(c)
            emit(c, seen)
            if len(s) == TARGET:
                for tr in LEET_LIGHT:
                    emit((s.translate(tr),), seen)


if __name__ == '__main__':
    seen = set()
    for p in sys.argv[1:]:
        for line in open(p, encoding='utf-8', errors='ignore'):
            if line.strip():
                expand(line, seen)
    print(len(seen), file=sys.stderr)
