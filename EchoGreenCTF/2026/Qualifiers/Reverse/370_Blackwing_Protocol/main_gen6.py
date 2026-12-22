"""Themed 6-word leet phrase generator for 370 (31 inner chars = 26 letters + 5 underscores). Writes candidates to stdout."""
import sys

W1 = ['the', 'a', 'no', 'every', 'only', 'its', 'my', 'your', 'this', 'one', 'when', 'if', 'what', 'why', 'how', 'never', 'trust', 'ask', 'let', 'follow', 'find', 'hear', 'read', 'reverse']
W2 = ['blackwing', 'wind', 'relay', 'recorder', 'validator', 'protocol', 'station', 'signal', 'raven', 'crow', 'wing', 'bird', 'feather', 'storm', 'ghost', 'black', 'dark', 'binary', 'checker', 'oracle', 'machine', 'mixer', 'hash', 'field', 'old', 'lost', 'silent', 'cold']
W3 = ['remembers', 'forgets', 'turns', 'knows', 'keeps', 'hides', 'never', 'always', 'refuses', 'lies', 'speaks', 'whispers', 'flies', 'returns', 'explains', 'accepts', 'rejects', 'judges', 'waits', 'watches', 'is', 'was', 'will', 'can', 'does', 'did', 'holds', 'guards', 'carries', 'sings', 'mixes', 'folds', 'counts', 'sees', 'hears', 'wing', 'station', 'relay', 'recorder', 'protocol']
W4 = ['its', 'the', 'every', 'no', 'what', 'all', 'your', 'nothing', 'away', 'back', 'to', 'not', 'wrong', 'each', 'one', 'my', 'from', 'in', 'of', 'with', 'without', 'beyond', 'past', 'through']
W5 = ['own', 'true', 'wrong', 'last', 'secret', 'hidden', 'final', 'real', 'every', 'lost', 'broken', 'silent', 'single', 'only', 'right', 'valid', 'first', 'old', 'dark', 'black', 'cold', 'strange', 'quiet', 'the', 'a', 'its', 'thirty', 'six']
W6 = ['rules', 'criteria', 'input', 'byte', 'bytes', 'key', 'keys', 'word', 'words', 'path', 'name', 'flag', 'answer', 'secrets', 'signal', 'way', 'home', 'course', 'truth', 'wind', 'storm', 'sky', 'night', 'station', 'relay', 'candidate', 'rounds', 'state', 'hash', 'string', 'strings', 'proof', 'logic', 'reason', 'mind', 'song', 'call', 'code', 'test', 'gate']
SLOTS = [list(dict.fromkeys(s)) for s in (W1, W2, W3, W4, W5, W6)]
if len(sys.argv) > 1:  # optional extra vocab file: one word per line, added to every slot
    extra = [w.strip() for w in open(sys.argv[1]) if w.strip().isalpha()]
    SLOTS = [list(dict.fromkeys(s + extra)) for s in SLOTS]
LEET = str.maketrans({'a': '4', 'e': '3', 'i': '1', 'o': '0'})
L = [[(w.translate(LEET), len(w)) for w in s] for s in SLOTS]
mins = [min(n for _, n in s) for s in L]
maxs = [max(n for _, n in s) for s in L]
out = sys.stdout.write


def rec(k, parts, used):
    if k == 6:
        if used == 26:
            p = '_'.join(parts)
            out(p + '\n')
            if '_t' in '_' + p:
                q = '_'.join(('7' + x[1:]) if x.startswith('t') else x for x in parts)
                out(q + '\n')
        return
    rest_min = sum(mins[k + 1:]); rest_max = sum(maxs[k + 1:])
    for w, n in L[k]:
        u = used + n
        if u + rest_min <= 26 <= u + rest_max:
            parts.append(w); rec(k + 1, parts, u); parts.pop()


rec(0, [], 0)
