import sys, itertools
# usage: python gen.py phrases.txt > cands.txt ; each phrase: words separated by spaces
LEET = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7', 'l': '1', 'g': '9', 'b': '8', 'z': '2'}
CLS = list(LEET)
SEPS = ['_', '-', ' ', '.', '']
out = set()


def cases(words):
    yield [w.lower() for w in words]
    yield [w.upper() for w in words]
    yield [w.capitalize() for w in words]
    ws = [w.lower() for w in words]
    yield [ws[0].capitalize()] + ws[1:]
    yield [ws[0]] + [w.capitalize() for w in ws[1:]]


def leetify(s, on):
    return ''.join(LEET[c] if c in on else c for c in s)


for line in open(sys.argv[1], encoding='utf-8'):
    line = line.strip()
    if not line or line.startswith('#'):
        continue
    words = line.split()
    for sep in SEPS:
        base_len = sum(len(w) for w in words) + len(sep) * (len(words) - 1)
        if base_len != 63:
            continue
        for cw in cases(words):
            body = sep.join(cw)
            present = [c for c in CLS if c in body.lower()]
            for r in range(len(present) + 1):
                for sub in itertools.combinations(present, r):
                    on = set(sub)
                    b = ''.join(LEET[ch] if ch in on else (LEET[ch.lower()] if ch.lower() in on and ch.isupper() and False else ch) for ch in body)
                    out.add('TAS{' + b + '}')
                    # also leet applied to uppercase letters
                    b2 = ''.join(LEET[ch.lower()] if ch.lower() in on else ch for ch in body)
                    out.add('TAS{' + b2 + '}')
sys.stdout.write('\n'.join(out) + '\n')
sys.stderr.write(f'{len(out)} candidates\n')
