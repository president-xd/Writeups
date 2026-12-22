"""Leet forms used by this CTF's crypto flags: a->4 e->3 i->1 o->0, optionally t->7 (all t, or only leading t)."""
B = str.maketrans({'a': '4', 'e': '3', 'i': '1', 'o': '0'})
UN = str.maketrans({'4': 'a', '3': 'e', '1': 'i', '0': 'o', '7': 't', '5': 's'})

def leet_forms(w):
    b = w.lower().translate(B)
    out = {b, b.replace('t', '7')}
    if b.startswith('t'):
        out.add('7' + b[1:])
    return out

if __name__ == '__main__':
    import sys, os
    src, dst = sys.argv[1], sys.argv[2]
    os.makedirs(dst, exist_ok=True)
    for f in os.listdir(src):
        if len(f) == 5 and f.endswith('.txt'):
            ws = [l.strip() for l in open(os.path.join(src, f)) if l.strip()]
            out = []
            for w in ws:
                for x in sorted(leet_forms(w.translate(UN))):
                    if x not in out:
                        out.append(x)
            open(os.path.join(dst, f), 'w').write('\n'.join(out) + '\n')
