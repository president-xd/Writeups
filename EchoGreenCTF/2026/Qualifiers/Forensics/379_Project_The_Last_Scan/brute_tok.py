import hashlib, itertools, string
al = string.ascii_letters + string.digits + '_-:.|/ '
for n in range(1, 4):
    for p in itertools.product(al, repeat=n):
        w = ''.join(p)
        for c in (w + '2026', '2026' + w):
            h = hashlib.sha256(c.encode()).hexdigest()
            if 'b26b8ff0' in h or h.startswith('926d2ee') or h.startswith('158a323a'):
                print(repr(c), h)
