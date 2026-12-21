import hashlib, glob, re, itertools
txt = ''
for f in glob.glob('files/**/*', recursive=True):
    if f.endswith(('.txt', '.csv')):
        txt += open(f, encoding='latin1').read() + '\n'
txt += open('files/notice_scanned.pdf', 'rb').read().decode('latin1')
words = set(re.findall(r'[A-Za-z0-9_.\-@:/]+', txt))
words |= {w.lower() for w in words} | {w.upper() for w in words}
words |= set('token approval approval_token fragment flag secret key salt seed transfer route routing alias recipient qr scan last_scan lastscan the_last_scan TAS tas attribution attrib final stage1 stage2 stage3 stage4 stage5 s1 s2 s3 s4 s5 1 2 3 4 5 a b c d e x y z t r n m q tr nbr fac'.split())
words.add('')
print(len(words))
seeds = ['2026', 'x2026', '']
seps = ['', '-', '_', ':', '|', '/', ' ', '.']
T = ('b26b8ff0',)
for w in words:
    for s in seps:
        for sd in seeds:
            for c in (w + s + sd, sd + s + w):
                b = c.encode()
                for alg in ('md5', 'sha1', 'sha256', 'sha512', 'blake2b', 'sha3_256'):
                    h = hashlib.new(alg, b).hexdigest()
                    if 'b26b8ff0' in h:
                        print(alg, repr(c), h)
