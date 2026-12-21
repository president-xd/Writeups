import re, glob, hashlib, hmac
from sympy.ntheory import discrete_log
from Crypto.Cipher import AES

ALPHA = 0xd656901c4cccb9cb94a21824cce053dcfbd0785ab553f863d544e23aa6ff90fef38b633e3e3192c4460d8fc82361658a14769d437b08fab44dde899a65b6d64b
sessions = {}
for f in ['files/capture.log'] + sorted(glob.glob('files/extra_captures/*.log')):
    for line in open(f):
        m = re.match(r'\[SESSION (\w+)\] (\w+) ?(.*)', line.strip())
        if not m: continue
        sid, cmd, rest = m.groups()
        kv = dict(x.split('=', 1) for x in rest.split())
        s = sessions.setdefault(sid, {'data': []})
        if cmd == 'DATA': s['data'].append(kv)
        else: s.update(kv)

for sid, s in sessions.items():
    if 'p' not in s or int(s['p'], 16) != ALPHA: continue
    p, g = int(s['p'], 16), int(s['g'], 16)
    A, B = int(s['client_pub'], 16), int(s['server_pub'], 16)
    a = discrete_log(p, A, g)
    ss = pow(B, a, p)
    ssb = ss.to_bytes((ss.bit_length() + 7) // 8, 'big')
    keys = {'v1': hashlib.sha256(ssb + sid.encode()).digest(),
            'v2': hmac.new(hmac.new(sid.encode(), ssb, hashlib.sha256).digest(), b'STPv2-session-key\x01', hashlib.sha256).digest()}
    print('session', sid, 'version', s.get('client_version'))
    for d in s['data']:
        iv, ct = bytes.fromhex(d['iv']), bytes.fromhex(d['ct'])
        for name, k in keys.items():
            if hmac.new(k, iv + ct, hashlib.sha256).hexdigest() == d['mac']:
                pt = AES.new(k, AES.MODE_CBC, iv).decrypt(ct)
                print(' ', d['seq'], name, pt[:-pt[-1]])
                break
        else:
            print(' ', d['seq'], 'no mac match')
