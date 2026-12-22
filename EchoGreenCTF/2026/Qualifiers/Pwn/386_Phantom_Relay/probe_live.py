import socket, sys, time, re
sys.path.insert(0, '.')
from codec import decode
import os
NL = float(os.environ.get('NL', '0'))
s = socket.create_connection(('127.0.0.1', int(sys.argv[1]) if len(sys.argv) > 1 else 18386))
s.settimeout(2)
buf = b''; t0 = time.time(); answered = 0; last_nl = time.time()
while time.time() - t0 < float(sys.argv[2] if len(sys.argv) > 2 else 240):
    try:
        d = s.recv(65536)
        if not d:
            print(f'[{time.time()-t0:.1f}] EOF'); break
        buf += d
        print(f'[{time.time()-t0:.1f}] {d!r}', flush=True)
    except socket.timeout:
        pass
    m = list(re.finditer(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)\s*\n.*hexadecimal[^\n]*\n', buf, re.S))
    if len(m) > answered:
        mm = m[answered]; answered += 1
        ans = decode(bytes.fromhex(mm[1].decode()), bytes.fromhex(mm[2].decode())).hex()
        print('>>>', ans, flush=True); s.sendall(ans.encode() + b'\n')
    if answered and NL and time.time() - last_nl > NL:
        s.sendall(b'\n'); last_nl = time.time(); print('>>> \\n', flush=True)
