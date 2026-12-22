import socket, sys, time, re
sys.path.insert(0, '.')
from codec import decode
P = int(sys.argv[1])
def conn(label, answer=True, dur=40):
    s = socket.create_connection(('127.0.0.1', P)); s.settimeout(1)
    buf = b''; t0 = time.time(); done = False
    while time.time() - t0 < dur:
        try:
            d = s.recv(65536)
            if not d: print(label, f'[{time.time()-t0:.1f}] EOF', flush=True); break
            buf += d; print(label, f'[{time.time()-t0:.1f}]', d[:1500], flush=True)
        except socket.timeout:
            pass
        m = re.search(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)\s*\n.*hexadecimal[^\n]*\n', buf, re.S)
        if answer and m and not done:
            ans = decode(bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode())).hex()
            s.sendall(ans.encode() + b'\n'); done = True; print(label, '>>>', ans, flush=True)
            if sys.argv[2] == 'close': time.sleep(2); s.close(); print(label, 'closed', flush=True); return
    s.close()
conn('A', True, 30)
time.sleep(3)
conn('B', False, 120)
