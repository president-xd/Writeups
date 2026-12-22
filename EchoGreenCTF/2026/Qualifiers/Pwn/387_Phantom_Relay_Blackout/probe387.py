import socket, sys, time, re, hashlib
sys.path.insert(0, '../386_Phantom_Relay')
from codec import decode
P = int(sys.argv[1]); DUR = float(sys.argv[2])
s = socket.create_connection(('127.0.0.1', P)); s.settimeout(1)
buf = b''; t0 = time.time(); frames = []; stage = 0
log = open('session387.log', 'ab')
while time.time() - t0 < DUR:
    try:
        d = s.recv(65536)
        if not d: print(f'[{time.time()-t0:.1f}] EOF', flush=True); break
        buf += d; log.write(d); log.flush(); print(f'[{time.time()-t0:.1f}]', d[:3000], flush=True)
    except socket.timeout:
        pass
    if stage == 0:
        m = re.search(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)\s*\nSubmit the recovered frame as hexadecimal:\s*\n', buf)
        if m:
            f1 = decode(bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode())); frames.append(f1)
            s.sendall(f1.hex().encode() + b'\n'); print('>>> f1', f1.hex(), flush=True); stage = 1; buf = buf[m.end():]
    elif stage == 1:
        m = re.search(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)\s*\n.*?hexadecimal:\s*\n', buf, re.S)
        if m:
            f2 = decode(bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode())); frames.append(f2)
            ans = hashlib.sha256(frames[0] + frames[1]).hexdigest()
            s.sendall(ans.encode() + b'\n'); print('>>> sha', ans, flush=True); stage = 2; buf = buf[m.end():]
