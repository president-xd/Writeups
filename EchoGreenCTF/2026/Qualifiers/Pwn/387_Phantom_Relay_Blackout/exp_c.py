import socket, sys, time, re, hashlib
sys.path.insert(0, '../386_Phantom_Relay')
from codec import decode
P = int(sys.argv[1]); WAIT = float(sys.argv[2]); PAYLOAD = sys.argv[3].encode().decode('unicode_escape').encode('latin1'); NONL = len(sys.argv) > 4
s = socket.create_connection(('127.0.0.1', P)); s.settimeout(0.5)
buf = b''; t0 = time.time(); frames = []; stage = 0; sent_at = None
log = open('exp_c.log', 'ab'); log.write(f'\n=== {time.ctime()} wait={WAIT} payload={PAYLOAD!r} nonl={NONL}\n'.encode())
nl = b'' if NONL else b'\n'
while time.time() - t0 < WAIT + 180:
    try:
        d = s.recv(65536)
        if not d: print(f'[{time.time()-t0:.1f}] EOF', flush=True); break
        buf += d; log.write(d); log.flush(); print(f'[{time.time()-t0:.1f}]', d[:4000], flush=True)
    except socket.timeout:
        pass
    if stage == 0:
        m = re.search(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)\s*\nSubmit the recovered frame as hexadecimal:\s*\n', buf)
        if m:
            f1 = decode(bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode())); frames.append(f1)
            s.sendall(f1.hex().encode() + nl); stage = 1; buf = buf[m.end():]
    elif stage == 1:
        m = re.search(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)\s*\n.*?hexadecimal:\s*\n', buf, re.S)
        if m:
            f2 = decode(bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode()))
            s.sendall(hashlib.sha256(f1 + f2).hexdigest().encode() + nl); stage = 2; buf = buf[m.end():]
        elif b'accepted' in buf:
            stage = 2
    elif stage == 2 and b'accepted' in buf:
        acc = time.time(); stage = 3; print('accepted; waiting', WAIT, flush=True)
    elif stage == 3 and time.time() - acc > WAIT:
        print('>>> sending', PAYLOAD, flush=True); s.sendall(PAYLOAD); stage = 4
