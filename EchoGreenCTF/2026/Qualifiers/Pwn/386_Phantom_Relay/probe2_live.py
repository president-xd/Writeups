import socket, sys, time, re
sys.path.insert(0, '.')
from codec import decode
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])))
s.settimeout(1)
buf = b''; t0 = time.time()
def pump(dur):
    global buf
    end = time.time() + dur
    while time.time() < end:
        try:
            d = s.recv(65536)
            if not d:
                print(f'[{time.time()-t0:.1f}] EOF', flush=True); return False
            buf += d; print(f'[{time.time()-t0:.1f}] {d[:2000]!r}', flush=True)
        except socket.timeout:
            pass
    return True
while not re.search(rb'hexadecimal[^\n]*\n', buf):
    pump(1)
m = re.search(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)', buf)
ans = decode(bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode())).hex()
mode = sys.argv[2]
s.sendall(ans.encode() + (b'\n' if mode != 'nonl' else b''))
pump(25)
cmd = b'echo HELLO_MARK; id; ' + b'cat /banner; ' * 40 + b'\n'
print('>>> cmd', flush=True); s.sendall(cmd)
pump(60)
