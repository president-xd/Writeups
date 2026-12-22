import re, socket, sys, time
sys.path.insert(0, __file__.rsplit('/', 1)[0] if '/' in __file__ else '.')
from codec import encode, decode

host, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.create_connection((host, port))
s.settimeout(5)
buf = b''
while b'hexadecimal' not in buf:
    buf += s.recv(4096)
print(buf.decode(errors='replace'))
m = re.search(rb'FRAME ([0-9a-f]{16}) ([0-9a-f]+)', buf)
no, fr = bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode())
ans = (decode if mode == 'dec' else encode)(no, fr).hex()
print('>>', ans)
s.sendall(ans.encode() + b'\n')
t = time.time()
while time.time() - t < 40:
    try:
        d = s.recv(4096)
    except socket.timeout:
        continue
    if not d:
        print('[EOF]'); break
    sys.stdout.write(d.decode(errors='replace')); sys.stdout.flush()
