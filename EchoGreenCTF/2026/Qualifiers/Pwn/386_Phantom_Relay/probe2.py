import re, socket, sys, time
sys.path.insert(0, 'D:/buraq-ctf/Pwn/386_Phantom_Relay')
from codec import decode
s = socket.create_connection(('127.0.0.1', int(sys.argv[1]))); s.settimeout(2)
buf=b''
while b'hexadecimal' not in buf: buf += s.recv(4096)
m = re.search(rb'FRAME ([0-9a-f]{16}) ([0-9a-f]+)', buf)
s.sendall(decode(bytes.fromhex(m[1].decode()), bytes.fromhex(m[2].decode())).hex().encode()+b'\n')
SEND=len(sys.argv)>2
t=time.time(); k=0
while time.time()-t<150:
    try:
        d=s.recv(4096)
        if not d: print('[EOF]'); break
        print(repr(d), flush=True)
    except socket.timeout:
        k+=1
        if k%5==0 and SEND: s.sendall(b'\n'); print('[sent nl]', round(time.time()-t), flush=True)
