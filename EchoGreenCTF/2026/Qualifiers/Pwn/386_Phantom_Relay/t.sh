cd /mnt/d/buraq-ctf/Pwn
python3 - <<'P'
import os,subprocess,sys
sys.path.insert(0,'386_Phantom_Relay')
from codec import encode
bad=0
for d,L in (('386_Phantom_Relay',16),('387_Phantom_Relay_Blackout',24)):
  for _ in range(300):
    n=os.urandom(8);f=os.urandom(L)
    r=subprocess.check_output([d+'/files/extracted/frame-codec',n.hex(),f.hex()]).decode().strip()
    if r!=encode(n,f).hex(): bad+=1; print(d,n.hex(),f.hex(),r,encode(n,f).hex()); break
print('bad',bad)
P
