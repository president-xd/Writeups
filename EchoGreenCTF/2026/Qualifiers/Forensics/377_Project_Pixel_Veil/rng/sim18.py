import random, string, itertools
class R(random.Random):
    def __init__(s, seed): super().__init__(seed); s.w=0
    def getrandbits(s,k):
        s.w += (k+31)//32; return super().getrandbits(k)
base=random.Random(2026)
# verify 380 anchor: idx24 randint(100000,999999)==887507
t=random.Random(2026)
for _ in range(24): t.getrandbits(32)
print('anchor idx24 randint6 =', t.randint(100000,999999))
def at(idx):
    r=R(2026)
    for _ in range(idx): random.Random.getrandbits(r,32)
    r.w=0; return r
L={'choiceU':lambda r:r.choice(string.ascii_uppercase),'chr_randint':lambda r:chr(65+r.randint(0,25)),'randint6590':lambda r:chr(r.randint(65,90))}
D={'choiceD':lambda r:r.choice(string.digits),'ri09':lambda r:str(r.randint(0,9)),'ri19':lambda r:str(r.randint(1,9)),'rr10':lambda r:str(r.randrange(10))}
H={'gb48':lambda r:'%012x'%r.getrandbits(48),'rb6':lambda r:r.randbytes(6).hex(),'choicehex':lambda r:''.join(r.choice('0123456789abcdef') for _ in range(12)),
   'rr16_12':lambda r:'%012x'%r.randrange(16**12),'rihex':lambda r:''.join('%x'%r.randint(0,15) for _ in range(12)),
   'gb4x12':lambda r:''.join('%x'%r.getrandbits(4) for _ in range(12)),'rb6be':lambda r:'%012x'%int.from_bytes(r.randbytes(6),'big')}
res=[]
for (ln,lf),(dn,df),(hn,hf) in itertools.product(L.items(),D.items(),H.items()):
  for order in ('LDH','HLD','LHD'):
    for nflags in range(1,6):
      r=at(6); flags=[]
      for _ in range(nflags):
        parts={}
        for c in order:
            parts[c]={'L':lf,'D':df,'H':hf}[c](r)
        flags.append(f"TAS{{{parts['L']}{parts['D']}_{parts['H']}}}")
      res.append((r.w,ln,dn,hn,order,nflags,flags))
exact=[x for x in res if x[0]==18]
print('variants consuming exactly 18 words:',len(exact))
for x in exact: print(x[0],x[1:6],x[6][-1], '| all:',' '.join(x[6]))
