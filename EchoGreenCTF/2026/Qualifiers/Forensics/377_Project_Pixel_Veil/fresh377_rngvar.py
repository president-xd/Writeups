import random,string
W=[None]
class R(random.Random):
    pass
def mk():
    r=random.Random(2026)
    for _ in range(6): r.getrandbits(32)
    return r
def words_used(r):
    # count by replaying: compare state to reference stream
    ref=random.Random(2026); st=r.getstate()
    for i in range(200):
        if ref.getstate()==st: return i
        ref.getrandbits(32)
U=string.ascii_uppercase; Hx='0123456789abcdef'
tags={
 'choiceU+randint09':lambda r:r.choice(U)+str(r.randint(0,9)),
 'choiceU+randint19':lambda r:r.choice(U)+str(r.randint(1,9)),
 'choiceU+choiceD':lambda r:r.choice(U)+r.choice(string.digits),
 'choiceU+randint15':lambda r:r.choice(U)+str(r.randint(1,5)),
}
hexes={
 'gb48':lambda r:'%012x'%r.getrandbits(48),
 'rb6':lambda r:r.randbytes(6).hex(),
 'choicehex12':lambda r:''.join(r.choice(Hx) for _ in range(12)),
 'choiceshex12':lambda r:''.join(r.choices(Hx,k=12)),
 'randint48':lambda r:'%012x'%r.randint(0,2**48-1),
}
for tn,tf in tags.items():
  for hn,hf in hexes.items():
    for order in ['tag','hex']:
      r=mk(); out=[]
      for n in range(1,8):
        if order=='tag': t=tf(r); h=hf(r)
        else: h=hf(r); t=tf(r)
        out.append(f'TAS{{{t}_{h}}}')
        u=words_used(r)
        if u==24: print(tn,hn,order,n,'flags ->',out)
