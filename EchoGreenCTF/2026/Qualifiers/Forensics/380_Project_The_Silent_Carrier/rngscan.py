import random,sys
ranges=[(1000,9999),(10000,99999),(100000,999999),(100,999),(0,255),(1,9)]
targets={887507,41448,67815,744039,102657,48321,640,104,105,99,5988,0x2C593AF5,0x5988}
def scan(seed,N=60):
    r=random.Random(seed); hits=[]
    for i in range(N):
        w=r.getrandbits(32)
        if w in targets: hits.append((i,'w32',w))
        if (w>>16) in targets: hits.append((i,'w16',w>>16))
        for a,b in ranges:
            n=b-a+1;k=n.bit_length();v=w>>(32-k)
            if v<n and v+a in targets: hits.append((i,(a,b),v+a))
    return hits
for s in [2026,'2026',380,'380',0,1,42,1337,31337,'silent_carrier','SILENT_CARRIER','The Silent Carrier','Project The Silent Carrier','MAIN']:
    h=scan(s); 
    if h: print(s,h)
for s in range(0,200000):
    h=scan(s,40)
    if len(h)>=2: print(s,h)
