import hashlib, random, re, glob
targets={2951,75865,77085,778636}
# random module
for seed in [2026,'2026',377,'377','pixel-veil','PIXEL_VEIL','Project Pixel Veil','pixel_veil',42,1337,0]:
    for lo,hi in [(1000,9999),(10000,99999),(100000,999999),(1000,99999)]:
        r=random.Random(seed); out=[r.randint(lo,hi) for _ in range(200)]
        hit=targets & set(out)
        if hit: print('random',seed,lo,hi,hit,[out.index(h) for h in hit])
# hash labels
txt=''
for f in glob.glob('files/participant/*'):
    if f.endswith(('.txt','.csv')): txt+=open(f,encoding='latin1').read()
words=set(re.findall(r'[A-Za-z0-9_.\-@:/]+',txt))|set('x y z a b c account analyst case archive arch batch tx route dest destination photo jpeg png audio receipt pv vault sana user incident image upload transfer flag final token stage s1 s2 s3 s4 s5'.split())|{''}
words|={w.lower() for w in words}|{w.upper() for w in words}
for w in words:
  for sep in ['','-','_',':','|']:
    for c in {w+sep+'2026','2026'+sep+w}:
      h=hashlib.sha256(c.encode()).hexdigest()
      for k in range(3,17):
        v=int(h[:k],16)
        for M in [1000,9000,10000,90000,100000,900000,1000000,8999,89999,899999]:
          for B in [0,1000,10000,100000]:
            if v%M+B in targets: 
              if k>=4: print(repr(c),k,M,B,v%M+B,h[:12])
      v=int(h,16)
      for M in [9000,90000,900000,10000,100000,1000000]:
        for B in [0,1000,10000,100000]:
          if v%M+B in targets: print('full',repr(c),M,B,v%M+B)
      for t in targets:
          if str(t) in h: pass
