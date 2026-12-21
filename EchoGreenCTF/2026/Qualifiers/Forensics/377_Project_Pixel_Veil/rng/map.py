import random
r=random.Random(2026); W=[r.getrandbits(32) for _ in range(400)]
known={2951,75865,77085,778636,104,887507,67815,102657,744039,41448,48321,105,99,640,5988,1}
ranges=[(100000,999999),(10000,99999),(1000,9999),(100,999),(10,99)]
for i,w in enumerate(W):
    hits=[]
    for lo,hi in ranges:
        n=hi-lo+1;k=n.bit_length();v=w>>(32-k)
        if v<n and lo+v in known: hits.append(f'randint({lo},{hi})={lo+v}')
    if f'{w:08x}' in ('2c593af5',): hits.append('word=2c593af5')
    if (w>>16)==0x5988 or (w>>16)==0x2c59: hits.append(f'hi16={w>>16:04x}')
    if hits: print(i,hex(w),hits)
