import random,string,sys
def at(i):
    r=random.Random(2026)
    for _ in range(i): r.getrandbits(32)
    return r
tried={l.rstrip('\n').split('\t')[1].strip() for l in open('../submit_results.txt',encoding='utf-8') if '\t' in l}
out=[]
LO,HI=0x100000000000,0xffffffffffff
for s in list(range(6,24))+list(range(34,60)):
    for dig in ((0,9),(1,9)):
        r=at(s); L=r.choice(string.ascii_uppercase); D=r.randint(*dig); H='%012x'%r.randint(LO,HI); out.append(f'TAS{{{L}{D}_{H}}}')
        r=at(s); H='%012x'%r.randint(LO,HI); L=r.choice(string.ascii_uppercase); D=r.randint(*dig); out.append(f'TAS{{{L}{D}_{H}}}')
out=[f for f in dict.fromkeys(out) if f not in tried]
open('ri377.lst','w').write('\n'.join(out)+'\n'); print(len(out)); print(' '.join(out[:8]))
