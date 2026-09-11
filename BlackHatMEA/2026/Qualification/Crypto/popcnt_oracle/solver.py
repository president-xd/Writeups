#!/usr/bin/env python3
"""RSA popcount-oracle solver (x2 reconstruction + cross-chain error localization)."""
import socket, time, sys, itertools

NBITS=2100
GS=[3,5,7]

class Conn:
    def __init__(s,h,p):
        s.s=socket.socket(); s.s.settimeout(120); s.s.connect((h,p)); s.buf=b''
    def ru(s,d):
        while d not in s.buf:
            c=s.s.recv(65536)
            if not c: break
            s.buf+=c
        i=s.buf.find(d); r=s.buf[:i+len(d)]; s.buf=s.buf[i+len(d):]; return r

def gather(conn, xvals, label):
    out=[]; CH=100; idx=0; t0=time.time()
    while idx<len(xvals):
        chunk=xvals[idx:idx+CH]
        conn.s.sendall(('\n'.join(map(str,chunk))+'\n').encode())
        while len(out) < idx+len(chunk):
            line=conn.ru(b'\n').decode(errors='replace')
            tok=line.replace('x>','').strip()
            if tok=='': continue
            out.append(int(tok) if tok.lstrip('-').isdigit() else tok)
        idx+=CH
        if idx % 2000==0: print(f"    [{label}] {idx}/{len(xvals)} ({time.time()-t0:.0f}s)",flush=True)
    return out

def det(pcs): return [1 if pcs[k+1]!=pcs[k] else 0 for k in range(len(pcs)-1)]
def bti(bits):
    v=0
    for b in bits: v=(v<<1)|b
    return v

def solve(host, port):
    conn=Conn(host,port)
    conn.ru(b'e = '); e=int(conn.ru(b'\n').strip())
    n=int(conn.ru(b'\n').split(b'=')[1]); c=int(conn.ru(b'\n').split(b'=')[1]); conn.ru(b'x> ')
    print(f"[*] e={e}, n has {n.bit_length()} bits",flush=True)
    fe=pow(2,e,n); QN=NBITS+1
    def xvals(g):
        xs=[]; x=(c*pow(g,e,n))%n
        for _ in range(QN): xs.append(x); x=x*fe%n
        return xs
    pcs={}
    for g in [1]+GS:
        print(f"[*] gathering chain x{g}: {QN} queries...",flush=True)
        pcs[g]=gather(conn, xvals(g), f"x{g}")
    f_det=det(pcs[1]); NB=len(f_det); MASK=(1<<NB)-1
    gmeas={g:bti(det(pcs[g])) for g in GS}
    def mism(F): return {g:((g*F)&MASK)^gmeas[g] for g in GS}
    def total(F): return sum(bin(v).count('1') for v in mism(F).values())
    def check(F):
        mc=(F*n)>>NB
        for dd in range(-3,4):
            if mc+dd>0 and pow(mc+dd,e,n)==c: return mc+dd
        return None
    fbits=f_det[:]; F=bti(fbits)
    def candidates(F):
        cand=set()
        for g in GS:
            v=((g*F)&MASK)^gmeas[g]; sb=[]; p=0
            while v:
                if v&1: sb.append(p)
                v>>=1; p+=1
            ks=sorted(NB-1-p for p in sb); i=0
            while i<len(ks):
                j=i
                while j+1<len(ks) and ks[j+1]-ks[j]<=3: j+=1
                cand.add(ks[j]); i=j+1
        return cand
    print("[*] correcting via cross-chain localization...",flush=True)
    for it in range(600):
        r=check(F)
        if r is not None:
            print(f"[+] recovered m after {it} corrections",flush=True); return conn,r
        tot=total(F); best=None
        for k0 in candidates(F):
            for k in range(max(0,k0-4),min(NB,k0+1)):
                if fbits[k]==0:
                    nt=total(F|(1<<(NB-1-k)))
                    if best is None or nt<best[0]: best=(nt,k)
        if best is None or best[0]>=tot:
            print(f"[*] greedy stalled it={it} tot={tot}; running fallback brute...",flush=True); break
        fbits[best[1]]=1; F|=(1<<(NB-1-best[1]))
        if it%5==0: print(f"    it={it} mm={tot} flip k={best[1]}",flush=True)
    r=check(F)
    if r is not None:
        print("[+] recovered m",flush=True); return conn,r
    # STALL FALLBACK: brute small flip-combos over 0-positions near residual mismatches
    sites=set()
    for g in GS:
        v=((g*F)&MASK)^gmeas[g]; p=0
        while v:
            if v&1:
                k=NB-1-p
                for kk in range(max(0,k-6),min(NB,k+2)):
                    if fbits[kk]==0: sites.add(kk)
            v>>=1; p+=1
    sites=sorted(sites)
    print(f"[*] fallback over {len(sites)} candidate sites...",flush=True)
    for rr in (1,2,3):
        for combo in itertools.combinations(sites,rr):
            F2=F
            for k in combo: F2|=(1<<(NB-1-k))
            g=check(F2)
            if g is not None:
                print(f"[+] recovered m via fallback (flip {rr})",flush=True); return conn,g
    return conn,None

if __name__=='__main__':
    host=sys.argv[1] if len(sys.argv)>1 else 'tcp.flagyard.com'
    port=int(sys.argv[2]) if len(sys.argv)>2 else 26153
    t0=time.time(); conn,m=solve(host,port)
    if m is None:
        print("[-] FAILED to recover m"); sys.exit(1)
    print(f"[+] m recovered in {time.time()-t0:.0f}s; sending...",flush=True)
    conn.s.sendall((str(m)+'\n').encode()); conn.s.settimeout(15); time.sleep(0.3)
    try: data=conn.s.recv(8192).decode(errors='replace')
    except Exception as ex: data=f"<recv err {ex}>"
    print("=== SERVER RESPONSE ==="); print(data)
    import re
    mo=re.search(r'BHFlagY\{[^}]*\}|[A-Za-z0-9_]*FLAG\{[^}]*\}', data)
    if mo: print("FLAG:", mo.group(0))
