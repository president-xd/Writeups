from lib import *
import sys,re,json,concurrent.futures as cf,time
s=sess()
s.mount('http://',requests.adapters.HTTPAdapter(pool_maxsize=10))
U='/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772'
R=req(s,'GET',U).json()['receipt']
mode=sys.argv[1]; words=[w.strip() for w in open(sys.argv[2],encoding='latin1') if w.strip()]
words=list(dict.fromkeys(words))
def norm(t): return re.sub(r'"receipt":"[^"]+"','"receipt":X',t)
ref=norm(req(s,'GET',U).text)
def f(w):
    try:
        if mode=='p': r=req(s,'GET',U,params={w:R})
        elif mode=='h':
            if not re.fullmatch(r'[A-Za-z0-9_-]+',w) or w.lower() in('host','cookie','content-length'): return
            r=req(s,'GET',U,headers={w:R})
        elif mode=='c': r=req(s,'GET',U,cookies={w:R})
    except Exception as e: return ('ERR',w)
    t=norm(r.text)
    if t!=ref: return (w,r.status_code,t[:300])
with cf.ThreadPoolExecutor(6) as ex:
    for x in ex.map(f,words):
        if x: print(x,flush=True)
print('done',len(words))
