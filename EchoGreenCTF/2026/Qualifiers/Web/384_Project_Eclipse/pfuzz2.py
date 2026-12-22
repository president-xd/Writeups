import requests,sys,json,concurrent.futures as cf
from lib import B,login
s=requests.Session();login(s)
s.mount('http://',requests.adapters.HTTPAdapter(pool_maxsize=30))
t=requests.get  # dummy
rec=s.get(B+'/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
eps=sys.argv[1:]
words=list(dict.fromkeys(w.strip() for w in open('params.txt',encoding='latin1') if w.strip()))
refs={e:s.get(B+e).text for e in eps}
def f(a):
    e,w=a
    try: r=s.get(B+e,params={w:rec},timeout=15)
    except Exception: return None
    if r.text!=refs[e]: return (e,w,r.status_code,r.text[:300])
with cf.ThreadPoolExecutor(20) as ex:
    for x in ex.map(f,[(e,w) for e in eps for w in words]):
        if x: print(x,flush=True)
print('done')
