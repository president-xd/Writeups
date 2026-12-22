from lib import *
import concurrent.futures as cf, sys
s=sess(); s.mount('http://',requests.adapters.HTTPAdapter(pool_maxsize=10))
t=req(s,'GET','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
W='receipt receipts renderer render rendering preview previews renderer-preview document documents doc docs record records partner partners atlas eclipse appendix sealed retention content contents view open redeem verify validate match matching reconcile reconciliation transfer transfers batch batches approval approvals workflow workflows internal admin legacy integrations integration endpoints archive archives custody continuity download export file files flag status service services v1 v2 debug'.split()
prefixes=['','/api']
paths=set()
for p in prefixes:
    for a in W:
        for b in W: paths.add(f'{p}/{a}/{b}')
paths=sorted(paths)
def f(u):
    try:
        r=s.get(B+u,params={'receipt':t},headers={'Authorization':'Bearer '+t,'X-Receipt':t},timeout=20,allow_redirects=False)
        if not (r.status_code==404 and r.text=='{"detail":"Not Found"}'): return (u,r.status_code,r.text[:200])
    except Exception as e: return (u,'ERR',str(e)[:60])
with cf.ThreadPoolExecutor(8) as ex:
    for x in ex.map(f,paths):
        if x: print(x,flush=True)
print('done',len(paths))
