import sys, requests
sys.path.insert(0,'.')
from lib import sess, req, B
s=sess()
tok=req(s,'GET','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
bodies=[{'receipt':tok},{'token':tok},{'username':'analyst','receipt':tok},{'username':'analyst','password':'ledger-2026','receipt':tok},{'assertion':tok},{'preview':tok},{'previewReceipt':tok},{'ticket':tok},{'grant':tok},{'username':'analyst','token':tok},{'session':tok},{'code':tok},{'reference':'TR-9081','receipt':tok}]
for b in bodies:
    n=requests.Session()
    r=n.post(B+'/api/session',json=b,timeout=20)
    print(r.status_code, list(b), r.text[:200], dict(n.cookies))
    if r.ok:
        for p in ['/api/records','/api/documents','/api/session']:
            x=n.get(B+p,timeout=20); print('   ',p,x.status_code,x.text[:300])
for q in ['receipt','token','preview']:
    r=req(s,'GET',f'/api/session?{q}={tok}'); print('GET session',q,r.status_code,r.text[:200])
