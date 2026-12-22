from lib import *
s=sess()
R=req(s,'GET','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
for h in ['127.0.0.1:18384','localhost','example.com','renderer','renderer-preview']:
  for path in ['/api/records','/api/session','/healthz','/']:
    r=req(s,'GET',path,headers={'Host':h}); print(h,path,r.status_code,r.text[:120])
