from lib import *
s=sess()
P='/api/partners/atlas/preview'
ids=['rec-%d'%i for i in range(101,126)]+['rec-eclipse-772','DOC-4402','TR-9081','81A']
for i in ids:
    r=req(s,'GET',P+'?recordId='+i); print('single',i,r.status_code,r.text[:120])
r=req(s,'GET','/api/records'); print(r.headers)
