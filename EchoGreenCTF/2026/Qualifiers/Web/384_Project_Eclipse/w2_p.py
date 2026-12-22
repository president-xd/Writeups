import sys,json
from lib import *
s=sess()
R=req(s,'GET','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
def g(u,m='GET',**k):
    u=u.replace('{R}',R)
    r=req(s,m,u,**k); print(m,u[:120],r.status_code,r.headers.get('content-type'),r.text[:300].replace('\n',' '))
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    parts=line.split(' ',2)
    if parts[0] in('GET','POST','PUT','PATCH','DELETE'):
        body=json.loads(parts[2].replace('{R}',R)) if len(parts)>2 else None
        g(parts[1],parts[0],json=body) if body is not None else g(parts[1],parts[0])
    else: g(line)
