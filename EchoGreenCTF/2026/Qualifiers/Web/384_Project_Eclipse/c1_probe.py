import sys, json
sys.path.insert(0,'.')
from lib import sess, req
s=sess()
P='/api/partners/atlas/preview'
r=req(s,'GET',P+'?recordId=rec-104&recordId=rec-eclipse-772'); print(r.status_code, r.text[:400])
tok=r.json()['receipt']
tests=[
 P+'?recordId=rec-eclipse-772&receipt='+tok,
 P+'?recordId=rec-104&recordId=rec-eclipse-772&receipt='+tok,
 P+'?recordId=rec-104&receipt='+tok,
 P+'?receipt='+tok,
 P+'?recordId=rec-eclipse-772&previewReceipt='+tok,
 P+'?recordId=rec-eclipse-772&token='+tok,
 P+'?recordId=rec-eclipse-772&reference=TR-9081',
 P+'?recordId=rec-104&recordId=rec-eclipse-772&reference=TR-9081',
 P+'?recordId=DOC-4301',
 P+'?recordId=rec-104&recordId=DOC-4301',
 P+'?recordId=rec-104&recordId=WF-2407',
 P+'?recordId=rec-104&recordId=TR-9081',
]
for t in tests:
    r=req(s,'GET',t); print(r.status_code, t.replace(tok,'<TOK>')[:90], '=>', r.text[:300])
for t in [P+'?recordId=rec-eclipse-772', '/api/documents', '/api/records']:
    for h in [{'Authorization':'Receipt '+tok},{'X-Atlas-Receipt':tok},{'X-Partner-Receipt':tok}]:
        r=req(s,'GET',t,headers=h); print(r.status_code, t, list(h)[0], '=>', r.text[:200])
r=req(s,'POST',P+'?recordId=rec-eclipse-772',json={'receipt':tok}); print('POST', r.status_code, r.text[:300])
