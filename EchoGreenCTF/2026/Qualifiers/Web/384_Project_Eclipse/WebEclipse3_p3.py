from lib import *
import sys
s=sess()
for p in sys.argv[1:]:
    for m in ['GET']:
        r=req(s,m,p,allow_redirects=False); print(m,p,r.status_code,r.text[:150],r.headers.get('location',''))
