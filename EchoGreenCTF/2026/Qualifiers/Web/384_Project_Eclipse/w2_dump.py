import json
from lib import *
s=sess()
for p in ['session','overview','records','partners','documents','workflows','activity']:
    r=req(s,'GET','/api/'+p)
    print('=====',p,r.status_code,{k:v for k,v in r.headers.items() if k.lower() not in('date','content-length')})
    try: print(json.dumps(r.json(),indent=1,ensure_ascii=False))
    except Exception: print(r.text)
r=req(s,'GET','/api/partners/atlas/preview?recordId=rec-104')
print('=== preview 104',r.status_code,dict(r.headers),r.text)
r=req(s,'GET','/api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772')
print('=== preview hpp',r.status_code,dict(r.headers),r.text)
print(s.cookies.get_dict())
