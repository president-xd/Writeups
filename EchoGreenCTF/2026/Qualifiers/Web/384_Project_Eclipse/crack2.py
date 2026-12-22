import hmac,hashlib,base64,gzip,sys
p='eyJhdWQiOiJyZW5kZXJlci1wcmV2aWV3IiwiZXhwIjoxNzk2Mzg0MDY3LCJyZWNvcmQiOiJyZWMtZWNsaXBzZS03NzIiLCJzdWIiOiJhbmFseXN0In0'
sigb=base64.urlsafe_b64decode('h2QaahwIcwg0LMZNDYkAO5d1Kx19dloQ5iWrv6zbyDw=')
m1=p.encode(); m2=base64.urlsafe_b64decode(p+'==')
paths=['/usr/share/seclists/Passwords/scraped-JWT-secrets.txt','/usr/share/wordlists/rockyou.txt.gz']
for path in paths:
    try:
        f=gzip.open(path,'rb') if path.endswith('.gz') else open(path,'rb')
    except Exception as e: print(e); continue
    for line in f:
        w=line.rstrip(b'\r\n')
        if hmac.new(w,m1,hashlib.sha256).digest()==sigb or hmac.new(w,m2,hashlib.sha256).digest()==sigb:
            print('FOUND',w); sys.exit()
    print('done',path)
