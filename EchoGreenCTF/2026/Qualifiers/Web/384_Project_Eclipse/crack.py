import hmac,hashlib,base64,gzip,sys
p='eyJleHAiOjE3OTYzODY0MTYsInN1YiI6ImFuYWx5c3QifQ'
sigb=base64.urlsafe_b64decode('ByyiGzV4ea6qBUT2yya3inf7VIkMb9C5gXD13F7I5C4=')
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
