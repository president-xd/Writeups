import requests,time
B='http://127.0.0.1:18384'
def sess():
    s=requests.Session()
    login(s); return s
def req(s,m,u,**k):
    for i in range(5):
        try: return s.request(m,B+u,timeout=20,**k)
        except Exception as e: time.sleep(1)
    raise Exception('fail '+u)
def login(s): return req(s,'POST','/api/session',json={'username':'analyst','password':'ledger-2026'})
