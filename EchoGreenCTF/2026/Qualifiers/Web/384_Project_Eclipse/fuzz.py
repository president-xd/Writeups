import requests,sys,concurrent.futures as cf
B='http://127.0.0.1:18384'
s=requests.Session()
s.post(B+'/api/session',json={'username':'analyst','password':'ledger-2026'})
a=requests.adapters.HTTPAdapter(pool_maxsize=30);s.mount('http://',a)
prefix=sys.argv[1]; wl=sys.argv[2]
words=[w.strip().lstrip('/') for w in open(wl,encoding='latin1') if w.strip() and not w.startswith('#')]
words=list(dict.fromkeys(words))
def f(w):
    try:
        r=s.get(B+prefix+w,timeout=10)
        if r.status_code!=404 or 'Not Found' not in r.text: return (w,r.status_code,r.text[:200])
    except Exception as e: return (w,'ERR',str(e)[:80])
with cf.ThreadPoolExecutor(20) as ex:
    for res in ex.map(f,words):
        if res: print(res,flush=True)
print('done',len(words))
