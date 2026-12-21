import asyncio, http.cookiejar, json, os, sys, websockets

PLATFORM = 'D:/buraq-ctf/_platform'
CJ_PATH = os.path.join(PLATFORM, 'cookies_m21.txt')
CF_PATH = os.path.join(PLATFORM, 'cf_cookies.json')
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

def get_cookies():
    cj = http.cookiejar.MozillaCookieJar(CJ_PATH)
    cj.load(ignore_discard=True, ignore_expires=True)
    if os.path.exists(CF_PATH):
        import requests as rq
        for c in json.load(open(CF_PATH)):
            cj.set_cookie(rq.cookies.create_cookie(c['name'], c['value'], domain=c['domain'], path=c['path'], secure=True))
    return '; '.join(f'{c.name}={c.value}' for c in cj)

ENTRY = sys.argv[1] if len(sys.argv) > 1 else '01a24589-a53f-73d4-bf8c-7aeadc3f0727'

async def raw_request(method, path, body=None, raw_body=None):
    """Returns full response including headers."""
    url = f'wss://buraqctf.com/api/proxy/{ENTRY}'
    cookie = get_cookies()
    headers = {'Cookie': cookie, 'Origin': 'https://buraqctf.com', 'User-Agent': UA}
    async with websockets.connect(url, additional_headers=headers, max_size=None,
                                   ping_interval=None, close_timeout=5, open_timeout=10) as ws:
        if raw_body is not None:
            req = (f'{method} {path} HTTP/1.1\r\nHost: localhost\r\n'
                   f'Content-Type: application/json\r\nContent-Length: {len(raw_body)}\r\n'
                   f'Connection: close\r\n\r\n{raw_body}')
        elif body is not None:
            data = json.dumps(body)
            req = (f'{method} {path} HTTP/1.1\r\nHost: localhost\r\n'
                   f'Content-Type: application/json\r\nContent-Length: {len(data)}\r\n'
                   f'Connection: close\r\n\r\n{data}')
        else:
            req = f'{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
        await ws.send(req.encode())
        response = b''
        try:
            async for msg in ws:
                response += msg if isinstance(msg, bytes) else msg.encode()
        except:
            pass
        return response.decode('utf-8', errors='replace')

async def main():
    # Test /entitle with full headers visible
    r = await raw_request('POST', '/entitle', {'identity': 'test', 'xml': '<X/>'})
    print('Entitle test:', r[:500])
    print('---')
    
    await asyncio.sleep(0.5)
    # Try root path
    r = await raw_request('GET', '/')
    print('Root:', r[:500])
    print('---')
    
    await asyncio.sleep(0.5)
    # Try /schema with full response
    r = await raw_request('GET', '/schema')
    print('Schema full:', r[:500])
    print('---')
    
    await asyncio.sleep(0.5)
    # Try /recover with full response  
    r = await raw_request('POST', '/recover', {'entitlement': 'test'})
    print('Recover test:', r[:500])
    print('---')
    
    # Try application/xml content type for entitle
    await asyncio.sleep(0.5)
    # What if identity and xml are separate - identity in JSON but xml separate?
    r = await raw_request('POST', '/entitle', body={'identity': 'dummy', 'xml': 'x'})
    print('Entitle dummy:', r[:500])

asyncio.run(main())
