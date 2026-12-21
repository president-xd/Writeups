import asyncio, http.cookiejar, json, os, sys
import websockets

PLATFORM = 'D:/buraq-ctf/_platform'
CJ_PATH = os.path.join(PLATFORM, 'cookies_m21.txt')
CF_PATH = os.path.join(PLATFORM, 'cf_cookies.json')

def get_cookies():
    cj = http.cookiejar.MozillaCookieJar(CJ_PATH)
    cj.load(ignore_discard=True, ignore_expires=True)
    if os.path.exists(CF_PATH):
        import requests as rq
        for c in json.load(open(CF_PATH)):
            cj.set_cookie(rq.cookies.create_cookie(c['name'], c['value'], domain=c['domain'], path=c['path'], secure=True))
    return '; '.join(f'{c.name}={c.value}' for c in cj)

ENTRY = sys.argv[1]

async def raw_ws_req(raw_http):
    for attempt in range(3):
        try:
            url = f'wss://buraqctf.com/api/proxy/{ENTRY}'
            cookie = get_cookies()
            headers = {'Cookie': cookie, 'Origin': 'https://buraqctf.com', 'User-Agent': 'Mozilla/5.0'}
            async with websockets.connect(url, additional_headers=headers, max_size=None,
                                           ping_interval=None, close_timeout=5, open_timeout=15) as ws:
                await ws.send(raw_http if isinstance(raw_http, bytes) else raw_http.encode('utf-8'))
                resp = b''
                try:
                    async for msg in ws:
                        resp += msg if isinstance(msg, bytes) else msg.encode()
                except:
                    pass
                return resp.decode('utf-8', errors='replace')
        except Exception as e:
            if attempt < 2:
                await asyncio.sleep(2)
            else:
                return f'ERROR: {e}'

async def main():
    # Test 1: POST /entitle with no body
    r = await raw_ws_req('POST /entitle HTTP/1.1\r\nHost: l\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    print(f'No body: {r}')
    
    await asyncio.sleep(0.5)
    # Test 2: POST /entitle with empty JSON
    r = await raw_ws_req('POST /entitle HTTP/1.1\r\nHost: l\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}')
    print(f'Empty JSON: {r}')
    
    await asyncio.sleep(0.5)
    # Test 3: POST /entitle with invalid JSON
    r = await raw_ws_req('POST /entitle HTTP/1.1\r\nHost: l\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx')
    print(f'Invalid JSON: {r}')
    
    await asyncio.sleep(0.5)
    # Test 4: POST /verify with no body
    r = await raw_ws_req('POST /verify HTTP/1.1\r\nHost: l\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    print(f'Verify no body: {r}')
    
    await asyncio.sleep(0.5)
    # Test 5: POST /verify with empty JSON
    r = await raw_ws_req('POST /verify HTTP/1.1\r\nHost: l\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}')
    print(f'Verify empty: {r}')
    
    await asyncio.sleep(0.5)
    # Test 6: POST /verify with invalid JSON
    r = await raw_ws_req('POST /verify HTTP/1.1\r\nHost: l\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx')
    print(f'Verify invalid: {r}')
    
    await asyncio.sleep(0.5)
    # Test 7: GET /entitle
    r = await raw_ws_req('GET /entitle HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n')
    print(f'GET /entitle: {r}')
    
    await asyncio.sleep(0.5)
    # Test 8: GET /recover
    r = await raw_ws_req('GET /recover HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n')
    print(f'GET /recover: {r}')
    
    await asyncio.sleep(0.5)
    # Test 9: POST /assertion with no body
    r = await raw_ws_req('POST /assertion HTTP/1.1\r\nHost: l\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    print(f'Assertion no body: {r}')
    
    await asyncio.sleep(0.5)
    # Test 10: Random POST /xyz
    r = await raw_ws_req('POST /xyz HTTP/1.1\r\nHost: l\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}')
    print(f'POST /xyz: {r}')

asyncio.run(main())
