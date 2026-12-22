import asyncio, sys, time, os
sys.path.insert(0,'.'); sys.path.insert(0,'../../_platform')
os.environ['CTF_ACCT']=sys.argv[2]
import ctf, websockets, re
from codec import decode
entry=sys.argv[1]
async def conn(label, answer, dur):
    cookie='; '.join(f'{c.name}={c.value}' for c in ctf.session().cookies)
    try:
        async with websockets.connect(f'wss://buraqctf.com/api/proxy/{entry}', additional_headers={'Cookie':cookie,'Origin':ctf.B}, max_size=None, ping_interval=10) as ws:
            t0=time.time(); buf=b''
            while time.time()-t0<dur:
                try:
                    m=await asyncio.wait_for(ws.recv(),1); mb=m if isinstance(m,bytes) else m.encode(); buf+=mb
                    print(label,f'[{time.time()-t0:.1f}]',mb[:2000],flush=True)
                except asyncio.TimeoutError: pass
                except websockets.ConnectionClosed as e:
                    print(label,f'[{time.time()-t0:.1f}] CLOSED',e.code,flush=True); return
                if answer and re.search(rb'hexadecimal:\s*\n$',buf):
                    n,e=re.findall(rb'FRAME ([0-9a-f]{16}) ([0-9a-f]+)',buf)[-1]
                    await ws.send((decode(bytes.fromhex(n.decode()),bytes.fromhex(e.decode())).hex()+'\n').encode()); buf+=b'.'
            print(label,'timeout',flush=True)
    except Exception as e:
        print(label,'ERR',e,flush=True)
async def main():
    await conn('A',True,15)
    for i,delay in enumerate([0.5,5,20]):
        await asyncio.sleep(delay)
        await conn(f'B{i}',False,40)
asyncio.run(main())
