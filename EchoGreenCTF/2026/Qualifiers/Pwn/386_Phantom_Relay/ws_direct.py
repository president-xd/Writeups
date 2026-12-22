import asyncio, sys, time, re, os
sys.path.insert(0, '.'); sys.path.insert(0, '../../_platform')
os.environ.setdefault('CTF_ACCT', sys.argv[2] if len(sys.argv) > 2 else 'main')
import ctf, websockets
from codec import decode
import hashlib
entry = sys.argv[1]; WAIT = float(sys.argv[3]) if len(sys.argv) > 3 else 120; SEND = (sys.argv[4].encode().decode('unicode_escape').encode('latin1')) if len(sys.argv) > 4 else None
async def main():
    cookie = '; '.join(f'{c.name}={c.value}' for c in ctf.session().cookies)
    async with websockets.connect(f'wss://buraqctf.com/api/proxy/{entry}', additional_headers={'Cookie': cookie, 'Origin': ctf.B}, max_size=None, ping_interval=None) as ws:
        t0 = time.time(); buf = b''; frames = []; acc = None; sent = False
        while time.time() - t0 < 600:
            try:
                m = await asyncio.wait_for(ws.recv(), 1)
                mb = m if isinstance(m, bytes) else m.encode()
                print(f'[{time.time()-t0:.1f}] {type(m).__name__} {mb[:3000]!r}', flush=True); buf += mb
            except asyncio.TimeoutError:
                pass
            except websockets.ConnectionClosed as e:
                print(f'[{time.time()-t0:.1f}] CLOSED code={e.code} reason={e.reason!r}', flush=True); return
            fr = re.findall(rb'FRAME ([0-9a-fA-F]{16}) ([0-9a-fA-F]+)', buf)
            if len(fr) > len(frames) and re.search(rb'hexadecimal[^\n]*\n\s*$', buf):
                n, e = fr[len(frames)]
                f = decode(bytes.fromhex(n.decode()), bytes.fromhex(e.decode())); frames.append(f)
                if b'SHA256' in buf.split(b'FRAME')[-1]:
                    ans = hashlib.sha256(b''.join(frames)).hexdigest()
                else:
                    ans = f.hex()
                await ws.send((ans + '\n').encode()); print('>>>', ans, flush=True)
            if acc is None and b'accepted' in buf:
                acc = time.time()
            if acc and SEND and not sent and time.time() - acc > WAIT:
                await ws.send(SEND); sent = True; print('>>> sent', SEND, flush=True)
            if acc and not SEND and time.time() - acc > WAIT:
                print('done waiting'); return
asyncio.run(main())
