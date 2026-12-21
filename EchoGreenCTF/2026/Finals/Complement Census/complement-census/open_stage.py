from pathlib import Path
import collections, functools, hashlib, heapq, hmac, itertools, json, math, random, struct

def canonical(value):
    return json.dumps(value,separators=(',',':'),ensure_ascii=True)

def seal(answer,flag):
    key=hashlib.sha256(answer.encode()).digest()
    pad=b''.join(hashlib.sha256(key+struct.pack('>I',i)).digest() for i in range(3))
    data=bytes(a^b for a,b in zip(flag.encode(),pad))
    return {'ciphertext':data.hex(),'tag':hmac.new(key,data,hashlib.sha256).hexdigest()}

def unseal(answer,box):
    key=hashlib.sha256(answer.encode()).digest(); data=bytes.fromhex(box['ciphertext'])
    if not hmac.compare_digest(hmac.new(key,data,hashlib.sha256).hexdigest(),box['tag']): raise ValueError('Incorrect witness')
    pad=b''.join(hashlib.sha256(key+struct.pack('>I',i)).digest() for i in range(3))
    return bytes(a^b for a,b in zip(data,pad)).decode()

def rotate(x,n): return ((x<<n)|(x>>(32-n)))&0xffffffff

def poly_add(a,b):
    out=[0]*max(len(a),len(b))
    for i,x in enumerate(a): out[i]+=x
    for i,x in enumerate(b): out[i]+=x
    return out

def poly_shift(a,n):
    for _ in range(n): a=poly_add(a,[0]+a)
    return a

def ring_step(bits,table):
    return [table[(bits[(i-1)%len(bits)]<<2)|(bits[i]<<1)|bits[(i+1)%len(bits)]] for i in range(len(bits))]

def seal_payload(answer,value):
    import zlib
    raw=zlib.compress(json.dumps(value,sort_keys=True,separators=(',',':')).encode())
    key=hashlib.sha256(answer.encode()).digest();pad=b''.join(hashlib.sha256(key+struct.pack('>I',i)).digest() for i in range((len(raw)+31)//32))
    encrypted=bytes(a^b for a,b in zip(raw,pad))
    return {'ciphertext':encrypted.hex(),'tag':hmac.new(key,encrypted,hashlib.sha256).hexdigest()}

def unseal_payload(answer,box):
    import zlib
    key=hashlib.sha256(answer.encode()).digest();encrypted=bytes.fromhex(box['ciphertext'])
    if not hmac.compare_digest(hmac.new(key,encrypted,hashlib.sha256).hexdigest(),box['tag']):raise ValueError('Incorrect stage witness')
    pad=b''.join(hashlib.sha256(key+struct.pack('>I',i)).digest() for i in range((len(encrypted)+31)//32))
    return json.loads(zlib.decompress(bytes(a^b for a,b in zip(encrypted,pad))))

if __name__=='__main__':
    import sys
    if len(sys.argv)!=4:raise SystemExit('Usage: python open_stage.py witness.txt stage.enc.json output.json')
    answer=Path(sys.argv[1]).read_text(encoding='utf-8').strip()
    result=unseal_payload(answer,json.loads(Path(sys.argv[2]).read_text()))
    Path(sys.argv[3]).write_text(json.dumps(result,indent=2),encoding='utf-8')
