"""Public capsule reader. The argument is the recovered 32-byte key as hex."""
from pathlib import Path
import hashlib,hmac,json,struct,sys
if len(sys.argv)!=2:raise SystemExit('Usage: python open_capsule.py RECOVERED_KEY_HEX')
key=bytes.fromhex(sys.argv[1]);box=json.loads(Path(__file__).with_name('capsule.json').read_text());enc=bytes.fromhex(box['ciphertext'])
if len(key)!=32 or not hmac.compare_digest(hmac.new(key,enc,hashlib.sha256).hexdigest(),box['tag']):raise SystemExit('Key rejected')
pad=b''.join(hashlib.sha256(b'PCC-EVIDENCE-v1'+key+struct.pack('>I',i)).digest() for i in range(3))
print(bytes(a^b for a,b in zip(enc,pad)).decode())
