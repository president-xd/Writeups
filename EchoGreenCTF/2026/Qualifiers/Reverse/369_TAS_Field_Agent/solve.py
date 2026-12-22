# AES-256-CBC, key = SHA256("TAS-LAB::north-amber-17::field-agent"), record = IV(16) || CT, PKCS7
import zipfile, hashlib
from Crypto.Cipher import AES
k = hashlib.sha256(b'TAS-LAB::north-amber-17::field-agent').digest()
z = zipfile.ZipFile('files/dist/field-agent_session_debug.zip')
for i in z.infolist():
    d = z.read(i)
    pt = AES.new(k, AES.MODE_CBC, d[:16]).decrypt(d[16:])
    print(i.filename, pt[:-pt[-1]].decode())
