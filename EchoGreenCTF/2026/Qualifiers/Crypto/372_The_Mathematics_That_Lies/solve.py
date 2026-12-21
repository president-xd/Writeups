import json, re
from math import isqrt
from sympy import nextprime
d='files/'
n=int(json.load(open(d+'pubkey.json'))['n'],16); e=65537
B=int(re.search(r'PrimeBasis value="(0x[0-9a-f]+)"',open(d+'system_params.xml').read()).group(1),16)
h=json.load(open(d+'session_data.json'))['handshake']
S=int(h['session_token'],16); P=int(h['auth_tag'],16)
D=S*S-4*P; r=isqrt(D); assert r*r==D
s1,s2=(S+r)//2,(S-r)//2
p=nextprime(B*s1*s1+s1+1); q=nextprime(B*s2*s2+s2+1)
assert p*q==n
c=int.from_bytes(open(d+'encrypted_message.bin','rb').read(),'big')
m=pow(c,pow(e,-1,(p-1)*(q-1)),n)
print(m.to_bytes((m.bit_length()+7)//8,'big'))
