# Project Silent Packet solver (pip install scapy)
import struct, zlib, base64, hashlib, datetime, re
from scapy.all import rdpcap, DNS, TCP, IP
E='files/PROJECT_SILENT_PACKET_PARTICIPANT_MAIN/evidence/'
pk=rdpcap(E+'silent_packet_capture.pcapng')
DOM='static.mirrorcdn-global.test.'; C2='203.0.113.13'
first_q=None; key=None
for p in pk:
    if p.haslayer(DNS):
        q=p[DNS].qd.qname.decode()
        if q==DOM and not p[DNS].qr and first_q is None: first_q=p; mac=p.src; ip=p[IP].src
        if q=='cfg.'+DOM and p[DNS].qr:
            for s in p[DNS].an[0].rdata:
                if s.startswith(b'k='): key=base64.b32decode(s[2:])
# transfer connection on 8443
syn=[p for p in pk if p.haslayer(TCP) and p[TCP].dport==8443 and p[IP].dst==C2 and p[TCP].flags=='S'][0]
isn=syn[TCP].seq+1; sport=syn[TCP].sport
segs={}
for p in pk:
    if p.haslayer(TCP) and p[TCP].sport==sport and p[IP].dst==C2 and len(p[TCP].payload):
        segs[p[TCP].seq-isn]=bytes(p[TCP].payload)
buf=bytearray()
for s in sorted(segs):
    assert s==len(buf); buf+=segs[s]
hello,rest=buf.split(b'\n',1); sid=re.search(rb'sid=([0-9a-f]{12})',hello).group(1).decode()
i=len(hello)+1; fr=[]
while i<len(buf):
    assert buf[i:i+2]==b'SK'
    ver,typ,seq,ln,crc=struct.unpack('>BBHHI',buf[i+2:i+12]); d=buf[i+12:i+12+ln]
    pt=bytes(c^key[j%4] for j,c in enumerate(d)) if typ!=2 else d
    if typ!=2: assert zlib.crc32(pt)==crc
    fr.append((typ,seq,pt)); i+=12+ln
data=[f for f in fr if f[0]==1]
pdf=b''.join(f[2] for f in sorted(data,key=lambda f:f[1]))
open('recovered.pdf','wb').write(pdf)
sha=hashlib.sha256(pdf).hexdigest()
print('trailer:',[f[2] for f in fr if f[0]==4][0])
docid=re.search(rb'Document ID: (RSCH-\d{4}-[A-Z]{2})',zlib.decompress(re.search(rb'/Title.*?stream\r?\n(.*?)endstream',pdf,re.S).group(1))).group(1).decode()
inv={l.split(',')[3]:l.split(',')[1] for l in open(E+'host_inventory.csv').read().splitlines()[1:]}
host=inv[mac]; mac6=mac.replace(':','')[-6:]
t=lambda p: datetime.datetime.fromtimestamp(int(p.time),datetime.UTC).strftime('%H%M%S')
print(f'TAS{{{host}_{mac6}}}')
print(f'TAS{{{DOM[:-1]}_{C2}}}')
print(f'TAS{{{sid}_{len(data)}_{len(buf)}}}')
print(f'TAS{{{docid}_{sha[:12]}}}')
print(f"TAS{{{host}_{C2}_{t(first_q)}_{t(syn)}_{'-'.join('%02d'%f[1] for f in data[:4])}}}")
