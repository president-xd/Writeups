# Project Echo Trace solver. Run from challenge dir after extracting files/challenge.zip.
import struct, zlib, csv, numpy as np, matplotlib
matplotlib.use('Agg'); import matplotlib.pyplot as plt
from scipy.io import wavfile
from scipy.signal import spectrogram
E = 'files/ECHO_TRACE_participant_MAIN/EVIDENCE/'
# Stage 1: REC_B bext chunk (BWF) = untouched recorder output; REC_A is Audacity export (sha matches editlog output)
d = open(E+'AUDIO/REC_B.wav','rb').read()
i = d.find(b'bext'); b = d[i+8:i+8+struct.unpack('<I',d[i+4:i+8])[0]]
ref = b[288:320].rstrip(b'\0').decode(); date, tm = b[320:330].decode(), b[330:338].decode()
_, serial, reference = ref.split('-')
print(f'TAS{{ORIG_{serial}_{reference}}}', 'origination', date, tm)
# Stage 2: spectrogram text in REC_B tail (30-39 s): "KEY GOLDCREST / REF 19AFF8"
sr, x = wavfile.read(E+'AUDIO/REC_B.wav')
f, t, S = spectrogram(x[30*sr:].astype(float), fs=sr, nperseg=512, noverlap=448)
m = (f>2800)&(f<10800); plt.figure(figsize=(30,12))
plt.pcolormesh(t+30, f[m], 10*np.log10(S[m]+1e-9), cmap='gray_r', shading='auto'); plt.savefig('spec_B_text.png', dpi=50)
print('TAS{SPEC_GOLDCREST_19AFF8}  (read from spec_B_text.png)')
# Stage 3: IMG_3863 DateTimeOriginal 09:42:27 +05:00 = 04:42:27 UTC; recording starts 04:42:01 -> T26 (click at 26.09 s)
a = np.abs(x.astype(float)); print('click at', (np.argmax(a[25*sr:27*sr])+25*sr)/sr, 's')
print('TAS{SHUTTER_T26_7C90}  (BodySerialNumber PXEFAF7C90)')
# Stage 4: PNG trailer after IEND: 'ETRC1' + 0x00 + len(4 BE) + crc(4) + zlib data XOR 'GOLDCREST'
p = open(E+'IMAGES/export_preview.png','rb').read(); tr = p[p.find(b'IEND')+8:]
n = struct.unpack('>I', tr[6:10])[0]; key = b'GOLDCREST'
log = zlib.decompress(bytes(c ^ key[j%9] for j, c in enumerate(tr[14:14+n]))).decode()
import json; L = json.loads(log); print(json.dumps({kk:v for kk,v in L.items() if kk!='assembly'}, indent=1))
print(f"TAS{{PAYLOAD_{L['session_token']}}}")
# Stage 5: svc-media session on WS-6602 08:08:15-08:39:11; only badge holder inside FA-02 then: E3583 (IN 07:58:09, OUT 08:51:17)
ex = L['export_utc'][11:16].replace(':','')
print(f"TAS{{ATTRIB_E3583_{L['workstation_asset']}_{ex}}}")
