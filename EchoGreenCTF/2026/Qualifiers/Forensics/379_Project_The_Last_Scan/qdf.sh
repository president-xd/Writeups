cd /mnt/d/buraq-ctf/Forensics/379_Project_The_Last_Scan
which qpdf >/dev/null || echo kali | sudo -S apt-get install -y qpdf >/dev/null 2>&1
mkdir -p qdf
for f in notice_original notice_scanned notice_final; do qpdf --qdf --object-streams=disable files/$f.pdf qdf/$f.qdf.pdf; done
for f in notice_scanned notice_final; do echo "===== $f"; python3 - "$f" <<'P'
import sys,re
d=open(f'qdf/{sys.argv[1]}.qdf.pdf','rb').read()
for m in re.finditer(rb'stream\n(.*?)endstream',d,re.S):
    s=m.group(1)
    if b' Tf' in s or b' re' in s or b' cm' in s:
        print(s.decode('latin1')[:3000]); print('-----')
P
done
