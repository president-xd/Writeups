cd /mnt/d/buraq-ctf/Forensics/379_Project_The_Last_Scan/files/qr_archive
for f in *.png; do echo "== $f"; zbarimg -q --raw "$f"; done
