cd /mnt/d/buraq-ctf/Forensics/379_Project_The_Last_Scan/files
which pdftotext >/dev/null || echo kali | sudo -S apt-get install -y poppler-utils >/dev/null 2>&1
for f in notice_original.pdf notice_scanned.pdf notice_final.pdf schedule_appendix.pdf; do echo "===== $f"; pdftotext -layout "$f" - ; done
