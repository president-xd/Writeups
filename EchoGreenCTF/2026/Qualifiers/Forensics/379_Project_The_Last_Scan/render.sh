cd /mnt/d/buraq-ctf/Forensics/379_Project_The_Last_Scan
mkdir -p render
for f in notice_original notice_scanned notice_final; do pdftoppm -r 150 -png files/$f.pdf render/$f; pdfimages -list files/$f.pdf; pdfimages -png files/$f.pdf render/img_$f; done
ls -la render
