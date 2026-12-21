"""Project The Last Scan (379) - evidence extraction + attribution.
Requires: pymupdf, opencv-python-headless, pillow. Run from challenge dir (expects files/ extracted).
"""
import csv, os
import cv2, numpy as np, pymupdf
from PIL import Image

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")
det = cv2.QRCodeDetector()

def qr(img):
    a = cv2.resize(np.array(img.convert("RGB")), None, fx=2, fy=2, interpolation=cv2.INTER_NEAREST)
    return det.detectAndDecode(a)[0]

# 1. QR archive
for f in sorted(os.listdir(os.path.join(D, "qr_archive"))):
    print("QR", f, qr(Image.open(os.path.join(D, "qr_archive", f))))

# 2. Notice PDFs: metadata, QR embedded on page, attachments
emb = {}
for f in ("notice_original.pdf", "notice_scanned.pdf", "notice_final.pdf"):
    d = pymupdf.open(os.path.join(D, f))
    m = d.metadata
    img = d.extract_image(d.get_page_images(0)[0][0])
    print(f, m["author"], m["creationDate"], m["modDate"], "QR=", qr(Image.open(__import__("io").BytesIO(img["image"]))))
    for n in d.embfile_names():
        emb[n] = d.embfile_get(n).decode().replace("\\n", "\n")
        print("  attachment", n, emb[n].splitlines())

note = dict(l.split(": ", 1) for l in emb["routing_note.txt"].splitlines()[1:])
transfer, token = note["Transfer"], note["Approval token fragment"]

# 3. Scan history: who followed the modified QR after notice_final ModDate (09:13Z)?
rows = list(csv.DictReader(open(os.path.join(D, "scan_history.csv"))))
mod = [r for r in rows if r["qr_reference"] == "QR-MOD"]
users = {r["user_id"] for r in mod}
assert len(users) == 1
user = users.pop()
for r in mod:
    print("SCAN", r)

# email ties TR- handoff to the queue; A. Mercer == amercer
assert transfer in open(os.path.join(D, "email_extract.txt")).read()
print(f"TAS{{ATTRIBUTION_{user}_{transfer}_{token}}}")
