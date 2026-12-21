#!/usr/bin/env python3
"""Project Pixel Veil (377) - extracts every concealed artefact and prints stage flag candidates."""
import io, struct, wave, zipfile, hashlib, csv
from pathlib import Path
from PIL import Image
import numpy as np

P = Path(__file__).parent / "files" / "participant"

# integrity check
for row in csv.DictReader(open(P / "file_inventory.csv")):
    h = hashlib.sha256((P / row["file"]).read_bytes()).hexdigest()
    assert h == row["sha256"], row["file"]

# 1. JPEG EXIF: Artist + DateTimeOriginal correlate with ledger copy at 12:38
ex = Image.open(P / "photo_2951_01.jpg").getexif()
account, ts = ex[315], ex[36867]
print("JPEG Artist:", account, "DateTimeOriginal:", ts)

# 2. PNG pixel LSB (R,G,B order, MSB-first): 'PVL1' + u32 length + message
a = np.array(Image.open(P / "photo_2951_02.png").convert("RGB"))
lsb = np.packbits(a.reshape(-1) & 1).tobytes()
assert lsb[:4] == b"PVL1"
n = struct.unpack(">I", lsb[4:8])[0]
msg = lsb[8:8 + n].decode()
print("PNG LSB:", msg)

# 3. Appended ZIP after IEND
d = (P / "photo_2951_02.png").read_bytes()
z = zipfile.ZipFile(io.BytesIO(d[d.find(b"IEND") + 8:]))
receipt = z.read("receipt.txt").decode()
print("Receipt:\n" + receipt)

# 4. WAV sample LSB: 'PVA1' + u16 length + message
w = wave.open(str(P / "audio_note.wav"))
s = np.frombuffer(w.readframes(w.getnframes()), "<i2")
ab = np.packbits(s & 1).tobytes()
assert ab[:4] == b"PVA1"
m = struct.unpack(">H", ab[4:6])[0]
audio = ab[6:6 + m].decode()
print("Audio LSB:", audio)

kv = dict(x.split("=", 1) for x in msg.split(";")) | dict(x.split("=", 1) for x in audio.split(";"))
case, arch, batch, route = kv["CASE"], kv["ARCHIVE_REF"], kv["BATCH"], kv["ROUTE"]
host = route.split("/")[2]
print()
print("S1", f"TAS{{photo_2951_01.jpg_{account}}}")
print("S2", f"TAS{{{case}_{arch}}}")
print("S3", f"TAS{{{arch}_{batch}}}")
print("S4", f"TAS{{{batch}_{host}}}")
print("S5", f"TAS{{{account}_{batch}_{host}}}")
