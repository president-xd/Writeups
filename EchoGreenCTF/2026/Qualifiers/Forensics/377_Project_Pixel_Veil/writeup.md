# Project Pixel Veil (Forensics 377)
1. Verify sha256 of every file against file_inventory.csv (all match).
2. photo_2951_01.jpg EXIF Artist `analyst-sana-2951`, DateTimeOriginal 12:38 -> matches ledger copy event at 12:38Z.
3. photo_2951_02.png pixel LSBs (RGB, MSB-first): `PVL1` + u32 len -> `CASE=PV-75865;ARCHIVE_REF=ARCH-77085`.
4. ZIP appended after IEND of photo_2951_02.png -> receipt.txt: ARCH-77085 / PV-75865 / analyst-sana-2951 / batch TX-778636.
5. audio_note.wav 16-bit PCM sample LSBs: `PVA1` + u16 len -> `BATCH=TX-778636;ROUTE=sftp://vault-gw.research.example/drop-a/TX-778636`, matching ledger upload 12:46Z COMPLETE.
6. Reconstruction: analyst-sana-2951 copied the JPEG (12:38), LSB-encoded photo_2951_02.png (12:41) and uploaded it as TX-778636 to vault-gw.research.example/drop-a (12:46). u104 / photo_03 / thumbnail are decoys.
Package gives no exact flag layout; best guess: `TAS{analyst-sana-2951_TX-778636_vault-gw.research.example}` (alternatives in notes.md). `python solve.py` reproduces everything.
