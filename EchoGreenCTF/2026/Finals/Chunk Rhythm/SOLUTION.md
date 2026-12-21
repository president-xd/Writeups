# Chunk Rhythm — Solution

| | |
|---|---|
| **Category** | Misc (PNG stego / file-format forensics) |
| **Points** | 250 |
| **Files** | `pcc-145-after-the-image/postcard.png`, `pcc-145-after-the-image/field-notes.txt` |

## Flag

```
PCC{D820340FEC2AE82C3A13BE5C6579036060D54EE5D6E75A50E4F326AB0934E2EF}
```

---

## Vulnerability / Concept

A PNG file is a signature followed by a list of **chunks**. Each chunk is laid out as:

```
[length : 4 bytes BE][type : 4 bytes ASCII][data : length bytes][CRC32 : 4 bytes]
```

The compressed pixel data (a single zlib stream) can be split across **any number of `IDAT` chunks of any size**.
A decoder simply concatenates all IDAT data before inflating it.
So the *chunk boundaries* carry no meaning for the image. You can split the stream into 1-byte and 2-byte pieces and the picture looks exactly the same.

That freedom is a covert channel. The exporter hides a bit string in the **sizes** of the IDAT chunks:

- IDAT of **1 byte** → bit `0`
- IDAT of **2 bytes** → bit `1`

The hint in `field-notes.txt`:

> *Preserve original chunk boundaries; opening and re-saving the image may discard this record.
> Payload framing where applicable: 2-byte big-endian length, ASCII payload, 4-byte big-endian CRC32. Bits are most significant first. No seed is required.*

- "Chunk boundaries" tells you to look at the raw chunk layout, not the pixels.
- "Re-saving may discard" tells you that any image editor will merge the chunks. Work on the original bytes only.
- "No seed" means the bits are read in plain order, with no PRNG permutation.

---

## Step-by-step Procedure

### 1. Confirm the pixels are boring

The image is a normal 128×16 RGB postcard. LSB tools (zsteg, stegsolve) find nothing because nothing is hidden in the pixels.

### 2. List the chunks

With `pngcheck` (optional):

```bash
pngcheck -v pcc-145-after-the-image/postcard.png | head -20
```

Or with any hex viewer. You see:

| Chunk | Count | Sizes |
|---|---|---|
| `IHDR` | 1 | 13 |
| `IDAT` | **601** | 360 × **1 byte**, 240 × **2 bytes**, 1 × 5331 bytes (the last one) |
| `IEND` | 1 | 0 |

A normal encoder writes one IDAT or a few large ones (typically 8 KiB to 64 KiB each). **600 IDAT chunks of 1–2 bytes is the anomaly.**

> Note: the tiny chunks are *real* image data. The first ones contain `78 DA` (the zlib header). All 601 chunks together form the valid zlib stream (840 bytes in tiny chunks + 5331 in the last). Only the **sizes** carry the message, not the contents.

### 3. Map sizes to bits

Walk the IDAT chunks in file order. Ignore the final large chunk. Emit `0` for size 1 and `1` for size 2.
This gives **600 bits = 75 bytes** (MSB-first).

### 4. Unframe the payload

Per the field notes, the 75 bytes are laid out as:

| Offset | Size | Content |
|---|---|---|
| 0 | 2 | big-endian length → `0x0045` = **69** |
| 2 | 69 | ASCII payload → the flag |
| 71 | 4 | big-endian CRC32 of the payload → `0x8E99BB66` |

2 + 69 + 4 = 75 bytes, which uses up all 600 bits exactly.

Quick manual sanity check: the first 16 IDAT sizes are
`1 1 1 1 1 1 1 1 1 2 1 1 1 2 1 2` → `0000 0000 0100 0101` → `0x0045` = 69.

### 5. Check the CRC and read the flag

`zlib.crc32(payload) == 0x8E99BB66`, so the payload decoded correctly.

---

## Key Insight

> **The message is in the *packaging*, not the picture.** PNG lets an encoder split the zlib stream into IDAT chunks of
> arbitrary length, and decoders ignore the boundaries. Hundreds of 1–2 byte IDAT chunks are a binary channel:
> **size 1 = 0, size 2 = 1**.

---

## Payload / Commands

Save as `solve_chunks.py` and run inside `pcc-145-after-the-image/` (pure stdlib, no PIL needed):

```python
import struct, zlib

data = open("postcard.png", "rb").read()
assert data[:8] == b"\x89PNG\r\n\x1a\n"

# 1) walk the raw chunk list: [len:4][type:4][data:len][crc:4]
pos, idat_sizes = 8, []
while pos < len(data):
    length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
    if ctype == b"IDAT":
        idat_sizes.append(length)
    pos += 12 + length
print(len(idat_sizes), "IDAT chunks; sizes used:", sorted(set(idat_sizes)))

# 2) tiny chunks -> bits (1 byte = 0, 2 bytes = 1); the big final chunk is ignored
bits = "".join("0" if n == 1 else "1" for n in idat_sizes if n in (1, 2))
blob = int(bits, 2).to_bytes(len(bits) // 8, "big")           # MSB-first

# 3) unframe: 2-byte BE length | payload | 4-byte BE CRC32
n = int.from_bytes(blob[:2], "big")
payload, crc = blob[2:2 + n], int.from_bytes(blob[2 + n:6 + n], "big")
assert zlib.crc32(payload) == crc, "CRC mismatch"
print(f"len={n} crc=0x{crc:08X} OK")
print(payload.decode())
```

```bash
cd "Chunk Rhythm/pcc-145-after-the-image"
python3 solve_chunks.py
```

Output:

```
601 IDAT chunks; sizes used: [1, 2, 5331]
len=69 crc=0x8E99BB66 OK
PCC{D820340FEC2AE82C3A13BE5C6579036060D54EE5D6E75A50E4F326AB0934E2EF}
```

---

## Verification

1. **CRC32 matches:** the embedded CRC `0x8E99BB66` equals `zlib.crc32(payload)`. The script asserts this, so a wrong bit mapping (e.g. swapped 0/1 or LSB-first order) fails right away.
2. **Framing is exact:** the length field (69) plus 2 + 4 framing bytes = 75 bytes = 600 bits = the number of tiny chunks. No leftover bits.
3. **Format:** the payload matches `PCC\{[0-9A-F]{64}\}` and is 69 characters long.
4. **Image is still valid:** `zlib.decompress(b"".join(all IDAT data))` inflates to 6160 bytes = 16 rows × (1 filter byte + 128 px × 3). This confirms the tiny chunks are legitimate stream pieces and the size channel is the only hidden data.
