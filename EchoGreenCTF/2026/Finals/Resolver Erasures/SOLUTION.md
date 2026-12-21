# Resolver Erasures — Solution

| | |
|---|---|
| **Category** | Forensics (DNS exfiltration + Shamir/Reed–Solomon secret sharing over GF(256)) |
| **Points** | 1000 |
| **Files** | `resolver-erasures/`: `resolver.pcap`, `audit.json`, `EVIDENCE_FORMAT.txt`, `capsule.json`, `open_capsule.py` |
| **Tools** | `tshark` / Wireshark, Python 3 (stdlib only) |

## Flag

```
TAS{16941BFCE8012A1A45B9C169C76AAFD996DF307C61D5B197C9D27949BF90EDEE}
```

This is the literal output of `open_capsule.py`. The README states the format `PCC{64 uppercase hex}`. If the scoreboard rejects the `TAS{}` prefix, submit the same 64 hex digits as `PCC{16941BFCE8012A1A45B9C169C76AAFD996DF307C61D5B197C9D27949BF90EDEE}`.

Recovered capsule key: `7c139ef45a3680a250695fc00d0f096123de45ae2fea1d4f19207b70abc1990e`

---

## Vulnerability / Concept

A telemetry client leaks a 32-byte key over **DNS TXT** lookups. The key is protected with **threshold secret sharing** (Shamir style) over the finite field **GF(2⁸)**:

- For every byte position `i` (0…31) there is a degree-3 polynomial
  `fᵢ(x) = a₀ + a₁·x + a₂·x² + a₃·x³` over GF(256), with reduction polynomial **0x11D** (`x⁸+x⁴+x³+x²+1`).
  The coefficients `a₀…a₃` are byte `i` of four 32-byte source blocks. **`a₀` (block 0) is the capsule key.**
- Share `x` is the 32-byte vector `y = (f₀(x), f₁(x), …, f₃₁(x))`.
- A degree-3 polynomial is fixed by **any 4 points**. So any 4 valid shares rebuild the key via Lagrange interpolation at `x = 0`. The rest are redundancy against erasures (dropped DNS replies).

There are two obstacles:
1. **Erasures:** some queries got no response, so those shares are simply missing.
2. **Tampering:** one response has a corrupted `y`. A single bad share silently poisons interpolation, so it has to be detected (via its `crc32`) and dropped.

GF(256) arithmetic reminder: **addition and subtraction are both XOR**. Multiplication is carry-less multiply mod 0x11D. The inverse is `a²⁵⁴`.

---

## Step-by-step Procedure

### 1. Read the briefing

```bash
cd "Resolver Erasures/resolver-erasures"
cat EVIDENCE_FORMAT.txt audit.json
```

- Accepted session label: **`7ebb3accddf0`** (from `audit.json`).
- Query name format: `<session>.<x>.telemetry.example`, where `<x>` = the share's nonzero GF(256) coordinate in hex.
- TXT answer: compact JSON `{"x":…, "y":"<64 hex>", "crc32":…}` where `crc32` is over the **decoded** 32 bytes of `y`.
- Degree-3 polynomial, field poly 0x11D, first block = key, ≥ 4 valid shares survive, and a bad CRC means tampered.

### 2. Triage the capture

```bash
tshark -r resolver.pcap -q -z io,phs            # 192 frames, all DNS over UDP

# 12 interleaved sessions, 16 packets each
tshark -r resolver.pcap -T fields -e dns.qry.name | cut -d. -f1 | sort | uniq -c
```

### 3. List the accepted session's queries vs. responses

```bash
# queries (9)
tshark -r resolver.pcap -Y 'dns.flags.response == 0 && dns.qry.name contains "7ebb3accddf0"' \
       -T fields -e frame.number -e dns.id -e dns.qry.name

# responses (7) with the TXT payload
tshark -r resolver.pcap -Y 'dns.flags.response == 1 && dns.qry.name contains "7ebb3accddf0"' \
       -T fields -e frame.number -e dns.id -e dns.qry.name -e dns.txt
```

Wireshark GUI: display filter `dns.qry.name contains "7ebb3accddf0" && dns.flags.response == 1`, then expand *Answers → TXT*.

| x | query frame | response frame | status |
|---|---|---|---|
| 0x18 | 18 | 186 | ✅ |
| 0xc2 | 37 | 142 | ✅ |
| 0x80 | 42 | — | ❌ **erased** (no reply) |
| 0xd6 | 52 | 94 | ⚠️ **CRC mismatch → tampered** |
| 0xfa | 79 | — | ❌ **erased** (no reply) |
| 0x61 | 98 | 114 | ✅ |
| 0xc7 | 116 | 137 | ✅ |
| 0xdb | 125 | 60 | ✅ |
| 0xdf | 173 | 148 | ✅ |

Example TXT payload (frame 60):
```json
{"x":219,"y":"162001aa006ba2ae111c305e58a7fa3392d1a0bdf9a6cc45dea3ec1e8a33a8b5","crc32":3052081925}
```

### 4. Validate each share

For each response, compute `zlib.crc32(bytes.fromhex(y))` and compare it to `crc32`. Also check that the `x` in the JSON matches the hex label in the query name.
**x = 0xd6 fails** the CRC check, so drop it. That leaves **6 valid shares**: `0x18, 0x61, 0xc2, 0xc7, 0xdb, 0xdf` (4 needed).

### 5. Lagrange-interpolate f(0) for each byte position

For a chosen set of 4 shares `{(xⱼ, yⱼ)}` and each byte index `i`:

```
keyᵢ = fᵢ(0) = Σⱼ  yⱼ[i] · Πₘ≠ⱼ  xₘ / (xⱼ ⊕ xₘ)        (all ops in GF(2^8), poly 0x11D)
```

(`0 − xₘ = xₘ` and `xⱼ − xₘ = xⱼ ⊕ xₘ` because subtraction is XOR.)

### 6. Cross-check with every subset

Run step 5 for all C(6,4) = **15** subsets of the valid shares. All 15 give the **same** key:
`7c139ef45a3680a250695fc00d0f096123de45ae2fea1d4f19207b70abc1990e`.

(If you forget to drop 0xd6, the 35 subsets of all 7 shares give **21 different** "keys": the 15 clean subsets agree, and each of the 20 subsets containing 0xd6 gives its own wrong key.)

### 7. Open the capsule

```bash
python3 open_capsule.py 7c139ef45a3680a250695fc00d0f096123de45ae2fea1d4f19207b70abc1990e
```

---

## Key Insight

> **The DNS answers are Shamir shares of the key.** Any 4 valid points on a degree-3 GF(256) polynomial
> (field 0x11D) recover `f(0)` = the key. Two erasures do not matter because the scheme has redundancy. The real trap is the one
> **tampered** share: filter it out with its CRC32 *before* interpolating, and confirm by checking that every 4-subset agrees.

Common pitfalls:
- Using the AES polynomial 0x11B instead of **0x11D** gives a wrong key.
- Using integer arithmetic instead of GF(256). In GF(256), subtraction is XOR and division is multiplication by `a²⁵⁴`.
- Interpolating at `x = 0` with a tampered share included, which gives a key that `open_capsule.py` rejects.
- Mixing in shares from other sessions. Filter strictly on the `7ebb3accddf0` label.

---

## Payload / Commands

Save as `solve_resolver.py` in `resolver-erasures/`. It calls `tshark` itself (set `TSHARK` if tshark is not on `PATH`, e.g. `C:/Program Files/Wireshark/tshark.exe`).

```python
import json, os, subprocess, zlib
from itertools import combinations

TSHARK = os.environ.get("TSHARK", "tshark")
SESSION = json.load(open("audit.json"))["session"]

# ---------- GF(2^8) arithmetic, reduction polynomial 0x11D (x^8+x^4+x^3+x^2+1) ----------
def gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return r

def gf_inv(a):                          # a^254 == a^-1 in GF(256)
    r, e = 1, 254
    while e:
        if e & 1:
            r = gf_mul(r, a)
        a, e = gf_mul(a, a), e >> 1
    return r

def lagrange_at_zero(pts):              # pts = [(x, y), ...]; addition/subtraction are XOR
    acc = 0
    for i, (xi, yi) in enumerate(pts):
        num = den = 1
        for j, (xj, _) in enumerate(pts):
            if i != j:
                num = gf_mul(num, xj)           # (0 - xj)  = xj
                den = gf_mul(den, xi ^ xj)      # (xi - xj) = xi ^ xj
        acc ^= gf_mul(yi, gf_mul(num, gf_inv(den)))
    return acc

# ---------- 1) pull the session's TXT answers out of the capture ----------
out = subprocess.run([TSHARK, "-r", "resolver.pcap",
                      "-Y", f'dns.flags.response == 1 && dns.qry.name contains "{SESSION}"',
                      "-T", "fields", "-e", "dns.qry.name", "-e", "dns.txt"],
                     capture_output=True, text=True, check=True).stdout

# ---------- 2) validate each share with its CRC32 ----------
valid = {}
for line in out.splitlines():
    qname, txt = line.split("\t")
    share = json.loads(txt)
    y = bytes.fromhex(share["y"])
    ok = zlib.crc32(y) == share["crc32"] and int(qname.split(".")[1], 16) == share["x"]
    print(f"{qname:40s} x=0x{share['x']:02x}  {'valid' if ok else 'TAMPERED -> drop'}")
    if ok:
        valid[share["x"]] = y

# ---------- 3) interpolate f(0) byte-by-byte; every 4-subset must agree ----------
def recover(xs):
    return bytes(lagrange_at_zero([(x, valid[x][i]) for x in xs]) for i in range(32))

keys = {recover(c) for c in combinations(sorted(valid), 4)}
assert len(keys) == 1, "shares disagree"
print("KEY", keys.pop().hex())
```

```bash
cd "Resolver Erasures/resolver-erasures"
python3 solve_resolver.py
```

Output:

```
7ebb3accddf0.db.telemetry.example        x=0xdb  valid
7ebb3accddf0.d6.telemetry.example        x=0xd6  TAMPERED -> drop
7ebb3accddf0.61.telemetry.example        x=0x61  valid
7ebb3accddf0.c7.telemetry.example        x=0xc7  valid
7ebb3accddf0.c2.telemetry.example        x=0xc2  valid
7ebb3accddf0.df.telemetry.example        x=0xdf  valid
7ebb3accddf0.18.telemetry.example        x=0x18  valid
KEY 7c139ef45a3680a250695fc00d0f096123de45ae2fea1d4f19207b70abc1990e
```

```bash
python3 open_capsule.py 7c139ef45a3680a250695fc00d0f096123de45ae2fea1d4f19207b70abc1990e
# TAS{16941BFCE8012A1A45B9C169C76AAFD996DF307C61D5B197C9D27949BF90EDEE}
```

(No tshark? Use scapy: `from scapy.all import rdpcap, DNS`, and for each packet with `pkt[DNS].qr == 1` read `pkt[DNS].an.rdata`, which is a list of TXT strings.)

---

## Verification

1. **HMAC gate:** `open_capsule.py` refuses any key whose `HMAC-SHA256(key, ciphertext)` does not equal `tag` (`Key rejected`). Getting plaintext proves the key is correct. For example, the key you get from a subset containing the tampered 0xd6 share (`b4139ef4…`) is rejected.
2. **Redundancy check (asserted):** all 15 four-share subsets of the 6 valid shares interpolate to the identical key. A wrong field polynomial or a tampered share would make them disagree.
3. **Evidence check:** 9 queries, 7 responses, 2 erasures (0x80, 0xfa), and 1 CRC failure (0xd6), which matches the challenge description ("dropped responses", "tampered evidence", "at least four valid").
4. **Format:** 64 uppercase hex digits inside the braces.
