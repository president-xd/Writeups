# Project Mimic

| Field | Value |
|---|---|
| Category | Reverse |
| Points | 350 (Medium) |
| Files | `mimic` (Linux x86-64 ELF, static, stripped), `evidence/test_vectors.txt`, `evidence/developer_notes.txt`, `evidence/validation_records.csv` |

## Flag

```
PCC{3382E1986094D5740DE3566491B97ED76791AFC36174CC9555BC73CC9071A8EF}
```

Passing record: **`MIMICORBIT42`** (separators and case are ignored, so `mimic-orbit-42` also works).

## Vulnerability / Concept

`mimic` normalises a 12-character record and pushes it through a three-stage transform:

1. **Position permutation**: SSE shuffles split the 12 bytes into a group of 8 and a group of 4.
2. **Byte remap**: `psllw 3 / pand 0xF8 / psubb / paddb`, followed by another shuffle.
3. **Rolling XOR**: a 6-round chain over byte pairs with rotations and a running key.

The 12-byte result is compared with a hard-coded "processor profile". Every stage is a **bijection**, so the profile can be run backwards to get the unique accepted record. The vectorised remap looks scary, but it reduces to the affine map $r = 7x + c \pmod{256}$.

## Reversed Logic

### 0. Interface and normalisation

```
mimic> help      -> Usage: validate <12-character alphanumeric record>; separators are ignored.
mimic> vectors   -> (three external test vectors, see evidence/test_vectors.txt)
mimic> validate PUMP-VALVE-007
Transform output: E963B1EE0A9086961FE2E7BD
Record does not match the recovered processor profile.
```

The loop at `0x1002e60` keeps only alphanumeric characters (`isalnum` @ `0x1006500`), uppercases them (`toupper` @ `0x1006530`) and requires exactly 12 of them (`cmp rbx,0xc`).

### 1+2. SSE permutation and remap (`0x1002eb6`–`0x1002f94`)

```asm
; group 1: 8 bytes from input
movdqa xmm0,[rbp-0x90]          ; input[0..15]
punpcklbw / pshufd 0x6c / pshufhw 0xe7 / pshufd 0xd8 / pand / por / packuswb
                                 ; -> in[0],in[1],in[3],in[5],in[6],in[8],in[10],in[11]
movdqa xmm1,xmm0
psllw  xmm1,3                    ; (16-bit lanes) << 3
pand   xmm1,[0x1000210]          ; & f8 f8 f8 ...
psubb  xmm1,xmm0                 ; - x
paddb  xmm1,[0x10001f0]          ; + 2d 6e 54 3a 7b 61 47 88
pshufd/pshufhw/pshuflw ...       ; post-shuffle -> [rbp-0x40] (8 bytes)
; group 2: 4 bytes
movq   xmm0,[rbp-0x8e]           ; input[2..9]
pshuflw 0xe8 / pshufhw 0xe7 / pshufd 0xe8 / pshuflw 0xb4   ; -> in[2],in[4],in[7],in[9]
psllw 3 ; pand f8 ; psubb ; paddb [0x10001a0]              ; + af 95 bc a2
pshuflw 0x8d                     ; post-shuffle -> [rbp-0x38] (4 bytes)
```

**Simplifying the remap.** `psllw` shifts 16-bit words, so the top 3 bits of the low byte leak into the bottom 3 bits of the high byte. The `& 0xF8` mask clears exactly those 3 bits. Per byte this leaves `(x<<3) & 0xFF = 8x mod 256`, so

$$r = 8x - x + c = 7x + c \pmod{256}$$

Since $7^{-1} \equiv 183 \pmod{256}$, the remap inverts as $x = 183\,(r - c) \bmod 256$.

Permutation tables (derived from the shuffle immediates and validated against all three test vectors):

| | gather from input | remap constants `c` | post-shuffle `out[k] = remap[S[k]]` |
|---|---|---|---|
| group 1 (8 B) | `[0,1,3,5,6,8,10,11]` | `[45,110,84,58,123,97,71,136]` | `S1 = [0,3,6,2,5,1,4,7]` |
| group 2 (4 B) | `[2,4,7,9]` | `[175,149,188,162]` | `S2 = [1,3,0,2]` |

`combined = group1_shuffled (8 B) || group2_shuffled (4 B)`

### 3. Rolling XOR (`0x1002f99`–`0x100301b`)

```asm
mov r8b,0x5a ; mov dl,0x17 ; mov sil,1 ; xor edi,edi
loop:
  imul eax,esi,0xab ; shr eax,9          ; eax = sil / 3   (compiler div-by-3 trick)
  ... ecx = edi - 3*(edi/3) ; add cl,1   ; cl = (edi mod 3) + 1
  rol  r8b,cl
  lea  ecx,[rdx-0x17] ; xor cl,c[edi] ; xor cl,r8b     -> out[edi]
  add  al,2 ; rol c[edi],al                            ; al = ((edi+1) mod 3) + 1
  mov  eax,edx ; xor al,c[edi+1] ; xor al,rotated      -> out[edi+1]
  r8 = c[edi+1] ; edi += 2 ; dl += 0x2e ; sil += 2
```

Cleaned up, for pair `j = 0..5`:

```
r8 = rol8(r8, (2j mod 3) + 1)                       # r8 starts at 0x5A
out[2j]   = c[2j]   ^ r8 ^ (0x2E*j & 0xFF)
out[2j+1] = c[2j+1] ^ ((0x17 + 0x2E*j) & 0xFF) ^ rol8(c[2j], ((2j+1) mod 3) + 1)
r8 = c[2j+1]
```

### 4. Comparison and flag (`0x10030f3`–`0x10031b7`)

```asm
mov    rax,[rbp-0x34]                 ; out[0..7]
movabs rcx,0xa1e91d71718655fc ; xor rax,rcx
mov    ecx,[rbp-0x2c]                 ; out[8..11]
xor    rcx,0x2197f5e5 ; or rcx,rax ; je  win
win:
mov eax,0xb0695cdf
imul edx,eax,0x41c64e6d ; add edx,0x3039 ; shr edx,16 ; xor dl,[rcx+0x10004b0]
imul eax,eax,0xc2a29a69 ; add eax,0xd3dc167e ; shr ... ; xor sil,[rcx+0x10004b1]
... 64 bytes ... printf("Validated record: PCC{%s}\n")
```

Little-endian target profile: **`FC 55 86 71 71 1D E9 A1 E5 F5 97 21`**.

The flag decryptor is the classic `rand()` LCG ($a$=0x41C64E6D, $c$=0x3039), advanced twice per loop. `0xC2A29A69 = a²` and `0xD3DC167E = c·(a+1)` mod $2^{32}$, i.e. the two-step composite. Its seed is a constant and does **not** depend on the record.

## Mathematical Inverse

Undo the stages in reverse order:

1. **Rolling XOR**: process the pairs left to right. `r8` only depends on the already-recovered `c[2j-1]`:
   `c[2j] = out[2j] ^ r8 ^ (0x2E·j)` and then `c[2j+1] = out[2j+1] ^ (0x17+0x2E·j) ^ rol8(c[2j], ((2j+1) mod 3)+1)`.
2. **Post-shuffles**: `remap[S[k]] = combined[k]`.
3. **Remap**: `x = 183·(r − c) mod 256`.
4. **Gather**: scatter group 1 back to positions `[0,1,3,5,6,8,10,11]` and group 2 to `[2,4,7,9]`.

## Step-by-step Procedure

1. Run the binary (Linux/WSL), try `help`, `vectors`, `validate PUMP-VALVE-007`, and note the transform output format (24 hex characters = 12 bytes).
2. Read the evidence. `developer_notes.txt` says the remap is reversible and that the rolling stage comes after the position stage. `test_vectors.txt` gives three known input/output pairs for checking a reimplementation.
3. Open `mimic` in Ghidra/IDA or use `objdump -d -M intel mimic`. Find the validator by xref from the string `"Transform output: "` (VA `0x100046f`).
4. Decode the SSE block. For each shuffle, either emulate it or feed a recognisable input like `ABCDEFGHIJKL` through a debugger to read the gather order. Simplify the remap to `7x + c`.
5. Decode the rolling-XOR loop (recognise `imul 0xab; shr 9` as `/3`).
6. Write a forward model in Python and confirm it reproduces all three test vectors.
7. Extract the target profile from the two `xor` immediates (little-endian) → `FC558671711DE9A1E5F59721`.
8. Run the inverse to get `MIMICORBIT42`, then `validate MIMICORBIT42` to print the flag.
9. *(Shortcut)* The flag decryption uses a fixed seed and fixed ciphertext at file offset `0x4B0`, so you can decrypt it statically without the record.

## Payload / Commands

Compact solver (reimplements and inverts the pipeline, checks the vectors, prints record and flag):

```python
rol = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF
P1, C1, S1 = [0,1,3,5,6,8,10,11], [45,110,84,58,123,97,71,136], [0,3,6,2,5,1,4,7]
P2, C2, S2 = [2,4,7,9],           [175,149,188,162],             [1,3,0,2]

def fwd(rec):
    x = [ord(ch) for ch in rec.upper() if ch.isalnum()]
    g1 = [(7*x[p] + C1[i]) & 0xFF for i, p in enumerate(P1)]
    g2 = [(7*x[p] + C2[i]) & 0xFF for i, p in enumerate(P2)]
    c = [g1[s] for s in S1] + [g2[s] for s in S2]
    out, r8 = [0]*12, 0x5A
    for j in range(6):
        r8 = rol(r8, (2*j) % 3 + 1)
        out[2*j]   = (0x2E*j & 0xFF) ^ c[2*j] ^ r8
        out[2*j+1] = ((0x17 + 0x2E*j) & 0xFF) ^ c[2*j+1] ^ rol(c[2*j], (2*j+1) % 3 + 1)
        r8 = c[2*j+1]
    return bytes(out).hex().upper()

def inv(target_hex):
    t, c, r8 = bytes.fromhex(target_hex), [0]*12, 0x5A
    for j in range(6):
        r8 = rol(r8, (2*j) % 3 + 1)
        c[2*j]   = t[2*j] ^ (0x2E*j & 0xFF) ^ r8
        c[2*j+1] = t[2*j+1] ^ ((0x17 + 0x2E*j) & 0xFF) ^ rol(c[2*j], (2*j+1) % 3 + 1)
        r8 = c[2*j+1]
    g1, g2 = [0]*8, [0]*4
    for k, s in enumerate(S1): g1[s] = c[k]
    for k, s in enumerate(S2): g2[s] = c[8 + k]
    x = [0]*12
    for i, p in enumerate(P1): x[p] = 183 * (g1[i] - C1[i]) & 0xFF     # 183 = 7^-1 mod 256
    for i, p in enumerate(P2): x[p] = 183 * (g2[i] - C2[i]) & 0xFF
    return bytes(x).decode()

for r, e in [("PUMP-VALVE-007", "E963B1EE0A9086961FE2E7BD"),
             ("ROTOR-ALPHA-02", "DFBBB117F02E2A795C01B8CE"),
             ("BETA-SECTOR-19", "4FE55863BA7678F7DA9A9E2A")]:
    assert fwd(r) == e
rec = inv("FC558671711DE9A1E5F59721")
assert fwd(rec) == "FC558671711DE9A1E5F59721"
print("record:", rec)                                      # MIMICORBIT42

# static flag decryption (seed-only, record-independent)
ct = open("mimic", "rb").read()[0x4B0:0x4F0]
s, out = 0xB0695CDF, []
for b in ct:
    s = (s * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
    out.append(((s >> 16) & 0xFF) ^ b)
print(f"PCC{{{bytes(out).decode()}}}")
```

The repo's `solve.py` does the same with a brute-force remap inverse and literal register names: `python solve.py`.

## Verification

```bash
chmod +x mimic
printf 'validate MIMICORBIT42\nquit\n' | ./mimic
# mimic> Transform output: FC558671711DE9A1E5F59721
# Validated record: PCC{3382E1986094D5740DE3566491B97ED76791AFC36174CC9555BC73CC9071A8EF}
printf 'validate mimic-orbit-42\nquit\n' | ./mimic      # same result (separator/case-insensitive)
```

Confirmed by running the binary under WSL. The forward model reproduces all three archived test vectors, and the static LCG decryption gives the same flag the binary prints.

## Key Insight

The SSE code hides a simple affine map: `psllw 3` + `pand 0xF8` is just `×8` per byte, so `(x<<3 & 0xF8) − x + c = 7x + c`, which is invertible because 7 is odd. The rolling XOR is a chain in which each pair depends only on earlier bytes, so it unwinds left to right. Every stage is a bijection and the test vectors validate the model. The flag itself is also protected only by a fixed-seed LCG, which makes the record a formality for anyone who reads the success branch.
