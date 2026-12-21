# Hash Tollbooths

| Field | Value |
|---|---|
| Category | Reverse |
| Points | 250 |
| Files | `hash-tollbooths/verifier` (Linux x86-64 ELF, PIE, not stripped), `hash-tollbooths/USAGE.txt` |

## Flag

```
TAS{5D4B177FC5D6F4943AC9C8AFC0725243EFCB94A22E08066FB9E50BB46010AF34}
```

## Vulnerability / Concept

The verifier "hashes" every ticket position **independently** with one FNV-1-style round:

$$h_i = \big((c_i \oplus i \oplus \mathtt{0x811C9DC5}) \cdot \mathtt{0x01000193}\big) \bmod 2^{32}$$

and compares $h_i$ with a stored table `t[i]`. A hash is only one-way when it compresses or chains. Here each 32-bit output depends on a single byte through an XOR and a multiplication by an **odd** constant, and both operations are bijections on 32-bit words. So each table entry can be inverted exactly, or brute-forced over 256 candidates.

## Reversed Logic

`objdump -d -M intel verifier` on `main` (0x11d1):

```asm
11eb: cmp  DWORD PTR [rbp-0x14],0x2         ; argc must be 2
120e: call strlen
1213: cmp  rax,0x45                         ; strlen(ticket) == 69
122f: mov  DWORD PTR [rbp-0x4],0x0          ; i = 0
1242: movzx eax,BYTE PTR [rax]              ; c = ticket[i]
1248: xor  eax,DWORD PTR [rbp-0x4]          ; c ^ i
124b: xor  eax,0x811c9dc5                   ; ^ FNV offset basis
1250: imul edx,eax,0x1000193                ; * FNV prime (mod 2^32)
1261: lea  rax,[rip+0x2db8]   # 4020 <t>
1268: mov  eax,DWORD PTR [rcx+rax*1]        ; t[i]
126b: cmp  edx,eax
126f: mov  DWORD PTR [rbp-0x8],0x0          ; ok = 0 on mismatch (no early exit)
127a: cmp  DWORD PTR [rbp-0x4],0x44         ; loop i <= 68
1286: lea  rax,[rip+0xd80]   # 200d "accepted"
128f: lea  rax,[rip+0xd6e]   # 2004 "rejected"
```

Equivalent C:

```c
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *s = argv[1];
    if (strlen(s) != 69) { puts("rejected"); return 1; }
    int ok = 1;
    for (unsigned i = 0; i <= 68; i++)
        if ((uint32_t)(((uint8_t)s[i] ^ i ^ 0x811c9dc5) * 0x01000193) != t[i]) ok = 0;
    puts(ok ? "accepted" : "rejected");
    return !ok;
}
```

`t` is a global `uint32_t[69]` at VA `0x4020`. The `.data` section has VA `0x4000` and file offset `0x3000`, so the table sits at **file offset `0x3020`** (69 little-endian dwords).

## Mathematical Inverse

- `0x01000193` is odd, so it is invertible mod $2^{32}$: `pow(0x01000193, -1, 2**32) = 0x359C449B`.
- XOR is self-inverse.

$$c_i = \big((t_i \cdot \mathtt{0x359C449B}) \bmod 2^{32}\big) \oplus i \oplus \mathtt{0x811C9DC5}$$

The result must lie in 0..255, so the top 24 bits come out zero. This holds for all 69 entries and confirms both the model and the uniqueness of the answer.

Worked examples:

| i | t[i] | t·inv | ⊕ i | ⊕ 0x811C9DC5 | char |
|---|---|---|---|---|---|
| 0 | 0xD10C0B43 | 0x811C9D91 | 0x811C9D91 | 0x54 | `T` |
| 1 | 0xC50BF85F | 0x811C9D85 | 0x811C9D84 | 0x41 | `A` |
| 2 | 0xD40C0FFC | 0x811C9D94 | 0x811C9D96 | 0x53 | `S` |

## Step-by-step Procedure

1. Identify the file: `file verifier`. It is an ELF 64-bit PIE with symbols (`main` and `t` are named).
2. List the strings: `strings -t x verifier | grep -E 'accepted|rejected'` finds them at 0x2004 and 0x200d.
3. Disassemble `main`: `objdump -d -M intel verifier | awk '/<main>:/,/ret/'`. Ghidra or IDA produce the C above directly.
4. Note the three facts that matter: length 69, the per-index formula `(c ^ i ^ 0x811c9dc5) * 0x01000193`, and the comparison table `t`.
5. Find `t` in the file: `objdump -h verifier | grep .data` shows VMA 0x4000 at file offset 0x3000, so `t` @ 0x4020 → file 0x3020.
6. Read 69 little-endian `uint32` values from that offset.
7. Invert each entry with the modular inverse of the FNV prime, XOR away `i` and the basis, and take the byte.
8. Concatenate the bytes into the ticket (the flag).

## Payload / Commands

`solve.py` (run inside `hash-tollbooths/`, next to `verifier`):

```python
import struct
data = open('verifier', 'rb').read()
t = struct.unpack('<69I', data[0x3020:0x3020 + 69 * 4])
MUL, BASIS, MOD = 0x01000193, 0x811C9DC5, 2**32
INV = pow(MUL, -1, MOD)                         # 0x359C449B
out = []
for i, h in enumerate(t):
    c = (h * INV % MOD) ^ i ^ BASIS
    assert c < 256 and ((c ^ i ^ BASIS) * MUL) % MOD == h
    out.append(c)
print(bytes(out).decode())
```

Brute-force alternative (no algebra required, 69 × 256 tries):

```python
ticket = bytes(next(c for c in range(256) if ((c ^ i ^ 0x811C9DC5) * 0x01000193) & 0xFFFFFFFF == h)
               for i, h in enumerate(t))
```

## Verification

On Linux or WSL (quote the argument so the shell does not expand `{}`):

```bash
cd hash-tollbooths
chmod +x verifier
./verifier 'TAS{5D4B177FC5D6F4943AC9C8AFC0725243EFCB94A22E08066FB9E50BB46010AF34}'; echo rc=$?
# accepted
# rc=0
./verifier 'TAS{0000000000000000000000000000000000000000000000000000000000000000}'; echo rc=$?
# rejected
# rc=1
```

Both results were confirmed by running the binary. The solver's `assert` also re-hashes every recovered byte and checks it against `t[i]`.

## Key Insight

`0x811C9DC5` and `0x01000193` are the FNV-1 32-bit constants, but real FNV feeds the *previous hash* into each round. Here each position starts from the offset basis on its own, so the "hash" becomes a bijective map on one byte (XOR, then multiply by an odd number mod $2^{32}$). One modular inverse undoes it, and a 256-way brute force per position also works.
