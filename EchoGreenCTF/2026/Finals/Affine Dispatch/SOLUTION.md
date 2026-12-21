# Affine Dispatch

| Field | Value |
|---|---|
| Category | Reverse |
| Points | 100 |
| Files | `affine-dispatch/machine.pyc` (CPython 3.12), `affine-dispatch/target.json`, `affine-dispatch/USAGE.txt` |

## Flag

```
TAS{DFD039532DF1461C40BA9DF9402FC146D6A43AAF553F916120D2B61A0CE0AB7F}
```

## Vulnerability / Concept

The checker encrypts your ticket one byte at a time with an **affine cipher mod 256**:

$$y_i = (a \cdot x_i + k_i) \bmod 256,\qquad a = 93$$

Then it compares the result to `target.json`. The multiplier `93` is odd, so it has an inverse mod 256 and every byte can be undone exactly. The "encryption" is a bijection with all of its constants embedded in the `.pyc`, so recovering the accepted ticket is straightforward algebra.

## Reversed Logic

The bytecode reconstructs to this source (all constants appear verbatim in the code object's `co_consts`):

```python
import sys, json
from pathlib import Path

CONFIG = {
    'a': 93,
    'k': [90, 228, 44, 29, 144, 203, 216, 121, 224, 16, 24, 82, 130, 235, 56, 119, 119, 203,
          125, 57, 148, 92, 127, 202, 137, 222, 220, 227, 1, 80, 242, 99, 120, 72, 140, 10,
          164, 249, 240, 149, 80, 161, 69, 64, 25, 3, 243, 56, 134, 190, 63, 245, 255, 49,
          51, 107, 206, 233, 42, 167, 215, 22, 41, 193, 246, 236, 9, 44, 24],
    'p': [26, 2, 47, 11, ...],          # 69-entry permutation  -> NEVER USED (decoy)
    'q': [1, 12, 0, 5, 6, 9, ...],      # 16-entry S-box       -> NEVER USED (decoy)
    's': 1806133315,                    # seed                 -> NEVER USED (decoy)
}

def forward(b, c):
    return [(x * c['a'] + c['k'][i]) & 255 for i, x in enumerate(b)]

if __name__ == '__main__':
    t = json.loads(Path(__file__).with_name('target.json').read_text())
    b = (sys.argv[1] if len(sys.argv) > 1 else input('ticket: ')).encode()
    print('accepted' if len(b) == 69 and forward(b, CONFIG) == t else 'rejected')
```

Relevant bytecode from `forward`, which builds a list comprehension:

```
LOAD_FAST x ; LOAD_FAST c ; LOAD_CONST 'a' ; BINARY_SUBSCR ; BINARY_OP (*)     -> x * c['a']
LOAD_FAST c ; LOAD_CONST 'k' ; BINARY_SUBSCR ; LOAD_FAST i ; BINARY_SUBSCR
BINARY_OP (+)                                                                  -> + c['k'][i]
LOAD_CONST 255 ; BINARY_OP (&)                                                 -> & 255
LIST_APPEND
```

## Mathematical Inverse

- `gcd(93, 256) = 1` because 93 is odd, so 93 is invertible mod 256.
- Extended Euclid gives $93^{-1} \equiv 245 \pmod{256}$. Check: $93 \cdot 245 = 22785 = 89\cdot256 + 1$.
- Inverse map:

$$x_i = 245 \cdot (y_i - k_i) \bmod 256$$

Worked example:
- i=0: y=222, k=90 → (222−90)=132 → 132·245 = 32340 ≡ **84** = `'T'`
- i=1: y=129, k=228 → (129−228) ≡ 157 → 157·245 = 38465 ≡ **65** = `'A'`

## Step-by-step Procedure

1. Open `affine-dispatch/USAGE.txt`. It says: run `python machine.pyc YOUR_TICKET` under **CPython 3.12**.
2. Confirm the bytecode version from the magic number. The first 4 bytes are `cb 0d 0d 0a`, which is magic 3531, i.e. Python 3.12:
   ```bash
   head -c 16 machine.pyc | xxd
   ```
3. Get a Python 3.12 interpreter. If you don't have one, `uv run --python 3.12 --no-project python ...` downloads it.
4. Disassemble. Either tool works:
   ```bash
   # stdlib (must be 3.12): skip the 16-byte pyc header, unmarshal, dis
   python3.12 -c "import marshal,dis;dis.dis(marshal.loads(open('machine.pyc','rb').read()[16:]))"
   # or with xdis from any Python version
   pip install xdis && pydisasm machine.pyc
   ```
5. Read the module-level constants. `BUILD_CONST_KEY_MAP` with keys `('a','k','p','q','s')` builds `CONFIG`.
6. Read `forward`. Only `c['a']` and `c['k'][i]` are used, so `p`, `q` and `s` are red herrings.
7. Read `__main__`. The ticket must be exactly **69 bytes** and `forward(ticket) == target.json`.
8. Invert every byte with $x_i = 245(y_i - k_i) \bmod 256$, then decode the bytes as ASCII.

## Payload / Commands

Standalone solver (works with any Python 3.8+; run from `affine-dispatch/` so `target.json` is found):

```python
import json
t = json.load(open('target.json'))
a = 93
k = [90, 228, 44, 29, 144, 203, 216, 121, 224, 16, 24, 82, 130, 235, 56, 119, 119, 203, 125, 57,
     148, 92, 127, 202, 137, 222, 220, 227, 1, 80, 242, 99, 120, 72, 140, 10, 164, 249, 240, 149,
     80, 161, 69, 64, 25, 3, 243, 56, 134, 190, 63, 245, 255, 49, 51, 107, 206, 233, 42, 167,
     215, 22, 41, 193, 246, 236, 9, 44, 24]
a_inv = pow(a, -1, 256)                     # 245
print(bytes(a_inv * (y - ki) % 256 for y, ki in zip(t, k)).decode())
```

Self-contained variant that pulls `CONFIG` straight out of the `.pyc`, so you never copy constants by hand. Needs Python 3.12:

```bash
python3.12 -c "
import marshal, json
ns = {'__name__': 'lib', '__file__': 'machine.pyc'}          # not '__main__' -> no prompt
exec(marshal.loads(open('machine.pyc','rb').read()[16:]), ns)
C, t = ns['CONFIG'], json.load(open('target.json'))
flag = bytes(pow(C['a'], -1, 256) * (y - k) % 256 for y, k in zip(t, C['k']))
print(flag.decode(), ns['forward'](flag, C) == t)
"
```

The repo copy of the first solver is `solve.py`: `python solve.py`.

## Verification

```bash
cd affine-dispatch
python3.12 machine.pyc 'TAS{DFD039532DF1461C40BA9DF9402FC146D6A43AAF553F916120D2B61A0CE0AB7F}'
# -> accepted
python3.12 machine.pyc 'TAS{0000}'
# -> rejected
```

Confirmed output: `accepted` for the flag and `rejected` for a wrong ticket. The one-liner above also prints `True`, meaning `forward(flag) == target`. The flag is 69 characters: `TAS{` + 64 uppercase hex + `}`.

## Key Insight

An affine map $x \mapsto ax + b$ mod $2^8$ is a permutation of bytes whenever $a$ is odd. Every byte is transformed independently and the key is stored in the binary, so the checker leaks its own inverse: compute $a^{-1}$ with `pow(a, -1, 256)` and undo each byte. The extra `p`/`q`/`s` config entries suggest a permutation/S-box/PRNG design, but they are never used.
