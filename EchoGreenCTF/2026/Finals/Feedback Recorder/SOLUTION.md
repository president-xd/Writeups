# Feedback Recorder

| Field | Value |
|---|---|
| Category | Reverse |
| Points | 250 |
| Files | `feedback-recorder/machine.pyc` (CPython 3.12), `feedback-recorder/target.json`, `feedback-recorder/USAGE.txt` |

## Flag

```
TAS{F091273536F12AB0C06C73528F64B52ADB00AA98B66CF01EA053B9A0297E24C0}
```

## Vulnerability / Concept

The checker runs the ticket through a **cipher-feedback XOR chain**: an 8-bit running state is XORed with each plaintext byte and a per-position key byte, and every new state is emitted as output. Each output byte *is* the state, so the whole state history is visible in `target.json`. XOR is its own inverse, so every plaintext byte falls out with one XOR per position.

$$s_{-1} = S \,\&\, \mathtt{0xFF},\qquad s_i = x_i \oplus s_{i-1} \oplus k_i,\qquad y_i = s_i$$

## Reversed Logic

Reconstructed source from the 3.12 bytecode:

```python
import sys, json
from pathlib import Path

CONFIG = {
    'a': 163,                                    # NEVER USED (decoy)
    'k': [223, 224, 159, 83, 14, 182, 235, 156, 106, 190, 14, 235, 66, 136, 222, 52, 30, 64,
          93, 146, 30, 91, 79, 241, 90, 63, 196, 7, 69, 85, 93, 38, 92, 206, 6, 156, 5, 35,
          189, 249, 19, 224, 172, 186, 96, 12, 238, 136, 201, 149, 197, 156, 172, 182, 185,
          143, 198, 53, 3, 218, 68, 29, 1, 245, 185, 49, 223, 198, 239],
    'p': [19, 54, 50, 30, ...],                  # 69-entry permutation -> NEVER USED
    'q': [9, 1, 11, 8, 12, ...],                 # 16-entry S-box       -> NEVER USED
    's': 2044426339,                             # 0x79DB7863 -> low byte 0x63 = 99 is the IV
}

def forward(b, c):
    r = []
    s = c['s'] & 255
    for i, x in enumerate(b):
        s = x ^ s ^ c['k'][i]
        r.append(s)
    return r

if __name__ == '__main__':
    t = json.loads(Path(__file__).with_name('target.json').read_text())
    b = (sys.argv[1] if len(sys.argv) > 1 else input('ticket: ')).encode()
    print('accepted' if len(b) == 69 and forward(b, CONFIG) == t else 'rejected')
```

The core bytecode lines of `forward`:

```
 5  BUILD_LIST 0 ; STORE_FAST r
    LOAD_FAST c ; LOAD_CONST 's' ; BINARY_SUBSCR ; LOAD_CONST 255 ; BINARY_OP (&) ; STORE_FAST s
 7  LOAD_FAST x ; LOAD_FAST s ; BINARY_OP (^)
    LOAD_FAST c ; LOAD_CONST 'k' ; BINARY_SUBSCR ; LOAD_FAST i ; BINARY_SUBSCR ; BINARY_OP (^)
    STORE_FAST s ; r.append(s)
```

## Mathematical Inverse

From $y_i = x_i \oplus s_{i-1} \oplus k_i$ with $s_{i-1} = y_{i-1}$:

$$x_i = y_i \oplus y_{i-1} \oplus k_i\qquad (y_{-1} := 2044426339 \,\&\, 255 = 99)$$

Unlike the encryption, decryption needs no running state of its own: every $x_i$ depends only on two adjacent known ciphertext bytes.

Worked example (`target[0..1] = 232, 73`):
- i=0: 232 ⊕ 99 ⊕ 223 = **84** = `'T'`
- i=1: 73 ⊕ 232 ⊕ 224 = **65** = `'A'`

## Step-by-step Procedure

1. Read `feedback-recorder/USAGE.txt`: `python machine.pyc YOUR_TICKET` under **CPython 3.12**. The header magic `cb 0d 0d 0a` confirms 3.12.
2. Disassemble the bytecode with either tool:
   ```bash
   python3.12 -c "import marshal,dis;dis.dis(marshal.loads(open('machine.pyc','rb').read()[16:]))"
   # or: pip install xdis && pydisasm machine.pyc
   ```
3. Read `CONFIG`, built by `BUILD_CONST_KEY_MAP` with keys `('a','k','p','q','s')`, and note the constants.
4. Read `forward`. It uses only `s` (masked to the low byte → 99) and `k`. The entries `a`, `p` and `q` are decoys.
5. Recognise the shape: the new state is `x ^ old_state ^ k[i]` and every state is emitted. That makes it a feedback XOR stream.
6. Invert with `x[i] = target[i] ^ prev ^ k[i]`, where `prev = 99` for i=0 and `target[i-1]` afterwards.
7. Decode the 69 bytes as ASCII to get the ticket, which is the flag.

## Payload / Commands

Standalone solver (`solve.py`; run inside `feedback-recorder/` because it opens `target.json` from the current directory):

```python
import json
t = json.load(open('target.json'))
k = [223, 224, 159, 83, 14, 182, 235, 156, 106, 190, 14, 235, 66, 136, 222, 52, 30, 64, 93, 146,
     30, 91, 79, 241, 90, 63, 196, 7, 69, 85, 93, 38, 92, 206, 6, 156, 5, 35, 189, 249, 19, 224,
     172, 186, 96, 12, 238, 136, 201, 149, 197, 156, 172, 182, 185, 143, 198, 53, 3, 218, 68, 29,
     1, 245, 185, 49, 223, 198, 239]
prev = [2044426339 & 255] + t[:-1]          # s_{i-1} for every i
print(bytes(y ^ p ^ ki for y, p, ki in zip(t, prev, k)).decode())
```

Self-contained variant that extracts `CONFIG` from the `.pyc` and also self-checks through the real `forward`. Needs Python 3.12:

```bash
python3.12 -c "
import marshal, json
ns = {'__name__': 'lib', '__file__': 'machine.pyc'}
exec(marshal.loads(open('machine.pyc','rb').read()[16:]), ns)
C, t = ns['CONFIG'], json.load(open('target.json'))
prev = [C['s'] & 255] + t[:-1]
flag = bytes(y ^ p ^ k for y, p, k in zip(t, prev, C['k']))
print(flag.decode(), ns['forward'](flag, C) == t)
"
```

## Verification

```bash
cd feedback-recorder
python3.12 machine.pyc 'TAS{F091273536F12AB0C06C73528F64B52ADB00AA98B66CF01EA053B9A0297E24C0}'
# -> accepted
```

Confirmed: the binary prints `accepted`, and the one-liner prints `True` for `forward(flag) == target`. If you have no 3.12 locally, `uv run --python 3.12 --no-project python machine.pyc '<flag>'` works.

## Key Insight

The output stream is the internal state itself. Once the attacker sees $s_{i-1}$ (the previous ciphertext byte), the "feedback" hides nothing, and decryption becomes the stateless relation $x_i = y_i \oplus y_{i-1} \oplus k_i$. Only the initial vector needs extracting (low byte of `CONFIG['s']` = 99). The remaining config fields are distractions.
