# ElGamal Replay — Solution

| | |
|---|---|
| **Category** | Crypto |
| **Points** | 216 |
| **Files** | `pcc-064-elgamal-replay/evidence.json` |
| **Solver** | `solve.py` (in this folder) |

## Flag

```
PCC{40AF4FF98F2B5D47BA17FDAC9A24F1D3236C1A8B83DC89CF8104D2562F9787C7}
```

---

## Vulnerability / Concept

**ElGamal encryption** of a message `m` under public key `y = g^x mod p` works like this:

1. Pick a fresh random **ephemeral key** `k`.
2. `c1 = g^k mod p`
3. `s  = y^k mod p` (the "shared secret")
4. `c2 = m · s mod p`

The ciphertext is `(c1, c2)`. Decryption normally needs the private key `x`: `s = c1^x`, then `m = c2 · s⁻¹`.

ElGamal is only secure if **`k` is never reused**. If two messages share the same `k`, they share the same mask `s`.
Then knowing **one** plaintext/ciphertext pair is enough to compute `s` and strip the mask from every other ciphertext.
You never need the private key `x` and never have to solve a discrete logarithm.

The sensor in this challenge uses a single `k` for everything: one public calibration reading (plaintext published) plus 12 secret "receipt" blocks.

---

## Step-by-step Procedure

### 1. Inspect the evidence

```bash
cat pcc-064-elgamal-replay/evidence.json
```

```json
{
  "p": 1926930266448937639,
  "g": 2,
  "public": 501471546528215485,
  "c1": 283041225900700461,
  "calibration_plain": 1234567,
  "calibration_c2": 1770911266347030032,
  "cipher": [1152327470387709764, 286289287684659168, ... 12 values ...],
  "length": 69
}
```

What each field means:

| Field | Meaning |
|---|---|
| `p`, `g`, `public` | ElGamal domain parameters and public key `y` (`p` is a 61-bit prime) |
| `c1` | `g^k mod p`. There is **only one**, so every ciphertext uses the same `k` |
| `calibration_plain` | Known plaintext `m₀ = 1234567` |
| `calibration_c2` | `c2₀ = m₀ · s mod p` |
| `cipher` | 12 values `c2ᵢ = mᵢ · s mod p`, the secret receipt (the flag), split into blocks |
| `length` | Length of the final plaintext in bytes (69 = `len("PCC{" + 64 hex + "}")`) |

### 2. Notice the nonce reuse

The JSON holds only one `c1`, and the cipher list has no per-block `c1`. That means `k` is reused, so the mask `s = y^k mod p` is the **same** for the calibration message and all 12 blocks.

### 3. Recover the shared secret `s` from the known plaintext

```
c2₀ = m₀ · s        (mod p)
s   = c2₀ · m₀⁻¹    (mod p)
```

`m₀⁻¹` is the modular inverse. In Python it is `pow(m0, -1, p)` (Python ≥ 3.8).
The result is `s = 817178433695975382`.

### 4. Unmask every cipher block

```
mᵢ = c2ᵢ · s⁻¹   (mod p)
```

The decrypted integers are:

| i | mᵢ (int) | bytes |
|---|---|---|
| 0 | 88249825178672 | `PCC{40` |
| 1 | 71769780536889 | `AF4FF9` |
| 2 | 61874142065988 | `8F2B5D` |
| … | … | … |
| 10 | 55277189019703 | `2F9787` |
| 11 | 4405117 | `C7}` |

### 5. Convert integers to bytes and concatenate

Each block is a big-endian integer holding **6 ASCII bytes**. The last block holds only 3 bytes (11 × 6 + 3 = 69 = `length`).
Convert each integer to its minimal big-endian byte string, concatenate the blocks, and trim to `length`.

---

## Key Insight

> **A single `c1` for many ciphertexts means one reused ephemeral key, which gives one shared mask `s`.**
> The calibration reading is a free known-plaintext pair: `s = c2₀ / m₀`. After that, ElGamal is just
> multiplication by a known constant, and you undo it with one modular inverse.

An equivalent shortcut without naming `s`: `mᵢ = c2ᵢ · m₀ · c2₀⁻¹ mod p`.

---

## Payload / Commands

### Full solver (`solve.py` in this folder)

```bash
cd "ElGamal Replay"
python3 solve.py
```

### Self-contained Python one-shot

Run inside `pcc-064-elgamal-replay/`:

```bash
python3 -c "
import json
ev = json.load(open('evidence.json'))
p = ev['p']
s = ev['calibration_c2'] * pow(ev['calibration_plain'], -1, p) % p   # shared mask y^k
s_inv = pow(s, -1, p)
out = b''
for c2 in ev['cipher']:
    m = c2 * s_inv % p
    out += m.to_bytes((m.bit_length() + 7) // 8, 'big')
print(out[:ev['length']].decode())
"
```

Output:

```
PCC{40AF4FF98F2B5D47BA17FDAC9A24F1D3236C1A8B83DC89CF8104D2562F9787C7}
```

---

## Verification

1. **Format check:** the output matches the stated flag format `PCC{64 uppercase hex}` exactly:
   ```bash
   python3 -c "import re;print(bool(re.fullmatch(r'PCC\{[0-9A-F]{64}\}', 'PCC{40AF4FF98F2B5D47BA17FDAC9A24F1D3236C1A8B83DC89CF8104D2562F9787C7}')))"
   # True
   ```
2. **Length check:** the decoded string is exactly 69 bytes, which equals the `length` field.
3. **Sanity check:** every one of the 12 blocks decodes to printable ASCII. A wrong `s` would give random ~60-bit integers that are not printable.
4. **Independent derivation:** the shortcut formula `c2ᵢ · m₀ · c2₀⁻¹ mod p` produces the same flag.
