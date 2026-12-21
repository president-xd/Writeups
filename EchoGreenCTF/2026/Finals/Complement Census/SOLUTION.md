# Complement Census

| Field | Value |
|---|---|
| Category | Reverse |
| Points | 1000 |
| Files | `complement-census/` → `BRIEFING.txt`, `stage1.json`, `stage2.enc.json`, `stage3.enc.json`, `reward.json`, `open_stage.py`, `open_reward.py` |

## Flag

```
TAS{79D343CDDA30EA86548DE2003215141D80437675E5D44F38DC24C943CFDABF6C}
```

## Vulnerability / Concept

This is a chain of three puzzles. The exact answer string ("witness") of each stage is the key that decrypts the next:

| Stage | Problem | Technique |
|---|---|---|
| 1 | Hamming-weight model counting on a **reduced BDD with complemented edges** | memoised DP + binomial convolution for skipped levels + complement = $\binom{n}{k} - h_k$ |
| 2 | **Simultaneous permutation conjugacy**: find P with P∘A = C∘P and P∘B = D∘P | guess P(0), propagate along A/B edges, reject on conflict |
| 3 | **Noisy cellular-automaton rule inference + preimage** on a 96-cell ring | majority vote → Rule 30, then a SAT solver (Z3) for the 12-step preimage |

The crypto wrapper in `open_stage.py` / `open_reward.py` is fully public and sound, so you cannot skip a stage. Every witness must be computed exactly, byte for byte.

### Stage-unlock mechanics (from `open_stage.py` / `open_reward.py`)

```python
key = SHA256(witness.strip().encode())
assert HMAC_SHA256(key, ciphertext) == tag            # wrong witness -> "Incorrect stage witness"
pad = SHA256(key || be32(0)) || SHA256(key || be32(1)) || ...
stage = json.loads(zlib.decompress(ciphertext XOR pad))  # reward: plain UTF-8, 3 pad blocks
```

A witness that differs in a single character (for example an extra space in the JSON) fails the HMAC. Witnesses must use **compact JSON** (`separators=(',',':')`). The helper `.strip()`s the file, so a trailing newline is fine.

---

## Stage 1: Complemented BDD Hamming-weight counting

### Input format (`stage1.json → evidence`)

- `variables = 80`, ordered by level 0..79.
- `nodes`: 480 nodes `{id, level, low, high}` (ids 2..481). 261 of the child references are negative.
- References: `0` = FALSE, `1` = TRUE, a **negative** reference `-r` = the complement of the whole function rooted at `r`.
- `roots = [476, 477, 478, 479, -480, -481]`. All roots sit at level 0, and the last two are complemented.
- Levels may be **skipped** between a parent and its child. Every skipped variable is free (both values allowed).
- Required witness: for every root, a list `h[0..80]` where `h[w]` is the number of satisfying assignments of all 80 variables with Hamming weight `w`.

### Recurrence

Let `H(ref, L)` be the weight histogram over the variables `L..79` of the function `ref`, where the caller is currently at level `L`. Let `rem = 80 − L`.

1. **Terminal FALSE**: `H = [0]*(rem+1)`.
2. **Terminal TRUE**: every assignment counts, so `H[w] = C(rem, w)`.
3. **Internal node** at level `ℓ ≥ L`:
   - `lo = H(low, ℓ+1)` and `hi = H(high, ℓ+1)`
   - `c[w] = lo[w] + hi[w−1]` (setting variable ℓ = 1 adds one to the weight)
   - **Skipped levels** `s = ℓ − L` are free, so convolve with the binomial row: `H = c * [C(s,0..s)]`
4. **Complemented reference** `-r`: the complement over the *same* `rem` variables gives `H[w] = C(rem, w) − H_r[w]`.

Memoise on `(|ref|, L)` before complementing. All values are Python big integers; each histogram sums to about $6\cdot10^{23}$, which overflows 64-bit and is lost in floats.

```python
from math import comb
def count(ref, lf):
    ar, rem = abs(ref), nv - lf
    if (ar, lf) not in memo:
        if ar == 0:   h = [0] * (rem + 1)
        elif ar == 1: h = [comb(rem, k) for k in range(rem + 1)]
        else:
            n = node[ar]; nl = n['level']
            lo, hi = count(n['low'], nl + 1), count(n['high'], nl + 1)
            c = [0] * (nv - nl + 1)
            for k, v in enumerate(lo): c[k] += v
            for k, v in enumerate(hi): c[k + 1] += v
            s = nl - lf                                   # skipped free variables
            h = [sum(comb(s, i) * c[w - i] for i in range(s + 1) if 0 <= w - i < len(c))
                 for w in range(rem + 1)]
        memo[(ar, lf)] = h
    h = memo[(ar, lf)]
    return [comb(rem, k) - h[k] for k in range(rem + 1)] if ref < 0 else h

witness1 = json.dumps([count(r, 0) for r in roots], separators=(',', ':'))
```

The result is 6 histograms × 81 entries. The first one starts `[0,11,762,26115,591061,...]`, and the whole string is 8502 bytes long (`witness1.txt`).

### Pitfalls the challenge text warns about

- *"variables skipped by reductions"*: a missing convolution undercounts by factors of $2^s$ and also shifts the weights.
- *"complemented references"*: the complement must be taken relative to the full sub-space below the current level, skipped variables included.
- Pad every histogram to `variables + 1 = 81` entries, including leading and trailing zeros.

---

## Stage 2: Simultaneous permutation conjugacy

Unlock: `python open_stage.py witness1.txt stage2.enc.json stage2.json`

### Input

- `reference = [A, B]` and `relabeled = [C, D]`: four permutations of `0..127`, stored as image arrays.
- Find a bijection `P` with `P(A(i)) = C(P(i))` and `P(B(i)) = D(P(i))` for all `i`.
- `witness_commitment = SHA256(compactJSON(P))`.

### Algorithm (constraint propagation)

If `P(i) = j`, the equations force `P(A(i)) = C(j)` and `P(B(i)) = D(j)`. The group generated by A and B is transitive, so fixing `P(0)` determines all of P through a BFS over the edges `i → A(i)` and `i → B(i)`.

```python
for guess in range(128):
    P, Pinv, q, ok = [-1]*128, [-1]*128, [(0, guess)], True
    while q and ok:
        i, j = q.pop()
        if P[i] != -1:   ok = P[i] == j;    continue
        if Pinv[j] != -1: ok = Pinv[j] == i; continue   # keep it a bijection
        P[i], Pinv[j] = j, i
        q += [(A[i], C[j]), (B[i], D[j])]
    if ok and -1 not in P:
        w2 = json.dumps(P, separators=(',', ':'))
        assert hashlib.sha256(w2.encode()).hexdigest() == commitment
```

Exactly **one** of the 128 guesses is consistent; I checked this by enumerating all of them. Its SHA-256 equals the commitment `25249d5d…5f0c`.
Witness 2 = `[94,2,56,33,13,34,117,67,65,101,...,38,39]` (403 bytes, `witness2.txt`).

---

## Stage 3: Noisy CA rule inference + periodic preimage

Unlock: `python open_stage.py witness2.txt stage3.enc.json stage3.json`

### Input

- `calibration`: 72 noisy `(neighborhood, output)` samples, where neighborhood = `(L<<2)|(C<<1)|R`.
- `terminal`: the 96-bit ring state after `rounds = 12` steps (periodic boundary).
- `checkpoints`: 7 known `(position, bit)` pairs at generations 3, 6 and 9.
- `initial_commitment = SHA256(initial bitstring)`.

### Step 3a: infer the rule (majority vote)

Each neighborhood appears 9 times, with a 7:2 split between the true and the noisy output:

| nb (LCR) | 000 | 001 | 010 | 011 | 100 | 101 | 110 | 111 |
|---|---|---|---|---|---|---|---|---|
| votes 0:1 | 7:2 | 2:7 | 2:7 | 2:7 | 2:7 | 7:2 | 7:2 | 7:2 |
| output | 0 | 1 | 1 | 1 | 1 | 0 | 0 | 0 |

Rule number = Σ out·2^nb = 2+4+8+16 = **30** → Wolfram **Rule 30**: `new = L XOR (C OR R)`.

### Step 3b: preimage with a SAT solver

Rule 30 has no cheap closed-form inverse (it is chaotic), but 96 cells × 13 generations of booleans is a small SAT instance:

```python
from z3 import Bool, Solver, Xor, Or, Not, is_true
g = [[Bool(f'g_{t}_{i}') for i in range(96)] for t in range(13)]
s = Solver()
for i, b in enumerate(terminal): s.add(g[12][i] if b else Not(g[12][i]))
for t in range(12):
    for i in range(96):
        s.add(g[t+1][i] == Xor(g[t][(i-1) % 96], Or(g[t][i], g[t][(i+1) % 96])))
for gen, pairs in checkpoints.items():
    for pos, v in pairs: s.add(g[int(gen)][pos] if v else Not(g[int(gen)][pos]))
assert s.check().r == 1
w3 = ''.join('1' if is_true(s.model().evaluate(g[0][i])) else '0' for i in range(96))
```

With the checkpoint constraints the preimage is **unique**: adding a blocking clause makes the instance UNSAT. Its SHA-256 matches `initial_commitment = 91e7e520…e5f4`.

Witness 3:
```
001100010011011100101111011101001010000000111000110101000111110100101000111000101101011111000111
```

---

## Step-by-step Procedure (summary)

1. Read `BRIEFING.txt` and the `task`/`format` strings inside `stage1.json`. They define the witness format exactly.
2. Read `open_stage.py`: witness → SHA-256 key → HMAC check → SHA-256-counter keystream → zlib JSON. No key material is hidden.
3. Stage 1: compute the 6 complemented-BDD weight histograms (DP above) and write the compact JSON to `witness1.txt`.
4. `python open_stage.py witness1.txt stage2.enc.json stage2.json`. A wrong witness raises `Incorrect stage witness`.
5. Stage 2: guess P(0), propagate through A/B → C/D, keep the guess that yields a full bijection matching the SHA-256 commitment, and write it to `witness2.txt`.
6. `python open_stage.py witness2.txt stage3.enc.json stage3.json`
7. Stage 3: majority-vote the rule (Rule 30), solve the preimage with Z3, check the SHA-256 commitment, and write the bitstring to `witness3.txt`.
8. `python open_reward.py witness3.txt` prints the flag.

## Payload / Commands

The full automated solver is `solve.py` (requires `pip install z3-solver`). It locates its input via `Path(__file__).parent`, so run the copy that sits next to the JSON files:

```bash
cd complement-census
python solve.py
# Stage 1: BDD model counting...
#   witness length: 8502
# Stage 2: Permutation conjugacy...
#   witness length: 403
# Stage 3: CA preimage...
#   witness: 0011000100110111...000111
# Decrypting reward...
# FLAG: TAS{79D343CDDA30EA86548DE2003215141D80437675E5D44F38DC24C943CFDABF6C}
```

It finishes in under a second. Manual chain using the official helpers and the saved witnesses:

```bash
cd complement-census
python open_stage.py witness1.txt stage2.enc.json stage2.json
python open_stage.py witness2.txt stage3.enc.json stage3.json
python open_reward.py witness3.txt
```

## Verification

- The HMAC tags in `stage2.enc.json`, `stage3.enc.json` and `reward.json` authenticate each witness. A wrong witness raises `ValueError` instead of printing garbage.
- `sha256(witness2) = 25249d5dd0ae259213d0719ecc1c289aa7297c1a8806fd2cecefd1f0947c5f0c` matches `witness_commitment`.
- `sha256(witness3) = 91e7e5205932d5d062fb84e20d484b4268841ea2c0ed39dbc5d0e0c68ccee5f4` matches `initial_commitment`.
- `python open_reward.py witness3.txt` prints `TAS{79D343CDDA30EA86548DE2003215141D80437675E5D44F38DC24C943CFDABF6C}`. This was run and confirmed.

## Key Insight

- **Stage 1:** counting by weight is a polynomial DP over the BDD. Each node's generating function is `lo(z) + z·hi(z)`, a jump over `s` levels multiplies by `(1+z)^s`, and a complement edge is `(1+z)^rem − f(z)`. Those two corrections are exactly the "skipped variables" and "complemented references" the description warns about.
- **Stage 2:** two simultaneous conjugacy equations fix P completely once one point is fixed, so the search space shrinks from 128! to 128 guesses.
- **Stage 3:** majority voting over noisy samples recovers Rule 30. The checkpoints make the otherwise many-to-one CA preimage unique, and SAT handles the rest.
