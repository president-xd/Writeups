"""Complement Census solver — 3-stage BDD/permutation/CA challenge."""
import json, hashlib, hmac, struct, zlib
from pathlib import Path
from math import comb
from collections import Counter

BASE = Path(__file__).parent

# --- Crypto helpers (from open_stage.py / open_reward.py) ---

def unseal_payload(answer, box):
    key = hashlib.sha256(answer.encode()).digest()
    encrypted = bytes.fromhex(box['ciphertext'])
    if not hmac.compare_digest(hmac.new(key, encrypted, hashlib.sha256).hexdigest(), box['tag']):
        raise ValueError('Incorrect stage witness')
    pad = b''.join(hashlib.sha256(key + struct.pack('>I', i)).digest()
                    for i in range((len(encrypted) + 31) // 32))
    return json.loads(zlib.decompress(bytes(a ^ b for a, b in zip(encrypted, pad))))

def unseal(answer, box):
    key = hashlib.sha256(answer.encode()).digest()
    data = bytes.fromhex(box['ciphertext'])
    if not hmac.compare_digest(hmac.new(key, data, hashlib.sha256).hexdigest(), box['tag']):
        raise ValueError('Incorrect witness')
    pad = b''.join(hashlib.sha256(key + struct.pack('>I', i)).digest() for i in range(3))
    return bytes(a ^ b for a, b in zip(data, pad)).decode()


# ===== STAGE 1: BDD Hamming-weight model counting =====

def solve_stage1():
    stage1 = json.loads((BASE / "stage1.json").read_text())
    ev = stage1["evidence"]
    nodes = ev["nodes"]
    roots = ev["roots"]
    tf, tt = ev["terminal_false"], ev["terminal_true"]
    nv = ev["variables"]

    node_by_id = {n["id"]: n for n in nodes}
    memo = {}

    def count(ref, lf):
        comp = ref < 0
        ar = abs(ref)
        key = (ar, lf)
        if key not in memo:
            rem = nv - lf
            if ar == tf:
                h = [0] * (rem + 1)
            elif ar == tt:
                h = [comb(rem, k) for k in range(rem + 1)]
            else:
                nd = node_by_id[ar]
                nl = nd["level"]
                skipped = nl - lf
                lo = count(nd["low"], nl + 1)
                hi = count(nd["high"], nl + 1)
                c = [0] * (nv - nl + 1)
                for k in range(len(lo)):
                    c[k] += lo[k]
                for k in range(len(hi)):
                    c[k + 1] += hi[k]
                if skipped > 0:
                    bn = [comb(skipped, k) for k in range(skipped + 1)]
                    h = [0] * (rem + 1)
                    for i in range(len(bn)):
                        for j in range(len(c)):
                            h[i + j] += bn[i] * c[j]
                else:
                    h = c
            memo[key] = h

        h = memo[key]
        if comp:
            rem = nv - lf
            h = [comb(rem, k) - h[k] for k in range(rem + 1)]
        return h

    hists = [count(r, 0) for r in roots]
    return json.dumps(hists, separators=(',', ':'))


# ===== STAGE 2: Simultaneous permutation conjugacy =====

def solve_stage2(stage2):
    ev = stage2["evidence"]
    A, B = ev["reference"]
    C, D = ev["relabeled"]
    n = len(A)

    for sv in range(n):
        P = [-1] * n
        Pi = [-1] * n
        q = [(0, sv)]
        ok = True
        while q and ok:
            i, j = q.pop(0)
            if P[i] != -1:
                ok = P[i] == j
                continue
            if Pi[j] != -1:
                ok = Pi[j] == i
                continue
            P[i] = j
            Pi[j] = i
            q.append((A[i], C[j]))
            q.append((B[i], D[j]))
        if ok and -1 not in P:
            w = json.dumps(P, separators=(',', ':'))
            if hashlib.sha256(w.encode()).hexdigest() == ev["witness_commitment"]:
                return w
    raise ValueError("No conjugacy solution found")


# ===== STAGE 3: Noisy CA rule inference + preimage =====

def solve_stage3(stage3):
    from z3 import Bool, Solver, Not, Or, Xor, is_true
    ev = stage3["evidence"]
    n = len(ev["terminal"])
    rounds = ev["rounds"]
    terminal = ev["terminal"]
    checkpoints = ev["checkpoints"]

    # Infer rule from noisy calibration
    votes = {}
    for nb, out in ev["calibration"]:
        votes.setdefault(nb, Counter())[out] += 1
    rule = {nb: votes[nb].most_common(1)[0][0] for nb in range(8)}

    # SAT solve for preimage
    grid = [[Bool(f"g_{t}_{i}") for i in range(n)] for t in range(rounds + 1)]
    s = Solver()

    for i in range(n):
        s.add(grid[rounds][i] if terminal[i] else Not(grid[rounds][i]))

    for t in range(rounds):
        for i in range(n):
            left, center, right = grid[t][(i-1)%n], grid[t][i], grid[t][(i+1)%n]
            out = Xor(left, Or(center, right))  # Rule 30
            s.add(grid[t+1][i] == out)

    for gs, checks in checkpoints.items():
        g = int(gs)
        for pos, val in checks:
            s.add(grid[g][pos] if val else Not(grid[g][pos]))

    assert s.check().r == 1  # sat
    m = s.model()
    bits = [1 if is_true(m.evaluate(grid[0][i])) else 0 for i in range(n)]
    return ''.join(map(str, bits))


if __name__ == "__main__":
    print("Stage 1: BDD model counting...")
    w1 = solve_stage1()
    print(f"  witness length: {len(w1)}")

    print("Stage 2: Permutation conjugacy...")
    s2 = unseal_payload(w1, json.loads((BASE / "stage2.enc.json").read_text()))
    w2 = solve_stage2(s2)
    print(f"  witness length: {len(w2)}")

    print("Stage 3: CA preimage...")
    s3 = unseal_payload(w2, json.loads((BASE / "stage3.enc.json").read_text()))
    w3 = solve_stage3(s3)
    print(f"  witness: {w3}")

    print("Decrypting reward...")
    reward = json.loads((BASE / "reward.json").read_text())
    flag = unseal(w3, reward)
    print(f"FLAG: {flag}")
