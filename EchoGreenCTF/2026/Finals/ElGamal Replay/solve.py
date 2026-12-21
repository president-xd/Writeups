#!/usr/bin/env python3
"""ElGamal Replay — nonce reuse solver"""
import json

with open("pcc-064-elgamal-replay/evidence.json") as f:
    ev = json.load(f)

p = ev["p"]
g = ev["g"]
c1 = ev["c1"]                       # g^k mod p  (same k for all)
cal_plain = ev["calibration_plain"]  # known plaintext
cal_c2 = ev["calibration_c2"]       # cal_plain * s mod p  where s = pub^k mod p

# Recover shared secret s from the known calibration pair:
#   cal_c2 = cal_plain * s  (mod p)
#   s = cal_c2 * cal_plain^(-1)  (mod p)
s = (cal_c2 * pow(cal_plain, -1, p)) % p

# Decrypt each cipher block:
#   c2 = m * s  (mod p)   →   m = c2 * s^(-1)  (mod p)
s_inv = pow(s, -1, p)

plaintext_bytes = b""
for c2 in ev["cipher"]:
    m = (c2 * s_inv) % p
    # each block is a chunk of bytes (big-endian)
    block = m.to_bytes(8, "big").lstrip(b"\x00")
    plaintext_bytes += block

# trim to stated length
flag = plaintext_bytes[:ev["length"]].decode()
print(flag)
