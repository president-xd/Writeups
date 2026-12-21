#!/usr/bin/env python3
"""Solver for Hash Tollbooths CTF challenge."""
import struct

# Read the lookup table from the verifier binary
with open("verifier", "rb") as f:
    # Table t at file offset 0x3020, 69 uint32_le entries
    f.seek(0x3020)
    t = list(struct.unpack("<69I", f.read(69 * 4)))

# Verification logic (from main):
#   for i in 0..68:
#     hash = (ticket[i] ^ i ^ 0x811c9dc5) * 0x01000193   (mod 2^32)
#     if hash != t[i]: reject
#
# Reverse: ticket[i] = (t[i] * modinv(0x01000193, 2^32) ^ i ^ 0x811c9dc5) & 0xFF

MOD = 2**32
MUL = 0x01000193
XOR_CONST = 0x811c9dc5
INV = pow(MUL, -1, MOD)

ticket = ""
for i, expected in enumerate(t):
    val = (expected * INV) % MOD
    c = (val ^ i ^ XOR_CONST) & 0xFF
    # sanity check
    assert ((c ^ i ^ XOR_CONST) * MUL) % MOD == expected
    ticket += chr(c)

print(ticket)
