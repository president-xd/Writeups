#!/usr/bin/env python3
"""
Solver for "The Operator's Console" challenge.

The binary implements a command console with a hidden state machine.
A sequence table at offset 0x1000470 defines the expected command order:
  [3, 2, 4, 5, 6] -> inspect intake, status, reset volatile, inspect relay, history

Entering commands in that exact order (matching the maintenance record)
accumulates a hash via: hash = ROL32(cmd * 0x45d9f3b ^ hash, 5) + 0x9e3779b9
starting from 0xc001d00d.

When all 5 match, the hash seeds an xorshift32 PRNG (XOR'd with 0xa61b4c29)
that decrypts 64 bytes of ciphertext at 0x1000480 to reveal the flag.

Any out-of-order command (ID >= 2) resets the counter and hash.
"""

import struct

def rol32(val, shift):
    val &= 0xFFFFFFFF
    return ((val << shift) | (val >> (32 - shift))) & 0xFFFFFFFF

def xorshift32(s):
    s &= 0xFFFFFFFF
    s ^= (s << 13) & 0xFFFFFFFF
    s ^= (s >> 17)
    s ^= (s << 5) & 0xFFFFFFFF
    return s & 0xFFFFFFFF

# Expected command sequence from table at 0x1000470
sequence = [3, 2, 4, 5, 6]  # inspect intake, status, reset volatile, inspect relay, history

# Compute hash
h = 0xC001D00D
for cmd in sequence:
    eax = (cmd * 0x045D9F3B) & 0xFFFFFFFF
    eax ^= h
    eax = rol32(eax, 5)
    eax = (eax + 0x9E3779B9) & 0xFFFFFFFF
    h = eax

# Encrypted flag data at file offset 0x480 (.rodata addr 0x1000480)
enc = bytes([
    0x3c, 0x34, 0xc8, 0x97, 0xc8, 0x68, 0x6e, 0x35,
    0xec, 0xfb, 0x12, 0x81, 0x9e, 0x7e, 0xb1, 0x07,
    0x89, 0xd1, 0x20, 0x72, 0x56, 0xa7, 0x8f, 0x9d,
    0x61, 0x74, 0x9c, 0xd0, 0xcf, 0x09, 0x60, 0xdd,
    0x5a, 0xfc, 0x5e, 0xcd, 0x6e, 0xd5, 0xf8, 0x37,
    0x22, 0xfe, 0x14, 0xf5, 0x0a, 0xe1, 0x6d, 0xb5,
    0x2a, 0xba, 0xb1, 0x7e, 0xa5, 0xf8, 0x66, 0x92,
    0xfb, 0xbd, 0x20, 0xff, 0x4b, 0x0e, 0x75, 0x6f,
])

# Decrypt using xorshift32 PRNG
state = h ^ 0xA61B4C29
dec = bytearray()
for i in range(0, 64, 2):
    state = xorshift32(state)
    dec.append(enc[i] ^ (state & 0xFF))
    state = xorshift32(state)
    dec.append(enc[i + 1] ^ (state & 0xFF))

flag = f"PCC{{{dec.decode()}}}"
print(flag)
