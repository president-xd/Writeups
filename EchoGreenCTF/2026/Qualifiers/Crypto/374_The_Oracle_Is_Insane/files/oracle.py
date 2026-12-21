#!/usr/bin/env python3
"""
The Oracle Is Insane — Interactive Encryption Oracle
A multi-layered custom cipher with limited query budget.
"""

import sys

# ==============================================================
# SECRET PARAMETERS (embedded at generation time)
# ==============================================================

# LCG parameters (glibc-style)
_LCG_A = 1103515245
_LCG_C = 12345
_LCG_M = 2**31
_LCG_SEED = 0x5EED1337  # 1592595255, fits in 31 bits

# Byte permutation (16 positions)
_PERM = [5, 12, 3, 8, 15, 0, 11, 7, 2, 14, 6, 1, 9, 4, 13, 10]

# Affine transformation parameters per byte position
# a[i] must be odd (coprime to 256)
_AFFINE_A = [0x3B, 0xA7, 0x15, 0xE9, 0x71, 0xCD, 0x53, 0x8F,
             0x2D, 0xF1, 0x67, 0xBB, 0x49, 0xD5, 0x1F, 0x93]
# b[i] any byte
_AFFINE_B = [0x42, 0x9E, 0x17, 0xD3, 0x5A, 0xC6, 0x38, 0xF4,
             0x61, 0x0B, 0x7F, 0xE5, 0x2C, 0xA0, 0x84, 0x59]

# The protected message is supplied only as ciphertext.  The platform checks
# the recovered flag; no final flag value is stored in this participant file.
_FLAG_CIPHERTEXT = bytes.fromhex(
    "dd1f23e91622ed3a51ead54773c25b3d"
    "3c7a66426fac90e612d2c496aa0e2c16"
    "ebe56510193af2bca4696e8d3e780392"
)

# ==============================================================
# LCG Implementation
# ==============================================================

class LCG:
    def __init__(self, seed):
        self.state = seed % _LCG_M

    def next(self):
        self.state = (_LCG_A * self.state + _LCG_C) % _LCG_M
        return self.state

    def next_byte(self):
        return self.next() >> 23  # top 8 bits → 0..255


# ==============================================================
# Encryption Pipeline
# ==============================================================

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt_block(block_16, lcg):
    """Encrypt a single 16-byte block through the 3-layer pipeline."""
    assert len(block_16) == 16

    # Layer 1: XOR with PRNG stream
    prng_stream = bytes([lcg.next_byte() for _ in range(16)])
    step1 = xor_bytes(block_16, prng_stream)

    # Layer 2: Affine transformation per byte
    step2 = bytes([(_AFFINE_A[i] * step1[i] + _AFFINE_B[i]) % 256 for i in range(16)])

    # Layer 3: Byte permutation
    step3 = bytes([step2[_PERM[i]] for i in range(16)])

    return step3


def pkcs7_pad(data, block_size=16):
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def encrypt_flag(lcg):
    """Return the pre-generated ciphertext without retaining its plaintext."""
    return _FLAG_CIPHERTEXT


# ==============================================================
# Oracle Service
# ==============================================================

QUERY_LIMIT = 400
MAX_SUBMIT_ATTEMPTS = 3
MAX_ENCRYPT_LEN = 16

BANNER = r"""
╔══════════════════════════════════════════════════════╗
║          T H E   O R A C L E   I S   I N S A N E    ║
║                                                      ║
║   "Three layers deep, the secret sleeps..."          ║
║                                                      ║
║   Type 'help' for available commands.                ║
╚══════════════════════════════════════════════════════╝
"""


def main():
    # Initialize LCG from fixed seed
    lcg = LCG(_LCG_SEED)

    # Encrypt the flag at startup (consumes 48 LCG advances: 3 blocks × 16 bytes)
    flag_ct = encrypt_flag(lcg)

    queries_used = 0
    submit_attempts = 0

    print(BANNER)
    sys.stdout.flush()

    while True:
        try:
            line = input("oracle> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[Oracle] Session terminated.")
            break

        if not line:
            continue

        parts = line.split(maxsplit=1)
        cmd = parts[0].lower()

        # ---- help ----
        if cmd == "help":
            print("""Available commands:
  encrypt <hex>  — Encrypt up to 16 bytes of plaintext (hex-encoded). Costs 1 query.
  sample         — Get 8 bytes of raw PRNG output (hex). Costs 1 query.
  flag           — Get the encrypted flag (hex). Free.
  submit <text>  — Local guesses are disabled; submit recovered flags to BURAQ.
  status         — Show remaining queries. Free.
  help           — Show this message. Free.""")

        # ---- status ----
        elif cmd == "status":
            remaining = QUERY_LIMIT - queries_used
            print(f"[Status] Queries used: {queries_used}/{QUERY_LIMIT} | Remaining: {remaining} | Submit attempts: {submit_attempts}/{MAX_SUBMIT_ATTEMPTS}")

        # ---- flag ----
        elif cmd == "flag":
            print(f"[Flag-CT] {flag_ct.hex()}")

        # ---- sample ----
        elif cmd == "sample":
            if queries_used >= QUERY_LIMIT:
                print("[Error] Query budget exhausted.")
            else:
                sample_bytes = bytes([lcg.next_byte() for _ in range(8)])
                queries_used += 1
                print(f"[Sample] {sample_bytes.hex()}")

        # ---- encrypt ----
        elif cmd == "encrypt":
            if queries_used >= QUERY_LIMIT:
                print("[Error] Query budget exhausted.")
            elif len(parts) < 2:
                print("[Error] Usage: encrypt <hex>")
            else:
                hex_str = parts[1].strip()
                try:
                    pt = bytes.fromhex(hex_str)
                except ValueError:
                    print("[Error] Invalid hex string.")
                    continue
                if len(pt) == 0:
                    print("[Error] Plaintext must be at least 1 byte.")
                elif len(pt) > MAX_ENCRYPT_LEN:
                    print(f"[Error] Plaintext too long. Maximum {MAX_ENCRYPT_LEN} bytes.")
                else:
                    # Pad to 16 bytes with zeros for encryption
                    padded_pt = pt.ljust(16, b'\x00')
                    ct = encrypt_block(padded_pt, lcg)
                    queries_used += 1
                    print(f"[Ciphertext] {ct.hex()}")

        # ---- submit ----
        elif cmd == "submit":
            if len(parts) < 2:
                print("[Error] Usage: submit <flag>")
            elif submit_attempts >= MAX_SUBMIT_ATTEMPTS:
                print("[Error] No more submission attempts remaining.")
            else:
                guess = parts[1].strip()
                submit_attempts += 1
                print("[Oracle] Local validation is disabled. Submit your recovered flag to BURAQ.")

        else:
            print(f"[Error] Unknown command: '{cmd}'. Type 'help' for available commands.")

        sys.stdout.flush()


if __name__ == "__main__":
    main()
