#!/usr/bin/env python3
"""Solver for Project Mimic CTF challenge."""


def rol8(val, count):
    count = count % 8
    return ((val << count) | (val >> (8 - count))) & 0xFF


def forward_transform(inp_str):
    """Full transform: normalize → position permute → byte remap → rolling XOR."""
    normalized = [ord(c.upper()) for c in inp_str if c.isalnum()]
    assert len(normalized) == 12
    inp = normalized
    b = inp + [0, 0, 0, 0]

    # === FIRST GROUP (8 bytes): position permutation ===
    # Extracts indices [0, 1, 3, 5, 6, 8, 10, 11] from input
    first_permuted = [inp[0], inp[1], inp[3], inp[5], inp[6], inp[8], inp[10], inp[11]]

    # Byte remap (psllw 3 on words, AND 0xF8, sub original, add constant)
    const1 = [45, 110, 84, 58, 123, 97, 71, 136]
    remap1 = []
    for i in range(0, 8, 2):
        lo, hi = first_permuted[i], first_permuted[i + 1]
        word = lo + hi * 256
        shifted = (word << 3) & 0xFFFF
        s_lo, s_hi = shifted & 0xFF, (shifted >> 8) & 0xFF
        remap1.append(((s_lo & 0xF8) - lo + const1[i]) & 0xFF)
        remap1.append(((s_hi & 0xF8) - hi + const1[i + 1]) & 0xFF)

    # Post-remap shuffle: permutation [0,3,6,2,5,1,4,7]
    perm1 = [0, 3, 6, 2, 5, 1, 4, 7]
    first_8 = [remap1[perm1[i]] for i in range(8)]

    # === SECOND GROUP (4 bytes): position permutation ===
    # Extracts indices [2, 4, 7, 9] from input
    second_permuted = [inp[2], inp[4], inp[7], inp[9]]

    # Byte remap
    const2 = [175, 149, 188, 162]
    remap2 = []
    for i in range(0, 4, 2):
        lo, hi = second_permuted[i], second_permuted[i + 1]
        word = lo + hi * 256
        shifted = (word << 3) & 0xFFFF
        s_lo, s_hi = shifted & 0xFF, (shifted >> 8) & 0xFF
        remap2.append(((s_lo & 0xF8) - lo + const2[i]) & 0xFF)
        remap2.append(((s_hi & 0xF8) - hi + const2[i + 1]) & 0xFF)

    # Post-remap shuffle: permutation [1, 3, 0, 2]
    perm2 = [1, 3, 0, 2]
    second_4 = [remap2[perm2[i]] for i in range(4)]

    combined = first_8 + second_4

    # === ROLLING XOR ===
    r8 = 0x5A
    dl = 0x17
    sil = 1
    edi = 0
    output = [0] * 12

    for _ in range(6):
        esi = sil & 0xFF
        eax = (esi * 0xAB) >> 9
        ecx = eax * 3
        eax_a = (edi - ecx) & 0xFFFFFFFF

        ecx2 = ((edi & 0xFF) * 0xAB) >> 9
        r9d = ecx2 * 3
        ecx_b = (edi - r9d) & 0xFFFFFFFF
        cl = ((ecx_b & 0xFF) + 1) & 0xFF

        r8 = rol8(r8, cl)
        ecx_c = (dl - 0x17) & 0xFF
        r9 = combined[edi]
        output[edi] = (ecx_c ^ r9 ^ r8) & 0xFF

        al_val = ((eax_a & 0xFF) + 2) & 0xFF
        r9_rot = rol8(r9, al_val)
        output[edi + 1] = (dl ^ combined[edi + 1] ^ r9_rot) & 0xFF

        r8 = combined[edi + 1]
        edi += 2
        dl = (dl + 0x2E) & 0xFF
        sil = (sil + 2) & 0xFF

    return bytes(output)


def invert_transform(target_hex):
    """Invert the full transform to find the 12-char input."""
    target = bytes.fromhex(target_hex)

    # Invert rolling XOR
    r8 = 0x5A
    dl = 0x17
    sil = 1
    edi = 0
    combined = [0] * 12

    for _ in range(6):
        esi = sil & 0xFF
        eax = (esi * 0xAB) >> 9
        ecx = eax * 3
        eax_a = (edi - ecx) & 0xFFFFFFFF

        ecx2 = ((edi & 0xFF) * 0xAB) >> 9
        r9d = ecx2 * 3
        ecx_b = (edi - r9d) & 0xFFFFFFFF
        cl = ((ecx_b & 0xFF) + 1) & 0xFF

        r8 = rol8(r8, cl)
        ecx_c = (dl - 0x17) & 0xFF
        combined[edi] = target[edi] ^ ecx_c ^ r8

        al_val = ((eax_a & 0xFF) + 2) & 0xFF
        r9_rot = rol8(combined[edi], al_val)
        combined[edi + 1] = target[edi + 1] ^ dl ^ r9_rot

        r8 = combined[edi + 1]
        edi += 2
        dl = (dl + 0x2E) & 0xFF
        sil = (sil + 2) & 0xFF

    first_8 = combined[:8]
    second_4 = combined[8:]

    # Invert post-remap shuffles
    inv_perm1 = [0, 5, 3, 1, 6, 4, 2, 7]
    remap_out1 = [first_8[inv_perm1[i]] for i in range(8)]

    inv_perm2 = [2, 0, 3, 1]
    remap_out2 = [second_4[inv_perm2[i]] for i in range(4)]

    # Invert byte remap by brute force over valid ASCII chars
    valid = list(range(0x30, 0x3A)) + list(range(0x41, 0x5B))
    const1 = [45, 110, 84, 58, 123, 97, 71, 136]
    const2 = [175, 149, 188, 162]

    def byte_remap_pair(lo, hi, c_lo, c_hi):
        word = lo + hi * 256
        shifted = (word << 3) & 0xFFFF
        s_lo, s_hi = shifted & 0xFF, (shifted >> 8) & 0xFF
        return ((s_lo & 0xF8) - lo + c_lo) & 0xFF, ((s_hi & 0xF8) - hi + c_hi) & 0xFF

    first_permuted = [0] * 8
    for p in range(4):
        tgt = (remap_out1[p * 2], remap_out1[p * 2 + 1])
        for lo in valid:
            for hi in valid:
                if byte_remap_pair(lo, hi, const1[p * 2], const1[p * 2 + 1]) == tgt:
                    first_permuted[p * 2] = lo
                    first_permuted[p * 2 + 1] = hi
                    break
            else:
                continue
            break

    second_permuted = [0] * 4
    for p in range(2):
        tgt = (remap_out2[p * 2], remap_out2[p * 2 + 1])
        for lo in valid:
            for hi in valid:
                if byte_remap_pair(lo, hi, const2[p * 2], const2[p * 2 + 1]) == tgt:
                    second_permuted[p * 2] = lo
                    second_permuted[p * 2 + 1] = hi
                    break
            else:
                continue
            break

    # Invert position permutation
    # first_permuted = input[0,1,3,5,6,8,10,11]
    # second_permuted = input[2,4,7,9]
    inp = [0] * 12
    fp_idx = [0, 1, 3, 5, 6, 8, 10, 11]
    sp_idx = [2, 4, 7, 9]
    for i, idx in enumerate(fp_idx):
        inp[idx] = first_permuted[i]
    for i, idx in enumerate(sp_idx):
        inp[idx] = second_permuted[i]

    return ''.join(chr(c) for c in inp)


def generate_flag():
    """Generate flag using LCG XOR from binary data."""
    flag_xor = bytes.fromhex(
        '913ca18266ff3a24dd8b769a481dad3d'
        '71dacfb4ea672c2e405464dc61a6f2a1'
        'a24e33b859b32aad0bb19de27bd94685'
        '78ecc70584524f65711291c0b4ed34f0'
    )
    seed = 0xB0695CDF
    flag = bytearray(64)
    for i in range(0, 64, 2):
        edx = (seed * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
        flag[i] = ((edx >> 16) & 0xFF) ^ flag_xor[i]
        eax = (seed * 0xC2A29A69 + 0xD3DC167E) & 0xFFFFFFFF
        flag[i + 1] = ((eax >> 16) & 0xFF) ^ flag_xor[i + 1]
        seed = eax
    return f"PCC{{{flag.decode()}}}"


if __name__ == '__main__':
    # Verify test vectors
    tests = [
        ("PUMP-VALVE-007", "E963B1EE0A9086961FE2E7BD"),
        ("ROTOR-ALPHA-02", "DFBBB117F02E2A795C01B8CE"),
        ("BETA-SECTOR-19", "4FE55863BA7678F7DA9A9E2A"),
    ]
    for inp, expected in tests:
        result = forward_transform(inp).hex().upper()
        assert result == expected, f"Test vector failed: {inp} → {result} != {expected}"
    print("All test vectors pass.")

    # Target profile from binary comparison
    target_hex = "FC558671711DE9A1E5F59721"
    record = invert_transform(target_hex)
    print(f"Passing record: {record}")

    # Verify
    assert forward_transform(record).hex().upper() == target_hex
    print("Record verified against target profile.")

    # Generate flag
    flag = generate_flag()
    print(f"Flag: {flag}")
