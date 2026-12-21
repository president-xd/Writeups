# The Oracle Is Insane (Crypto 374)
oracle.py ships all secret parameters: glibc LCG (seed 0x5EED1337, byte = state>>23), per-byte affine (a,b), and a 16-byte permutation.
Flag CT = 3 blocks encrypted with the first 48 LCG bytes. Invert: undo permutation -> inverse affine (a^-1 mod 256) -> XOR LCG stream -> strip PKCS7.
Flag: TAS{0r4cl3_1ns4n1ty_m4st3r3d_thr33_l4y3rs}
