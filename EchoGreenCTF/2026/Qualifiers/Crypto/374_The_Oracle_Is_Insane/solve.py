import sys
sys.path.insert(0, 'files')
import oracle as o
ct = o._FLAG_CIPHERTEXT
lcg = o.LCG(o._LCG_SEED)
out = b''
for k in range(0, len(ct), 16):
    blk = ct[k:k+16]
    step2 = [0]*16
    for i in range(16): step2[o._PERM[i]] = blk[i]
    step1 = [(pow(o._AFFINE_A[i], -1, 256) * (step2[i] - o._AFFINE_B[i])) % 256 for i in range(16)]
    ks = [lcg.next_byte() for _ in range(16)]
    out += bytes(a ^ b for a, b in zip(step1, ks))
print(out)
pad = out[-1]
print(out[:-pad].decode() if 0 < pad <= 16 and out.endswith(bytes([pad])*pad) else out)
