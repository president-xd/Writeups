# My Favorite Instructions (Reverse, 371)

- ELF x86-64 PIE, stripped. main: argc==2, strlen(arg)==68, encode to 348 trits, hash, compare with 0x438f781f9d0e8c84.
- Encoding: bytes 0..3 -> 5 base-3 digits each (LSB first); chunks [4:20],[20:36],[36:44],[44:52],[52:68] read as little-endian integers -> 82/82/41/41/82 base-3 digits (LSB first).
- Hash per trit i (t in {0,1,2}): a = xs32(a ^ (i*0x45d9f3b + t + 0x9e3779b9)); f = BSR(t) with src==0 leaving dest = b&3;
  g = ((a>>11) ^ f ^ i*0x27d4eb2d) & 0xffff; n = ((a>>27)+t+(i&7))&31; h = BZHI(g,n);
  b = rol(xs32((a+i) ^ b ^ h ^ t*0x01010101), 7). Final: x = b<<32 | xs32(b^a^0xa5c31e27); splitmix-style finalizer.
- Reimplemented in solve.py (favhash.py), verified identical to binary with gdb.
- Status: NOT SOLVED. The binary only carries a 64-bit digest of the flag; preimages are massively non-unique,
  so the intended flag can't be derived. The original DEF CON flag body with TAS{ prefix does not match.
