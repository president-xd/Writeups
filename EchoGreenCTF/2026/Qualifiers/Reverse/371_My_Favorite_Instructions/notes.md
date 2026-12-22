# 371 My Favorite Instructions — notes

Binary fully reversed; Python model `favhash.py` matches the binary bit-for-bit (verified via gdb at 0x16ed: hash of test input = 0xc13c04e22003619a in both).

Check = strlen==68, ternary encode (4 bytes x 5 trits, then LE 16/16/8/8/16-byte chunks -> 82/82/41/41/82 trits LSB-first, 348 trits total; the "count==0x15c" check is always true), then a 64-bit hash over the trits (xorshift32 state a,b; BSR with src=0 keeps old dest = b&3; BZHI mask) == 0x438f781f9d0e8c84.

This is a "reimagined" version of DEF CON Quals 2026 "My Favorite Instructions" (same 4/16/16/8/8/16 layout, same 348 trits).
Original flag (writeup github.com/Drawrain39/Blog defconctf2026.md): bbb{kQMM2FhlSBO4fEYFho5azaRrlTdxPsRx6ue7npnjATDcm6d4hPe25PNGBdT9MK0}

Candidates tested (all REJECTED by binary/hash):
- TAS{kQMM2FhlSBO4fEYFho5azaRrlTdxPsRx6ue7npnjATDcm6d4hPe25PNGBdT9MK0}
- bbb{...same...}
- all single-char mutations of both
- model variants (BE chunks, reversed trits, bsr(0) = -1/0/1/2/3/31/32/63/b/prev, no 0xffff mask, swapped final halves)

Blocker: the only flag-dependent data in the binary is a 64-bit hash target over ~544 bits of input.
Preimages are not unique (~2^350 printable preimages), so the exact intended flag is information-theoretically
unrecoverable from the binary alone unless the phrase is guessed. Hash eval is fast -> any guessed candidate
can be checked with `python favhash.py '<candidate>'` (prints hash; must equal 0x438f781f9d0e8c84).
