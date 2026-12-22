# Eclipse (Reverse)
AArch64 stripped ELF, `./eclipse <flag>`.
- main: a hash "backdoor" path (unreachable: needs low16==0xbeef and h==0xbb784574), then calls the checker at 0xa74.
- Checker: flag length must be 32. Decrypts 0x363 bytes of bytecode at .rodata 0xd90 (xorshift32 keystream ^ rolling 0x3d-step byte, FNV-1a integrity check).
- Bytecode = 0x121 three-byte instructions; opcode/arg are further masked by a rolling state that depends on the accumulator (so decoding depends on flag bytes). Third byte is an integrity tag.
- Ops: 0x19 load flag[i], 0x2d xor, 0x36 add, 0x48 mul, 0x4b rol, 0x62 xor rol(reg), 0x85 reg=acc, 0x73 assert acc==imm, 0xf1 end.
- Solve: re-implemented the VM in Python (solve.py) and DFS over flag bytes as the VM requests them, pruning on failed asserts.

Flag: `TAS{the_vm_remembers_every_byte}`
