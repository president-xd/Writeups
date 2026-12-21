# The Operator's Console

| Field | Value |
|---|---|
| Category | Reverse |
| Points | 250 (Medium) |
| Files | `operator_console` (Linux x86-64 ELF, static, stripped), `evidence/command_reference.txt`, `evidence/maintenance_record.txt`, `evidence/operator_log.txt` |

## Flag

```
PCC{5F873ECFA3C704FDABCE49EBC51A5C4E9E0027D7334A9EFA11D61B8AF335B832}
```

## Vulnerability / Concept

The console has a **hidden state machine** (the "persistent event journal") that watches the sequence of ordinary commands. Typing the five commands of the approved maintenance visit in exactly the right order triggers a "journal replay". This replay derives a key from a rolling hash of the command IDs and decrypts the retained maintenance record, which is the flag.

Both the expected sequence and the ciphertext sit in `.rodata`. You can either enter the sequence interactively, or recompute the hash and decrypt statically.

## Reversed Logic

### Command parsing (`0x1002eaf`–`0x1002fa8`)

Each input line is split at the first space into `cmd` and `arg`, then mapped to an ID in `r15d`. The comparisons use little-endian immediates: `0x706c6568` = `"help"`, `0x74617473` = `"stat"`, `0x74636570736e69` = `"inspect"`, and so on.

| ID | Command | Notes |
|---|---|---|
| 1 | `help` | does **not** reset the journal |
| 2 | `status` | |
| 3 | `inspect intake` | arg compared with `"intake"` @ `0x1000229` |
| 4 | `reset volatile` | arg compared with `"volatile"` @ `0x1000220` |
| 5 | `inspect relay` | arg compared with `"relay"` @ `0x1000190` |
| 6 | `history` | |
| 0 | anything else (e.g. `inspect pump`) | does **not** reset |

### Journal state machine (`0x1003043`–`0x100313a`)

```asm
mov    r14d,0xc001d00d                 ; hash = 0xC001D00D, step r12 = 0
...
cmp    r12,0x4 ; ja  mismatch
movzx  eax,BYTE PTR [r12+0x1000470]    ; expected = SEQ[step]
cmp    r15d,eax ; jne mismatch
imul   eax,r15d,0x45d9f3b              ; id * 0x045D9F3B
xor    eax,[rbp-0x34]                  ; ^ hash
rol    eax,0x5
add    r14d,0x9e3779b9                 ; + golden-ratio constant
add    r12,1 ; cmp r12,5 ; jne next    ; all five matched -> decrypt
mismatch:
cmp    r15d,0x2 ; cmovae r12,0         ; ID >= 2 resets step ...
cmovae r14d,0xc001d00d                 ; ... and hash
```

The sequence table at VA `0x1000470` (file offset `0x470`) holds `03 02 04 05 06`.

Pseudocode:

```python
SEQ = [3, 2, 4, 5, 6]
step, h = 0, 0xC001D00D
for id in commands:
    if step <= 4 and id == SEQ[step]:
        h = (rol32((id * 0x45D9F3B) ^ h, 5) + 0x9E3779B9) & 0xFFFFFFFF
        step += 1
        if step == 5: print_flag(h)
    elif id >= 2:            # help (1) and unknown (0) are ignored
        step, h = 0, 0xC001D00D
```

### Flag decryption (`0x1003084`–`0x1003109`)

```asm
mov  ecx,r14d ; xor ecx,0xa61b4c29     ; state = hash ^ 0xA61B4C29
loop (64 bytes, 2 per iteration):
  state ^= state<<13 ; state ^= state>>17 ; state ^= state<<5      ; xorshift32
  out[i]   = ct[i]   ^ (state & 0xFF)      ; ct @ 0x1000480
  (xorshift32 again)
  out[i+1] = ct[i+1] ^ (state & 0xFF)
printf("Retained maintenance record: PCC{%s}\n", out)   ; fmt @ 0x1000413
```

## The Math: Hash Chain

| Step | Command | ID | hash after |
|---|---|---|---|
| start | — | — | `0xC001D00D` |
| 1 | `inspect intake` | 3 | `0x41593152` |
| 2 | `status` | 2 | `0xDA795E42` |
| 3 | `reset volatile` | 4 | `0x001BCF92` |
| 4 | `inspect relay` | 5 | `0x5831F05B` |
| 5 | `history` | 6 | `0xDE40E0E1` |

xorshift seed = `0xDE40E0E1 ^ 0xA61B4C29 = 0x785BACC8`.

## Step-by-step Procedure

1. Read the evidence:
   - `command_reference.txt` lists the commands and hints that a *"persistent journal state is maintained between command calls"* and that *"journal replay behavior"* is undocumented.
   - `maintenance_record.txt` gives the ordering constraints: intake was inspected **before** the relay, the volatile reset came **after** the status was recorded, and history was reviewed **at the end**.
   - `operator_log.txt`: `status`, `inspect intake`, `[input omitted]`, `reset volatile`, `[capture gap]`, `inspect relay`, `history`.
2. Reconcile the evidence. The omitted input at 21:04:02 is a second `status` ("status recorded before the reset"). The opening `status` at 21:02:10 is out of sequence and simply resets an already-empty journal. The real sequence is therefore `inspect intake → status → reset volatile → inspect relay → history`.
3. Confirm it in the binary. Find the string `"Journal replay complete."` (`0x1000301`), follow the xref into `main`, and locate the byte table at `0x1000470` = `03 02 04 05 06`. Map the IDs using the parser above.
4. Note the reset rule: a wrong command with ID ≥ 2 sends you back to step 0, while `help` and unknown `inspect <x>` do not. Start a fresh session or just type the five commands in order.
5. Enter the sequence. On `history` the console prints the history ring, then `Journal replay complete.` and the flag.
6. *(Static alternative)* Recompute the hash chain, xor it with `0xA61B4C29`, run xorshift32 twice per byte pair over the 64 bytes at file offset `0x480`, and read the hex string.

## Payload / Commands

Interactive input (one command per line):

```
inspect intake
status
reset volatile
inspect relay
history
```

One-shot (Linux/WSL):

```bash
chmod +x operator_console
printf 'inspect intake\nstatus\nreset volatile\ninspect relay\nhistory\nquit\n' | ./operator_console
```

Static solver (`solve.py`, no execution of the binary needed):

```python
rol32 = lambda v, n: ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF
def xs32(s):
    s ^= (s << 13) & 0xFFFFFFFF; s ^= s >> 17; s ^= (s << 5) & 0xFFFFFFFF
    return s

data = open('operator_console', 'rb').read()
seq  = list(data[0x470:0x475])                 # [3, 2, 4, 5, 6]
ct   = data[0x480:0x4C0]                       # 64-byte ciphertext

h = 0xC001D00D
for cid in seq:
    h = (rol32(((cid * 0x45D9F3B) & 0xFFFFFFFF) ^ h, 5) + 0x9E3779B9) & 0xFFFFFFFF
s, out = h ^ 0xA61B4C29, bytearray()
for b in ct:
    s = xs32(s)
    out.append(b ^ (s & 0xFF))
print(f"PCC{{{out.decode()}}}")
```

## Verification

Running the binary under WSL with the sequence:

```
operator> Intake sensor: calibration cached; reading stable.
operator> Facility link : LOCAL ... Operator mode : LIMITED
operator> Volatile counters cleared; persistent event journal retained.
operator> Relay bank: maintenance interlock present; no fault reported.
operator> Recent operator commands:
01  inspect intake
02  status
03  reset volatile
04  inspect relay
Journal replay complete.
Retained maintenance record: PCC{5F873ECFA3C704FDABCE49EBC51A5C4E9E0027D7334A9EFA11D61B8AF335B832}
```

Additional checks that were run and confirmed:
- The literal log order (`status, inspect intake, reset volatile, inspect relay, history`) prints only the history, with **no flag**.
- The log order with the omitted input filled in as `status` (`status, inspect intake, status, reset volatile, inspect relay, history`) **prints the flag**.
- Inserting `help` or `inspect pump` mid-sequence still prints the flag. Inserting a duplicate `status` (ID ≥ 2) breaks it.
- The static solver prints the same flag as the binary.

## Key Insight

The "volatile" history ring is a decoy. The real secret is a persistent journal that hashes the IDs of correctly ordered commands. The partial log and the maintenance record together pin down the order (the omitted log entry is a second `status`), and the binary's 5-byte table at `0x1000470` confirms it. The decryption key depends only on that fixed sequence, so the flag can also be recovered fully statically.
