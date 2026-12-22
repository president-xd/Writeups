# My Favorite Instructions — Reimagined

**Category:** Reverse Engineering  
**Difficulty:** Hard / Expert  
**Target:** Linux x86-64 (requires BMI2)  
**Flag format:** `TAS{...}`

> I have two favorite instructions and I'm not afraid to use them.
>
> A verifier has been reduced to a small executable, but its acceptance condition is anything but ordinary. Recover the input sequence that survives the instruction stream. The executable is stripped and position-independent. Strings are not the answer; understand the data transformations and the machine-level semantics.

## Run

```bash
chmod +x ./favorite-instructions
./favorite-instructions 'YOUR_CANDIDATE_HERE'
```

The binary targets x86-64 and uses the BMI2 `BZHI` instruction. Run it on a compatible CPU or VM. No network connection is required.

**Organizer note:** Do not distribute organizer materials or the solution writeup with this player package.
