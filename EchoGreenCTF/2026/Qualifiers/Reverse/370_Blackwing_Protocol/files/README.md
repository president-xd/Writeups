# Blackwing Protocol

**Category:** Reverse Engineering  
**Difficulty:** Expert  
**Platform:** Linux x86_64  

A field recorder returned from an abandoned relay station contains a validator that refuses to explain its own acceptance criteria. Several strings in the executable appear promising. They are not necessarily useful.

## Objective
Recover the valid candidate and submit it as the flag.

## Files
- `blackwing` — stripped Linux x86-64 executable

## Run
```bash
chmod +x blackwing
./blackwing 'TAS{...}'
```

No network access or external service is required. The executable is self-contained.

**Flag format:** `TAS{...}`
