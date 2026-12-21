# The Oracle Is Insane

We discovered a mysterious encryption oracle running on an adversary's infrastructure.
We managed to extract the binary and can now run it locally.

The oracle encrypts messages using a custom multi-layered cipher. Your task is to
reverse-engineer the cipher and decrypt the hidden flag.

## Usage
Run: `python oracle.py`
Type `help` for available commands.

## Rules
- You have a limited query budget. Use it wisely.
- The oracle's behavior is deterministic for a given session.
- The system reportedly uses industry-standard PRNG seeding.
- Three layers of protection guard the flag. Each must be broken independently.
- Flag format: `TAS{...}`

## Hints
- Not everything is custom. Some components follow well-known implementations.
- The relationship between inputs and outputs reveals the structure.
- Track state carefully.
