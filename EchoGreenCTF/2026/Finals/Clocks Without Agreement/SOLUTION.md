# Clocks Without Agreement — Solution

| | |
|---|---|
| **Category** | Forensics (network / timing covert channel) |
| **Points** | 1000 |
| **Files** | `pcc-219-clocks-without-agreement/`: `sensor-0.pcap`, `sensor-1.pcap`, `sensor-2.pcap`, `maintenance.json`, `EVIDENCE_FORMAT.txt`, `capsule.json`, `open_capsule.py` |
| **Tools** | `tshark` / Wireshark, Python 3 (stdlib only) |

## Flag

```
PCC{89046BA9B1D76CDF1DD4A14AE8778A5C5C18A27015BDAB6A9FE9605F39ABDA9E}
```

Recovered capsule key: `c4f62eaa5caa3672bb64cdf3b05321905d32df57b58d7e43848dbae15cf9a963`

---

## Vulnerability / Concept

The key is not in any packet payload. It is hidden in **inter-packet timing** (a timing covert channel):
each key bit is sent as two consecutive gaps between packets of one channel.

| gap₁ | gap₂ | bit |
|---|---|---|
| 4000 µs | 8000 µs | `0` |
| 8000 µs | 4000 µs | `1` |

The difficulty is that **no single capture is usable on its own**:

1. **Drifting clocks.** Each sensor timestamps packets with its own clock, which runs slightly fast or slow (an *affine* error: `local = drift · reference + offset`). Raw gaps come out as 3996/7992 µs, 4004/8008 µs, 4012/8024 µs and so on, and offsets differ by hundreds of ms between sensors.
2. **Partial coverage.** Each sensor saw only 2/3 of the sequence numbers. You need all three captures to get every gap.
3. **Noise.** Each capture has 15 decoy data channels, plus retransmitted duplicate packets.

Each capture also has two `sync` packets that carry the **authoritative reference time**. Two points determine a line, so you can compute every sensor's clock model *exactly* (rational drift), map all packets onto one common reference clock, merge, and read the gaps.

---

## Step-by-step Procedure

### 1. Read the briefing files

```bash
cd "Clocks Without Agreement/pcc-219-clocks-without-agreement"
cat EVIDENCE_FORMAT.txt maintenance.json
```

- `EVIDENCE_FORMAT.txt` tells you: payloads are JSON `{type, channel, seq}`. `sync` packets carry `reference` µs, which are authoritative. Sensor clocks are affine with *exact rational* drift. Gap-pair bit encoding (table above). A `seq = -1` reference packet comes before the 256 key bits. There are duplicates and other channels.
- `maintenance.json`: `{"accepted_channel":1739,"interval_reference_us":[100000000,104000000]}`. Only **channel 1739** matters, and its key stream lives in reference time 100.000 s to 104.000 s.

### 2. Triage the captures with tshark

```bash
# All traffic is UDP 192.0.2.10:41000 -> sensor port 18000/18001/18002, payload = JSON
tshark -r sensor-0.pcap -q -z io,phs

# Show payloads as text (much easier to read than hex)
tshark -r sensor-0.pcap -o data.show_as_text:TRUE -c 5 -T fields -e frame.time_epoch -e data.text
```

Note that the packets are **not in time order** inside the file. Always sort by timestamp or sequence number yourself.

### 3. Find the sync packets (the clock anchors)

```bash
for s in 0 1 2; do
  echo "== sensor-$s"
  tshark -r sensor-$s.pcap -o data.show_as_text:TRUE \
         -Y 'data.text contains "sync"' -T fields -e frame.time_epoch -e data.text
done
```

| Sensor | local time (s) | reference (µs) |
|---|---|---|
| sensor-0 | 1700000090.594498 | 90 000 000 |
| sensor-0 | 1700000110.574498 | 110 000 000 |
| sensor-1 | 1700000090.601655 | 90 000 000 |
| sensor-1 | 1700000110.621655 | 110 000 000 |
| sensor-2 | 1700000090.868809 | 90 000 000 |
| sensor-2 | 1700000110.928809 | 110 000 000 |

Wireshark GUI equivalent: display filter `data.text contains "sync"` (enable *Edit → Preferences → Protocols → Data → Show data as text*), or just `frame contains "sync"`.

### 4. Solve each sensor's clock model

Measure local time in µs since `1700000000 s`. Then `local = drift · ref + offset`, with:

```
drift  = (local₂ − local₁) / (ref₂ − ref₁)
offset = local₁ − drift · ref₁
```

Worked example for sensor-0:
`drift = (110574498 − 90594498) / (110000000 − 90000000) = 19980000 / 20000000 = 999/1000`,
`offset = 90594498 − 0.999 · 90000000 = 684498`.

| Sensor | drift | offset (µs) |
|---|---|---|
| sensor-0 | 999/1000 | 684 498 |
| sensor-1 | 1001/1000 | 511 655 |
| sensor-2 | 1003/1000 | 598 809 |

Inverse mapping: **`ref = (local − offset) / drift`**. Use `fractions.Fraction` and integer µs. Floats lose the exactness that the challenge depends on.

### 5. Extract the accepted channel (1739)

```bash
for s in 0 1 2; do
  tshark -r sensor-$s.pcap -o data.show_as_text:TRUE \
         -Y 'data.text contains "\"channel\":1739,"' -T fields -e frame.time_epoch -e data.text | wc -l
done
# 442 / 442 / 442
```

(The trailing comma in the filter stops e.g. `17390` from matching. GUI filter: `frame contains "\"channel\":1739,"`.)

Per sensor: 442 packets = **342 unique `seq` + 100 retransmitted duplicates** (byte-identical, same timestamp).
Coverage is interleaved by `seq mod 3`:

| Sensor | seq residues present |
|---|---|
| sensor-0 | 0, 1 |
| sensor-1 | 0, 2 (includes `seq = -1`) |
| sensor-2 | 1, 2 (includes `seq = -1`) |

Each `seq` is seen by exactly **two** sensors, so after correction those two copies must land on the same reference time. That gives a built-in correctness check.

Example: sensor-1 sees `seq = -1` at local `100.611655 s` → `(100611655 − 511655) / 1.001 = 100 000 000` µs, which is exactly the start of the maintenance interval.

### 6. Map, de-duplicate, merge

Convert every channel-1739 packet to reference time. Then:
- every result is an **exact integer** µs (this confirms the rational model),
- duplicates and the second sensor give the **same** value,
- the union covers **all 513 sequence numbers −1 … 511**.

### 7. Decode the gaps

Sort by `seq`, compute the 512 gaps `t[seq+1] − t[seq]`. Only the values 4000 and 8000 appear.
Read them in pairs: `(4000, 8000)` → 0 and `(8000, 4000)` → 1. That gives **256 bits → 32 bytes**, MSB-first.

The stream ends at seq 511 = 100 000 000 + 256 × 12 000 = 103 072 000 µs, inside the `[100 s, 104 s]` maintenance window.

### 8. Open the capsule

```bash
python3 open_capsule.py c4f62eaa5caa3672bb64cdf3b05321905d32df57b58d7e43848dbae15cf9a963
```

---

## Key Insight

> **Two sync packets per capture pin down each sensor's clock *exactly*.** With the affine correction
> `ref = (local − offset) / drift` done in rational arithmetic, all three drifting sensors agree to the
> microsecond. You can then merge them to fill each other's gaps, and the 4000/8000 µs rhythm on channel 1739
> spells out the 256-bit key.

Common pitfalls:
- Reading gaps from one sensor only means missing seqs and wrong gaps.
- Using raw timestamps means gaps like 3996/8024 µs and an offset of hundreds of ms between sensors.
- Using floats instead of `Fraction` can cause off-by-one µs errors. Exact integer results are your proof that the model is right.
- Packets inside each pcap are shuffled. Sort by `seq`, not by frame number.

---

## Payload / Commands

Save as `solve_clocks.py` in `pcc-219-clocks-without-agreement/`. It calls `tshark` itself (set the `TSHARK` env var if tshark is not on `PATH`, e.g. `C:/Program Files/Wireshark/tshark.exe`):

```python
import json, os, subprocess
from fractions import Fraction

TSHARK = os.environ.get("TSHARK", "tshark")
CHANNEL = 1739                                  # maintenance.json -> accepted_channel
BASE = 1_700_000_000                            # strip the common epoch prefix (cosmetic)

def us(epoch: str) -> int:
    """'1700000090.594498000' -> exact integer microseconds since BASE (no floats)."""
    sec, frac = epoch.split(".")
    return (int(sec) - BASE) * 1_000_000 + int(frac.ljust(6, "0")[:6])

ref_time = {}                                   # seq -> reference-clock time (µs)
for s in range(3):
    out = subprocess.run([TSHARK, "-r", f"sensor-{s}.pcap", "-T", "fields",
                          "-e", "frame.time_epoch", "-e", "udp.payload"],
                         capture_output=True, text=True, check=True).stdout
    recs = [(us(t), json.loads(bytes.fromhex(p))) for t, p in (l.split("\t") for l in out.splitlines())]

    # 1) two sync packets = two (local, reference) points -> exact affine clock model
    (l1, r1), (l2, r2) = sorted((t, r["reference"]) for t, r in recs if r["type"] == "sync")
    drift  = Fraction(l2 - l1, r2 - r1)         # local = drift * reference + offset
    offset = l1 - drift * r1
    print(f"sensor-{s}: drift={drift} offset={offset}")

    # 2) convert every accepted-channel packet to reference time
    for t, r in recs:
        if r["channel"] != CHANNEL:
            continue
        ref = (t - offset) / drift
        assert ref.denominator == 1                       # lands on an exact integer µs
        assert ref_time.setdefault(r["seq"], ref) == ref  # duplicates & other sensors agree

# 3) order by seq, take inter-packet gaps, decode each gap pair into a bit
assert sorted(ref_time) == list(range(-1, 512))
times = [int(ref_time[q]) for q in range(-1, 512)]
print("seq -1 at reference", times[0])
gaps = [b - a for a, b in zip(times, times[1:])]
code = {(4000, 8000): "0", (8000, 4000): "1"}
bits = "".join(code[pair] for pair in zip(gaps[0::2], gaps[1::2]))
print("KEY", int(bits, 2).to_bytes(32, "big").hex())
```

```bash
cd "Clocks Without Agreement/pcc-219-clocks-without-agreement"
python3 solve_clocks.py
# Windows example:  set TSHARK=C:\Program Files\Wireshark\tshark.exe  (cmd)  /  $env:TSHARK=...  (PowerShell)
```

Output:

```
sensor-0: drift=999/1000 offset=684498
sensor-1: drift=1001/1000 offset=511655
sensor-2: drift=1003/1000 offset=598809
seq -1 at reference 100000000
KEY c4f62eaa5caa3672bb64cdf3b05321905d32df57b58d7e43848dbae15cf9a963
```

Then:

```bash
python3 open_capsule.py c4f62eaa5caa3672bb64cdf3b05321905d32df57b58d7e43848dbae15cf9a963
# PCC{89046BA9B1D76CDF1DD4A14AE8778A5C5C18A27015BDAB6A9FE9605F39ABDA9E}
```

(No tshark? `scapy` works too: `rdpcap()`, then `int(pkt.time * 1_000_000)` for the exact local µs and `bytes(pkt[UDP].payload)` for the JSON.)

---

## Verification

1. **HMAC gate:** `open_capsule.py` checks `HMAC-SHA256(key, ciphertext)` against the capsule `tag` before it decrypts anything. A wrong key prints `Key rejected`. Getting plaintext at all proves the key is correct.
2. **Internal consistency (asserted in the solver):**
   - every corrected time is an exact integer µs,
   - both sensors that saw a given `seq` agree on its reference time,
   - all 513 seqs (−1…511) are present,
   - only gap values 4000 and 8000 appear, and every pair is a valid `(4000,8000)` or `(8000,4000)`. Any other pair raises a `KeyError`.
3. **Anchors line up:** `seq = −1` maps to exactly `100 000 000` µs, the first value of `interval_reference_us` in `maintenance.json`.
4. **Format:** output matches `PCC\{[0-9A-F]{64}\}`.
