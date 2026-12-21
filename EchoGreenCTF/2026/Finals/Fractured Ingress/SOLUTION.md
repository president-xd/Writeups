# Fractured Ingress — Solution

| | |
|---|---|
| **Category** | Forensics (network: IP fragmentation, TCP, HTTP, hash chains) |
| **Points** | 1000 |
| **Files** | `fractured-ingress/`: `gateway.pcap`, `work-order.json`, `EVIDENCE_FORMAT.txt`, `capsule.json`, `open_capsule.py` |
| **Tools** | `tshark` / Wireshark (triage), Python 3 + `scapy` (solve) |

## Flag

```
PCC{DF5B928A5DB1DC20B007228419DAB64948707B4D85193AB75C6F3BA20B4DB806}
```

`open_capsule.py` prints the body with the event's internal `TAS{…}` prefix:
`TAS{DF5B928A5DB1DC20B007228419DAB64948707B4D85193AB75C6F3BA20B4DB806}`.
The challenge flag format is `PCC{64 uppercase hex}`, so submit the same 64 hex digits wrapped in `PCC{}` as shown above.

Recovered capsule key: `8f9741a892dbcd628785ced5f1e64ba051bb0095ffa8bd1186ffbe0fee4a1b42`

---

## Vulnerability / Concept

The recovery material went through four layers of encapsulation. Each layer has to be peeled off by hand:

1. **IP fragmentation.** Every packet in the capture is an IP *fragment*. Each 340-byte datagram (20-byte TCP header + 320-byte TCP payload) was split into fragments of 128 + 128 + 84 bytes. The fragments are **heavily shuffled** across the capture, and 60 datagrams were **retransmitted**, so the same IP-ID appears twice. Wireshark's automatic defragmentation and TCP reassembly do not cope well with this: `tshark` dissects only **one** HTTP response out of 20.
2. **TCP.** The capture starts mid-session (no SYN). There are 20 one-way streams, each identified by source port 42000–42019. Segments must be ordered by sequence number, and duplicates dropped.
3. **HTTP/1.1.** Each stream is one `200 OK` response with `Transfer-Encoding: chunked` and `Content-Encoding: gzip`, plus an `X-Job` header naming the job.
4. **Hash chain.** The decompressed body is a JSON array of 168 records `{prev, slot, bytes}`. The accepted job's stream has ~20 candidate records *per slot*. Only the 8 records that form a SHA-256 hash chain ending at the work-order `head` are genuine.

---

## Step-by-step Procedure

### 1. Read the briefing

```bash
cd "Fractured Ingress/fractured-ingress"
cat EVIDENCE_FORMAT.txt work-order.json
```

- Accepted job: **`job-fa6d16295c92872d`**
- Head hash (the hash of the *final* record): **`1319072355bd06a899f8583c1479b1c1b24af421179c6875e3513ac377b30a86`**
- Hash = SHA-256 of the record's **canonical compact, key-sorted JSON**, i.e. `{"bytes":"…","prev":"…","slot":N}` with no spaces.
- The 8 chain records are ordered by ascending `slot`, and their `bytes` are concatenated to form the 32-byte key.

### 2. Triage with tshark: everything is fragmented

```bash
tshark -r gateway.pcap -q -z io,phs
#   ip  1780 frames  ->  data 1219 / tcp 561   (Wireshark only partially reassembles)

tshark -r gateway.pcap -c 5
#   ... IPv4 162 Fragmented IP protocol (proto=TCP 6, off=0, ID=004e)

tshark -r gateway.pcap -Y 'ip.flags.mf == 1 || ip.frag_offset > 0' | wc -l
#   1780   <- every single packet is a fragment
```

Wireshark GUI display filter for the same thing: `ip.flags.mf == 1 || ip.frag_offset > 0`.

### 3. Spot the IP-ID collisions (retransmitted datagrams)

```bash
# how many fragments share each IP-ID?
tshark -r gateway.pcap -T fields -e ip.id | sort | uniq -c | awk '{print $1}' | sort | uniq -c
#    20 2     <- last segment of each stream (2 fragments, short payload)
#   460 3     <- normal datagrams (128+128+84)
#    60 6     <- retransmitted datagrams: same IP-ID, identical fragments sent twice

# look at one of the colliding IDs
tshark -r gateway.pcap -o ip.defragment:FALSE -Y 'ip.id == 0x0162' \
       -T fields -e frame.number -e ip.frag_offset -e ip.flags.mf -e ip.len
#   3     0   True  148
#   257   32  False 104      (ip.frag_offset is in 8-byte units in recent Wireshark: 32*8 = 256)
#   641   16  True  148
#   845   0   True  148      <- duplicate of frame 3
#   1123  16  True  148      <- duplicate of frame 641
#   1501  32  False 104      <- duplicate of frame 257
```

The duplicate fragments are byte-identical. Store fragments **by (IP-ID, offset)** so the duplicates collapse.
Result: 1780 fragments → **540 unique datagrams**.

### 4. Confirm Wireshark's own reassembly is incomplete

```bash
tshark -2 -r gateway.pcap -Y http | wc -l      # only 1 HTTP response is dissected
tshark -r gateway.pcap -q -z conv,tcp          # 20 conversations 192.0.2.10:42000-42019 -> 198.51.100.20:8080
```

`Follow → TCP Stream` in the GUI shows streams that start mid-chunk. So reassemble manually.

### 5. Find which TCP stream carries the accepted job

The HTTP header fits in the first fragment, so you can search raw frames:

```bash
tshark -r gateway.pcap -o ip.defragment:FALSE -Y 'frame contains "job-fa6d16295c92872d"' \
       -T fields -e frame.number -e ip.id -e tcp.srcport -e tcp.dstport
#   701   0x00bf  42007  8080
#   1467  0x00bf  42007  8080      (this header datagram was itself retransmitted)
```

The accepted job is in the stream from **source port 42007**. The solver still parses all 20 streams, because the chain walk works over every record anyway.

### 6. Reassemble IP → TCP → HTTP (Python, see script below)

1. **IP:** for each `(src, dst, proto, id)`, sort fragments by `offset` (`ip.frag × 8`), concatenate, and check the length against the last fragment (`MF = 0`).
2. **TCP:** parse the 20-byte header (`sport, dport, seq`, data offset). Group by `sport`, store payload by `seq` (this drops retransmits), and sort by `seq`. Every stream comes out contiguous with no holes: 27 segments, starting with `HTTP/1.1 200 OK`.
3. **HTTP:** split on `\r\n\r\n`. Decode chunked encoding (`<hex size>\r\n<data>\r\n` … `0\r\n\r\n`), then `gzip.decompress`, then `json.loads`.

Example stream start:

```
HTTP/1.1 200 OK\r\n
Transfer-Encoding: chunked\r\n
Content-Encoding: gzip\r\n
X-Job: job-b2a39abbd285b817\r\n
\r\n
61\r\n<0x61 bytes of gzip>\r\n61\r\n...
```

You get 20 streams × 168 records = **3360 records**, all with the same shape `{"prev": "...", "slot": N, "bytes": "8 hex chars"}` and `slot` ∈ 0…7. The accepted stream has 15–28 candidates per slot, so you cannot just pick "the" slot-0…7 records.

### 7. Walk the hash chain from the head

Index every record by `sha256(json.dumps(rec, sort_keys=True, separators=(",", ":")))`.
Start at `head` and follow `prev` links until `prev = 000…000`:

| slot | bytes | prev (truncated) |
|---|---|---|
| 7 (head) | `ee4a1b42` | `9f101376…` |
| 6 | `86ffbe0f` | `cd865f41…` |
| 5 | `ffa8bd11` | `7eeb0fb8…` |
| 4 | `51bb0095` | `79bd9e4e…` |
| 3 | `f1e64ba0` | `3ef45673…` |
| 2 | `8785ced5` | `958ad2ca…` |
| 1 | `92dbcd62` | `c5810875…` |
| 0 (genesis) | `8f9741a8` | `00000000…` |

That is exactly 8 records, and all of them come from the port-42007 stream.

### 8. Build the key and open the capsule

Sort by slot ascending and concatenate `bytes`:

```
8f9741a8 92dbcd62 8785ced5 f1e64ba0 51bb0095 ffa8bd11 86ffbe0f ee4a1b42
→ 8f9741a892dbcd628785ced5f1e64ba051bb0095ffa8bd1186ffbe0fee4a1b42
```

```bash
python3 open_capsule.py 8f9741a892dbcd628785ced5f1e64ba051bb0095ffa8bd1186ffbe0fee4a1b42
```

---

## Key Insight

> **Don't trust the dissector, rebuild the layers yourself.** Every packet is a shuffled IP fragment, and
> retransmissions reuse IP-IDs. Keying fragments by `(IP-ID, offset)` collapses the duplicates and restores all 540
> datagrams cleanly. After that it is plain TCP → chunked → gzip → JSON. The decoys are then defeated by
> **walking the hash chain backwards from the signed-off head**: canonical JSON hashing ties exactly 8 records together.

The canonical form matters. Use `separators=(",", ":")` and `sort_keys=True`. Python's default `json.dumps` adds spaces, which gives different hashes, and the chain walk finds nothing.

---

## Payload / Commands

Install scapy if needed (`pip install scapy`). Save as `solve_ingress.py` in `fractured-ingress/`:

```python
import collections, gzip, hashlib, json, struct
from scapy.all import rdpcap, IP

order = json.load(open("work-order.json"))
JOB, HEAD = order["accepted_job"], order["head"]

# 1) IP defragmentation keyed by (src, dst, proto, IP-ID); storing by offset de-duplicates
#    the retransmitted fragments that reuse the same IP-ID.
frags, total = collections.defaultdict(dict), {}
for pkt in rdpcap("gateway.pcap"):
    ip = pkt[IP]
    key = (ip.src, ip.dst, ip.proto, ip.id)
    data = bytes(ip.payload)[: ip.len - ip.ihl * 4]       # strip Ethernet padding
    frags[key][ip.frag * 8] = data                        # ip.frag is in 8-byte units
    if not ip.flags.MF:                                   # last fragment -> total length
        total[key] = ip.frag * 8 + len(data)
datagrams = []
for key, parts in frags.items():
    buf = b"".join(parts[o] for o in sorted(parts))
    assert len(buf) == total[key]                         # no holes
    datagrams.append(buf)
print("reassembled datagrams:", len(datagrams))

# 2) TCP: group segments by source port, order by sequence number (dict drops retransmits)
streams = collections.defaultdict(dict)
for d in datagrams:
    sport, _dport, seq = struct.unpack(">HHI", d[:8])
    streams[sport][seq] = d[(d[12] >> 4) * 4:]

# 3) HTTP: split headers, undo chunked transfer encoding, gunzip, parse JSON
def dechunk(body):
    out = b""
    while True:
        size_line, body = body.split(b"\r\n", 1)
        n = int(size_line.split(b";")[0], 16)
        if n == 0:
            return out
        out, body = out + body[:n], body[n + 2:]

records = []
for sport, segs in sorted(streams.items()):
    raw = b"".join(segs[s] for s in sorted(segs))
    head, body = raw.split(b"\r\n\r\n", 1)
    rows = json.loads(gzip.decompress(dechunk(body)))
    job = next(l.split(b": ")[1].decode() for l in head.split(b"\r\n") if l.startswith(b"X-Job"))
    print(f"port {sport}: {job} {len(rows)} records{'  <-- accepted' if job == JOB else ''}")
    records += rows

# 4) hash every record (canonical compact key-sorted JSON) and walk prev-links from the head
def h(r):
    return hashlib.sha256(json.dumps(r, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
by_hash = {h(r): r for r in records}
chain, cur = [], HEAD
while cur in by_hash:
    chain.append(by_hash[cur])
    cur = by_hash[cur]["prev"]
assert len(chain) == 8 and cur == "0" * 64

# 5) key = bytes of the 8 chain records in ascending slot order
key = b"".join(bytes.fromhex(r["bytes"]) for r in sorted(chain, key=lambda r: r["slot"]))
print("KEY", key.hex())
```

```bash
cd "Fractured Ingress/fractured-ingress"
python3 solve_ingress.py
```

Output (abridged):

```
reassembled datagrams: 540
port 42000: job-b2a39abbd285b817 168 records
...
port 42007: job-fa6d16295c92872d 168 records  <-- accepted
...
port 42019: job-faaef279da764356 168 records
KEY 8f9741a892dbcd628785ced5f1e64ba051bb0095ffa8bd1186ffbe0fee4a1b42
```

```bash
python3 open_capsule.py 8f9741a892dbcd628785ced5f1e64ba051bb0095ffa8bd1186ffbe0fee4a1b42
# TAS{DF5B928A5DB1DC20B007228419DAB64948707B4D85193AB75C6F3BA20B4DB806}
```

---

## Verification

1. **HMAC gate:** `open_capsule.py` computes `HMAC-SHA256(key, ciphertext)` and compares it to `tag` before decrypting (keystream = `SHA256("TAS-EVIDENCE-v1" ‖ key ‖ counter)`). Any wrong key prints `Key rejected`. Plaintext output proves the key is right.
2. **Chain integrity (asserted):** the walk starting at the work-order `head` visits exactly 8 records, ends at the all-zero genesis `prev`, and covers each slot 0–7 once.
3. **Reassembly integrity (asserted):** every datagram's reassembled length matches its last fragment's end offset. Every TCP stream is contiguous (no sequence gaps) and its body gunzips and parses as valid JSON. A missing or misplaced fragment would break gzip's CRC.
4. **Format:** 64 uppercase hex digits inside the braces, submitted as `PCC{…}`.
