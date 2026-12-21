# Counted Characters — Solution

**Category:** Pwn | **Points:** 100 | **Type:** DynamicContainer (isolated HTTP model service; files: `pcc-166-format-counter/model.py`, `USAGE.txt`)

## Flag

```
TAS{1B86851B9FBEF721693FB82AE643889463457DF17374E66B5BEC67FE04B6A87A}
```

---

## Vulnerability / Concept

**A logical model of a `printf("%n")` format-counter write, gated by a strict JSON type/identity check.**

The challenge (`pcc-166-format-counter`) is a memory-safe "teaching fixture". It models the classic format-string primitive where `%n` **stores the number of characters printed so far** into memory (the "gate register"). In the model:

- `repeat` = how many characters were "rendered" (the counter value).
- `store` = whether the `%n`-style store actually happens.
- The gate opens only when the stored count equals **1337**.

So you have to "print" exactly 1337 characters *and* trigger the store. The catch is that the store happens only if `store` **is** the Python singleton `True` (`is True`, not `== True`). Lazy payloads like `"store": 1` or `"store": "true"` fail.

### Model code (`model.py`)

```python
def evaluate(request, protected_record):
    flag = protected_record
    count = int(request.get('repeat', 0))                   # chars "rendered"
    if not 0 <= count <= 2000: return {'error': 'count out of range'}
    gate = count if request.get('store') is True else 0     # %n-style store
    return {'result': flag if gate == 1337 else 'denied'}
```

| `store` value sent | Python value after `json.loads` | `is True`? |
|---|---|---|
| `true`   | `True` (bool singleton) | ✅ |
| `1`      | `1` (int; `1 == True` but `1 is not True`) | ❌ |
| `"true"` | `'true'` (str) | ❌ |
| missing  | `None` | ❌ |

---

## Step-by-step Procedure

1. **Read `model.py` and `USAGE.txt`.** The service takes a JSON object over HTTP POST and runs it through `evaluate`.
2. **Satisfy the range check.** `repeat` must convert via `int()` to a value in `[0, 2000]`. The target `1337` is in range.
3. **Satisfy the identity check.** `store` must decode to Python's `True` object. The only JSON value that does this is the literal `true` (lowercase, unquoted).
4. **Hit the magic value.** With `store` true, `gate = count = 1337`, which equals 1337, so the response contains the flag.
5. **Send the request:** `POST` to the instance root with `Content-Type: application/json` and body `{"repeat": 1337, "store": true}`.
6. **Read the JSON response.** `result` holds the flag.

---

## Key Insight

> `%n` writes "number of characters printed", so you control the stored value by controlling the print width. Here, `repeat = 1337` plays the role of `%1337c`.
> The gate uses Python **identity** (`is True`). JSON `true` is the only input that decodes to the `True` singleton; `1` and `"true"` look truthy but are different objects.

---

## Payload / Commands

### Exact request body

```json
{"repeat": 1337, "store": true}
```

### curl

```bash
curl -s -X POST "http://HOST:PORT/" \
     -H 'Content-Type: application/json' \
     -d '{"repeat": 1337, "store": true}'
# -> {"result": "TAS{1B86851B...}"}
```

### Python exploit (same as `exploit.py`)

```python
#!/usr/bin/env python3
import json, sys, urllib.request

ENDPOINT = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"

body = json.dumps({"repeat": 1337, "store": True}).encode()   # True -> JSON true
req = urllib.request.Request(ENDPOINT.rstrip("/") + "/", data=body,
                             headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=10) as r:
    print("[+] Flag:", json.loads(r.read().decode()).get("result"))
```

Run: `python3 exploit.py http://HOST:PORT`

### Offline check of the logic

```bash
cd pcc-166-format-counter
python3 -c "from model import evaluate; print(evaluate({'repeat':1337,'store':True},'FLAG')); print(evaluate({'repeat':1337,'store':1},'FLAG'))"
# -> {'result': 'FLAG'}
# -> {'result': 'denied'}
```

---

## Verification

1. The offline check above shows the model returns the record only for `store: true` with `repeat: 1337`.
2. **Live:** the response is `{"result": "TAS{1B86851B9FBEF721693FB82AE643889463457DF17374E66B5BEC67FE04B6A87A}"}`. The flag has 64 uppercase hex characters inside the braces. `{"result": "denied"}` means `store` was not a JSON boolean or `repeat` ≠ 1337. `{"error": "count out of range"}` means `repeat` was outside `0..2000`.
3. Submit the flag on the platform. A correct flag is accepted at once.
