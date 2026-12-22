# 384 Project Eclipse — state (WebEclipse)

Base http://127.0.0.1:18384 (FastAPI-ish, JSON 404 `{"detail":"Not Found"}`, no SPA fallback). Helper: lib.py (req with retries, sess()).

## Endpoints (only these exist per fuzzing)
- POST/GET/DELETE /api/session (login JSON {username,password}; manual request.json(); non-dict body -> 500)
- GET /api/{overview,records,partners,documents,workflows,activity}  (other methods 405)
- GET /api/partners/{id}/preview?recordId=  (only id=atlas; others "Partner route not found")
- GET /healthz
Fuzzed: /api/ with raft-medium-words-lowercase (56k) + common.txt; / with common.txt (root rmw running: fuzz_root_rmw.txt); /api/partners/, /api/partners/atlas/ common.txt. Nothing else.

## Session cookie
eclipse_session = b64url(json{"exp","sub"}).b64url(HMAC-SHA256). Not crackable with rockyou/jwt-secrets (raw payload or b64 payload as msg).
Mass-assignment on login (role/admin/sub), duplicate JSON keys -> nothing. Unsigned/none variants -> 401.

## VULN FOUND: HTTP parameter pollution on preview
GET /api/partners/atlas/preview?recordId=rec-104&recordId=rec-eclipse-772
 -> validation uses FIRST value, handler uses LAST.
 -> {"message":"A partner preview receipt is ready for review.","receipt":"<tok>","reference":"TR-9081"}
 receipt payload: {"aud":"renderer-preview","exp":now+900,"record":"rec-eclipse-772","sub":"analyst"} + HMAC sig (not rockyou crackable).
 Only rec-eclipse-772 yields a receipt (rec-107/112/117 restricted do not).
Intel: activity "Eclipse appendix moved to sealed retention · Record rec-eclipse-772 · workflow WF-2407"; DOC-4301 sealed appendix; DOC-4402 Atlas transfer receipt TR-9081; "Atlas preview service updated · Receipt matching policy · deployment 2.8.4".

## Where receipt consumption was tried (all no change)
- receipt as eclipse_session cookie (401)
- Authorization: Bearer, X-Receipt, X-Preview-Receipt, X-Renderer-Receipt, cookie receipt= on many guessed paths (/renderer,/render,/preview,/api/render*,/api/receipt(s),/api/documents/DOC-4301,/api/records/rec-eclipse-772, /internal/...), GET+POST
- query param name fuzz (burp-parameter-names 6.4k) with receipt value on /api/documents and /api/records
- param name fuzz on HPP preview URL with values 1 and http://127.0.0.1:1/
- /api/{records,documents,workflows,partners}/{id}/{render,download,export,content,...}: all 404
- state change in list endpoints after receipt issuance: none
Running: header-name fuzz with receipt on /api/records,/api/documents (hfuzz_out.txt).
NEED_INSTANCE (WebEclipse2 11:54:07): bridge 18384 gives empty replies; challenge.json closeTime 1796384476 already passed (now 1796385247) -> instance expired, needs restart/extension
SOLVED (WebEclipse3): /api/documents/redeem?receipt=<HPP receipt> -> flag in flag.txt
