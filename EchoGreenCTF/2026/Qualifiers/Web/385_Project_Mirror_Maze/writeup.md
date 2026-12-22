# Project Mirror Maze (Web)
1. Log in as nora.chen. API from bundle: /api/session, /api/assets, /api/assets/{id}/revisions, /api/assets/{id}/shares, /api/previews, /api/exports(+/download).
2. ast-204 revision `rev-3` ("legacy migration normalization", authored by Mira Patel) actually points to restricted asset ast-718 (mirror-archive-source).
3. Previewing rev-3 requires a preview grant -> create one via POST /api/assets/ast-204/shares; preview response leaks a `handoffId` (review-...).
4. Export with `includeSourceMedia:true` needs "a current publication approval"; the hidden body param `approvalId` accepts the preview handoffId (token confusion). The package then contains ast-718's source file `assets/mirror-archive-source.txt` with the flag.

Flag: TAS{86EF6A78FC32C67CAE35AB1F7B096D11FA020C0E12FDD4F19E3AE4FC9579BDCF}
