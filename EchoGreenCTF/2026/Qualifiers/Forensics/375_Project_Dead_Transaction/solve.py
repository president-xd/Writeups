#!/usr/bin/env python3
"""Project Dead Transaction solver. Run from the challenge dir; uses pristine copies in work/."""
import csv, re, shutil, sqlite3, os, tempfile

EV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files", "PROJECT_DEAD_TRANSACTION_participant", "evidence")
COLS = ["id", "txn_ref", "account_ref", "counterparty_ref", "amount_cents", "currency", "status",
        "created_by", "approved_by", "created_at", "updated_at", "memo"]


def varint(b, p):
    v = 0
    for i in range(8):
        c = b[p + i]
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            return v, p + i + 1
    return (v << 8) | b[p + 8], p + 9


def decode_at(b, hp):
    """Decode a transactions record whose header starts at hp (header_len varint)."""
    hl, p = varint(b, hp)
    end = hp + hl
    types = []
    while p < end:
        t, p = varint(b, p)
        types.append(t)
    if len(types) != 12:
        return None
    vals, q = [], end
    for t in types:
        if t == 0:
            vals.append(None)
        elif 1 <= t <= 6:
            n = [0, 1, 2, 3, 4, 6, 8][t]
            vals.append(int.from_bytes(b[q:q + n], "big", signed=True)); q += n
        elif t in (8, 9):
            vals.append(t - 8)
        elif t >= 13 and t % 2:
            n = (t - 13) // 2
            vals.append(b[q:q + n].decode("utf-8", "replace")); q += n
        else:
            return None
    return dict(zip(COLS, vals))


def carve(path):
    b = open(path, "rb").read()
    out = []
    for m in re.finditer(rb"\x00/\x1d\x1d", b):
        r = decode_at(b, m.start() - 1)
        if r and re.fullmatch(r"(TXN|TST)-[\w-]+", r["txn_ref"] or ""):
            out.append((m.start(), r))
    return out


def current_state():
    d = tempfile.mkdtemp()
    for f in ("transactions.db", "transactions.db-wal", "transactions.db-shm"):
        shutil.copy(os.path.join(EV, f), d)
    c = sqlite3.connect(os.path.join(d, "transactions.db"))
    c.row_factory = sqlite3.Row
    rows = [dict(r) for r in c.execute("select * from transactions")]
    c.close()
    return rows


cur = current_state()
cur_refs = {r["txn_ref"] for r in cur}
svc = {r["username"] for r in csv.DictReader(open(os.path.join(EV, "users.csv"))) if r["role"] == "service_account"}

# Stage 1
s1 = [r for r in cur if r["status"] == "POSTED" and r["created_by"] == r["approved_by"]
      and r["created_by"] not in svc and not (8 <= int(r["created_at"][11:13]) < 18)]
for r in s1:
    print("S1", r)

# Stage 2: carve every evidence file for TXN- records not present in current DB
deleted = {}
for f in ("transactions.db", "transactions.db-wal", "database_backup.db"):
    for off, r in carve(os.path.join(EV, f)):
        if r["txn_ref"].startswith("TXN-") and r["txn_ref"] not in cur_refs:
            deleted.setdefault(r["txn_ref"], set()).add(tuple((k, r[k]) for k in COLS[1:]))
for ref, vs in sorted(deleted.items()):
    for v in vs:
        print("S2", dict(v))

# Stage 3: compare backup vs current amounts
b = sqlite3.connect("file:" + os.path.join(EV, "database_backup.db").replace("\\", "/") + "?immutable=1", uri=True)
bak = {r[0]: r for r in b.execute("select txn_ref, amount_cents from transactions")}
cmap = {r["txn_ref"]: r for r in cur}
mod = [(ref, a, cmap[ref]["amount_cents"]) for ref, a in ((k, v[1]) for k, v in bak.items())
       if ref in cmap and cmap[ref]["amount_cents"] != a]
print("S3", mod)

# Stage 4: deletes of 5371-5373 and edits of 4843 were done via admin console (svc_dbconsole) session
# SESS-98A2, opened by rjaved from 172.16.8.72 (admin_audit.csv CONSOLE_OPEN + application.log).
s4 = None
for l in open(os.path.join(EV, "application.log")):
    m = re.search(r"session=(\S+) user=(\S+) .*channel=admin_console action=DELETE", l)
    if m:
        s4 = (m[2], m[1])
print("S4", s4)

# Stage 5
del_rows = {ref: dict(next(iter(vs))) for ref, vs in deleted.items()}
(mref, orig, now), = mod
total = sum(r["amount_cents"] for r in del_rows.values()) + (orig - now)
cps = {r["counterparty_ref"] for r in del_rows.values()} | {cmap[mref]["counterparty_ref"]}
assert len(cps) == 1
earliest = min(del_rows.values(), key=lambda r: r["created_at"])["txn_ref"]
print("TAS{SELF_APPROVED_%s}" % s1[0]["txn_ref"])
print("TAS{DELETED_%s}" % earliest)
print("TAS{%s_ORIGINAL_%d}" % (mref, orig))
print("TAS{ACTOR_%s_%s}" % s4)
print("TAS{CONCEALED_%s_%d}" % (cps.pop(), total))
