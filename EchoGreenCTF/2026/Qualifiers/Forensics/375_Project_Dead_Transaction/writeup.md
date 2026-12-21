# Project Dead Transaction (Forensics 375)

1. Current state = copy of transactions.db + -wal + -shm opened with sqlite3 (WAL applied). Only POSTED row self-approved by a human outside 08-18 UTC: rowid 4843 TXN-20260312-1541 (rjaved/rjaved, 23:43:47Z).
2. Deleted rows (rowids 5371-5373, deleted 02:11-02:12 on 03-14 via admin console) survive as freeblocks in the checkpointed transactions.db leaf page 236 and in WAL frames (plus autoindex leaf). Carving records by header pattern gives TXN-20260313-1528/1529/1530 → ACC-7617, 964107/984754/972412 cents (matches application.log CREATE amounts). Earliest: 1528.
3. Post-checkpoint (WAL) update of rowid 4843: amount 979880 → 97988, memo rewritten. Original in transactions.db (pre-WAL) and database_backup.db.
4. Console actions run as svc_dbconsole; session SESS-98A2 was opened by rjaved from 172.16.8.72 (audit CONSOLE_OPEN + app log channel=admin_console). mkhalid (SESS-763F) only deleted TST rows; ifarooq active on 172.16.8.x was just reading/exporting.
5. Concealed = 964107+984754+972412 + (979880-97988) = 3803165 to ACC-7617 (Orchid Logistics FZE, created by rjaved 03-12).

Flag: TAS{CONCEALED_ACC-7617_3803165}
Solver: solve.py (prints all five stage flags).
